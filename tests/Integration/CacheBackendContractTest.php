<?php
declare(strict_types=1);

namespace PFrame\Tests\Integration;

use PFrame\Cache;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\TestCase;

class CacheBackendContractTest extends TestCase {
    public function testConfiguredCacheBackendSupportsCoreAndRateLimitContracts(): void {
        $expected = getenv('PFRAME_EXPECT_CACHE_BACKEND') ?: 'file';
        $this->assertContains($expected, ['file', 'apcu']);

        $hasApcu = function_exists('apcu_enabled') && apcu_enabled();
        $this->assertSame($expected === 'apcu', $hasApcu, 'PHP runtime selected an unexpected Cache backend.');

        $dir = sys_get_temp_dir() . '/pframe_cache_contract_' . bin2hex(random_bytes(6));
        mkdir($dir, 0777, true);

        try {
            $cache = $expected === 'apcu' ? new Cache() : new Cache($dir);
            $cache->set('contract-key', 'value', 60);
            $this->assertSame('value', $cache->get('contract-key'));
            $this->assertNull($cache->rateCheck('contract', 'subject', 1, 60));
            $this->assertIsInt($cache->rateCheck('contract', 'subject', 1, 60));
            $cache->clear();
            $this->assertSame('missing', $cache->get('contract-key', 'missing'));
        } finally {
            foreach (glob($dir . '/*') ?: [] as $file) {
                unlink($file);
            }
            foreach (glob($dir . '/.pframe-cache-lock-*') ?: [] as $file) {
                unlink($file);
            }
            rmdir($dir);
        }
    }

    public function testIncrementKeepsOriginalTtlForExistingEntry(): void {
        $expected = getenv('PFRAME_EXPECT_CACHE_BACKEND') ?: 'file';
        $dir = sys_get_temp_dir() . '/pframe_cache_ttl_contract_' . bin2hex(random_bytes(6));
        mkdir($dir, 0777, true);
        $cache = null;

        try {
            $cache = $expected === 'apcu' ? new Cache() : new Cache($dir);
            $key = 'ttl-contract-' . bin2hex(random_bytes(6));
            $permanentKey = $key . '-permanent';
            $cache->set($key, 1, $expected === 'file' ? 30 : 1);
            $path = $dir . '/' . md5($key) . '.cache';
            if ($expected === 'file') {
                $entry = unserialize(file_get_contents($path), ['allowed_classes' => false]);
                $entry['time'] = time() - 10;
                file_put_contents($path, serialize($entry));
            }
            $cache->set($permanentKey, 7);

            $this->assertSame(2, $cache->increment($key, 60));
            $this->assertSame(8, $cache->increment($permanentKey, 1));
            if ($expected === 'file') {
                $permanent = unserialize(file_get_contents($dir . '/' . md5($permanentKey) . '.cache'), ['allowed_classes' => false]);
                $this->assertSame(0, $permanent['ttl']);
                $updated = unserialize(file_get_contents($path), ['allowed_classes' => false]);
                $this->assertSame($entry['time'], $updated['time']);
                $this->assertSame(30, $updated['ttl']);
                $updated['time'] = time() - 31;
                file_put_contents($path, serialize($updated));
            } else {
                // APCu owns its clock. Wait for the real one-second TTL on this backend.
                $deadline = hrtime(true) + 3_000_000_000;
                while ($cache->get($key, 'expired') !== 'expired' && hrtime(true) < $deadline) {
                    usleep(20_000);
                }
            }
            $this->assertSame('expired', $cache->get($key, 'expired'));
            $this->assertSame(8, $cache->get($permanentKey));
            $this->assertSame(1, $cache->increment($key, 60));
        } finally {
            $cache?->clear();
            foreach (glob($dir . '/*') ?: [] as $file) {
                unlink($file);
            }
            foreach (glob($dir . '/.pframe-cache-lock-*') ?: [] as $file) {
                unlink($file);
            }
            rmdir($dir);
        }
    }

    #[Group('apcu')]
    public function testApcuClearRemovesOwnEntriesAndKeepsForeignKeys(): void {
        if (!function_exists('apcu_enabled') || !apcu_enabled()) {
            $this->markTestSkipped('APCu is disabled in this environment.');
        }

        $dir = sys_get_temp_dir() . '/pframe_cache_apcu_contract_' . bin2hex(random_bytes(6));
        mkdir($dir, 0777, true);
        $cache = new Cache($dir);
        $ownKey = 'own-' . bin2hex(random_bytes(6));
        $foreignKey = 'foreign-' . bin2hex(random_bytes(6));
        apcu_store($foreignKey, 'keep');

        try {
            for ($i = 0; $i < 257; $i++) {
                $cache->set($ownKey . $i, 'remove');
            }
            $cache->clear();

            for ($i = 0; $i < 257; $i++) {
                $this->assertSame('missing', $cache->get($ownKey . $i, 'missing'));
            }
            $this->assertSame('keep', apcu_fetch($foreignKey));
        } finally {
            apcu_delete($foreignKey);
            $cache->clear();
            foreach (glob($dir . '/*') ?: [] as $file) {
                unlink($file);
            }
            foreach (glob($dir . '/.pframe-cache-lock-*') ?: [] as $file) {
                unlink($file);
            }
            rmdir($dir);
        }
    }

    public function testRateLimitIsNotExceededByConcurrentProcesses(): void {
        $dir = sys_get_temp_dir() . '/pframe_cache_rate_race_' . bin2hex(random_bytes(6));
        mkdir($dir, 0777, true);
        // Plikowy backend jest jedynym współdzielonym między procesami CLI; APCu w CLI ma pamięć per proces.
        $script = <<<'PHP'
require $argv[1];
$cache = new \PFrame\Cache($argv[2]);
while (!is_file($argv[2] . '/go')) {
    usleep(500);
    clearstatcache();
}
$allowed = 0;
for ($attempt = 0; $attempt < 200; $attempt++) {
    if ($cache->rateCheck('race', 'subject', 400, 600) === null) {
        $allowed++;
    }
}
echo $allowed;
PHP;
        $processes = [];
        $pipes = [];

        try {
            for ($index = 0; $index < 4; $index++) {
                $process = proc_open(
                    [PHP_BINARY, '-d', 'apc.enable_cli=0', '-r', $script, dirname(__DIR__, 2) . '/vendor/autoload.php', $dir],
                    [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                    $pipes[$index],
                );
                $this->assertIsResource($process);
                $processes[$index] = $process;
            }
            touch($dir . '/go');

            $allowed = [];
            foreach ($processes as $index => $process) {
                $output = (string) stream_get_contents($pipes[$index][1]);
                $error = (string) stream_get_contents($pipes[$index][2]);
                fclose($pipes[$index][1]);
                fclose($pipes[$index][2]);
                unset($processes[$index]);
                $this->assertSame(0, proc_close($process), $error);
                $allowed[] = (int) $output;
            }

            // 800 prób przy limicie 400: utracona aktualizacja licznika przepuściłaby więcej niż limit.
            $this->assertSame(400, array_sum($allowed), json_encode($allowed, JSON_THROW_ON_ERROR));
        } finally {
            foreach ($processes as $process) {
                proc_terminate($process);
                proc_close($process);
            }
            foreach (array_merge(glob($dir . '/*') ?: [], glob($dir . '/.pframe-cache-lock-*') ?: []) as $file) {
                unlink($file);
            }
            rmdir($dir);
        }
    }

    public function testFailureLimitSerializesChecksAcrossProcesses(): void {
        $dir = sys_get_temp_dir() . '/pframe_cache_failure_limit_' . bin2hex(random_bytes(6));
        mkdir($dir, 0777, true);
        $script = <<<'PHP'
require $argv[1];
$cache = new \PFrame\Cache($argv[2]);
while (!is_file($argv[2] . '/go')) {
    usleep(500);
    clearstatcache();
}
$checked = false;
$count = $cache->checkWithFailureLimit('login', 3, 60, static function () use (&$checked): bool {
    $checked = true;
    usleep(50_000);
    return false;
});
echo $count, $checked ? ':checked' : ':skipped';
PHP;
        $processes = [];
        $pipes = [];

        try {
            for ($index = 0; $index < 6; $index++) {
                $process = proc_open(
                    [PHP_BINARY, '-d', 'apc.enable_cli=0', '-r', $script, dirname(__DIR__, 2) . '/vendor/autoload.php', $dir],
                    [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                    $pipes[$index],
                );
                $this->assertIsResource($process);
                $processes[$index] = $process;
            }
            touch($dir . '/go');

            $results = [];
            foreach ($processes as $index => $process) {
                $output = (string) stream_get_contents($pipes[$index][1]);
                $error = (string) stream_get_contents($pipes[$index][2]);
                fclose($pipes[$index][1]);
                fclose($pipes[$index][2]);
                unset($processes[$index]);
                $this->assertSame(0, proc_close($process), $error);
                $results[] = $output;
            }
            sort($results);

            // Bez blokady kilka procesów odczytałoby ten sam licznik i wykonało więcej niż 3 sprawdzenia.
            $this->assertSame(['1:checked', '2:checked', '3:checked', '4:skipped', '5:skipped', '5:skipped'], $results);
        } finally {
            foreach ($processes as $process) {
                proc_terminate($process);
                proc_close($process);
            }
            foreach (array_merge(glob($dir . '/*') ?: [], glob($dir . '/.pframe-cache-lock-*') ?: []) as $file) {
                unlink($file);
            }
            rmdir($dir);
        }
    }
}
