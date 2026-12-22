<?php
declare(strict_types=1);

namespace PFrame\Tests\Integration;

use PFrame\Events;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

class EventsMaintenanceTest extends TestCase {
    private string $dir;
    private string $plain;

    protected function setUp(): void {
        $this->dir = sys_get_temp_dir() . '/pframe-maintain-' . bin2hex(random_bytes(6)) . '/';
        mkdir($this->dir, 0700);
        Events::configure(['enabled' => true, 'dir' => $this->dir]);
        $this->plain = $this->dir . '20261020_events.jsonl';
        file_put_contents($this->plain, "{\"n\":1}\n{\"n\":2}\n");
    }

    protected function tearDown(): void {
        Events::configure(null);
        foreach (new \FilesystemIterator($this->dir) as $file) {
            unlink($file->getPathname());
        }
        rmdir($this->dir);
    }

    public function testConcurrentMaintenanceDoesNotMergeTheSameSourceTwice(): void {
        $other = null;
        $first = $this->runUntilCleanup(static function () use (&$other): bool {
            $other = Events::maintain('20261021');
            return true;
        });

        $this->assertSame([1, 2], $this->archived());
        $this->assertStringContainsString('compressed=1', $first);
        $this->assertSame('skipped=busy', $other);
        $this->assertStringContainsString('compressed=0', Events::maintain('20261021'));
    }

    public function testRetryAfterFailedCleanupKeepsOnlyTheNewAppendEvenWhenIdentical(): void {
        file_put_contents($this->plain . '.gz', gzencode("{\"n\":0}\n"));
        $this->assertSame('failed=RuntimeException', $this->runUntilCleanup(static fn(): bool => false));
        $this->assertSame([0, 1, 2], $this->archived());
        $visibleAfterFailure = Events::files('20261020', '20261020');

        // Dwa takie same wpisy są osobnymi zdarzeniami. Nie wolno ich usuwać po treści.
        file_put_contents($this->plain, "{\"n\":2}\n", FILE_APPEND);
        $result = Events::maintain('20261022');
        $this->assertSame([0, 1, 2, 2], $this->archived());
        $this->assertSame([$this->plain . '.gz'], $visibleAfterFailure);
        $this->assertStringContainsString('compressed=1', $result);
        $this->assertFileDoesNotExist($this->plain);
        $this->assertSame([], glob($this->dir . '*.tmp'));
        $this->assertStringContainsString('compressed=0', Events::maintain('20261023'));
        $this->assertSame([0, 1, 2, 2], $this->archived());
    }

    public function testInterruptedPublicationKeepsBothBatchesReadableAndResumes(): void {
        file_put_contents($this->plain . '.gz', gzencode("{\"n\":0}\n"));
        $worker = <<<'PHP'
            namespace PFrame;
            function rename(string $from, string $to): bool {
                if (str_ends_with($to, '.gz')) {
                    exit(42);
                }
                return \rename($from, $to);
            }
            require $argv[1];
            Events::configure(['enabled' => true, 'dir' => $argv[2]]);
            Events::maintain('20261021');
            PHP;
        $process = proc_open([PHP_BINARY, '-r', $worker, dirname(__DIR__, 2) . '/src/PFrame.php', $this->dir], [], $pipes);
        $this->assertIsResource($process);
        $this->assertSame(42, proc_close($process));

        file_put_contents($this->plain, "{\"n\":3}\n", FILE_APPEND);
        $visible = iterator_to_array(Events::lines(Events::files('20261020', '20261020')), false);
        $this->assertEqualsCanonicalizing([0, 1, 2, 3], array_column($visible, 'n'));
        $this->assertStringNotContainsString('failed=', Events::maintain('20261022'));
        $this->assertSame([0, 1, 2, 3], $this->archived());
        $this->assertSame([], glob($this->dir . '*.tmp'));
    }

    /** @param list<int> $expected */
    #[TestWith(['opened', false, [1, 2, 3]], 'odłączony plik bez nowego dopisku')]
    #[TestWith(['opened', true, [1, 2, 4, 3]], 'pod tą samą nazwą powstał nowy plik')]
    #[TestWith(['writing', true, [1, 2, 3, 4]], 'archiwizator czeka na rozpoczęty zapis')]
    public function testRotationPreservesInFlightAppend(string $pause, bool $late, array $expected): void {
        $command = [PHP_BINARY, dirname(__DIR__) . '/fixtures/events-rotation.php', $this->dir];
        $writer = proc_open([...$command, $pause], [['pipe', 'r'], ['pipe', 'w']], $pipes);
        $this->assertIsResource($writer);
        try {
            stream_set_timeout($pipes[1], 5);
            $this->assertSame("paused\n", fgets($pipes[1]));
            $archiver = proc_open([...$command, 'archive'], [1 => ['pipe', 'w']], $archive);
            $this->assertIsResource($archiver);
            try {
                stream_set_timeout($archive[1], 5);
                $first = fgets($archive[1]);
                if ($late) {
                    file_put_contents($this->plain, "{\"n\":4}\n", FILE_APPEND);
                }
                fwrite($pipes[0], "resume\n");
                $result = $first === "waiting\n" ? fgets($archive[1]) : $first;
            } finally {
                fclose($archive[1]);
                $archiveExit = proc_close($archiver);
            }
        } finally {
            fclose($pipes[0]);
            fclose($pipes[1]);
            $writerExit = proc_close($writer);
        }
        $this->assertSame([0, 0], [$writerExit, $archiveExit]);
        $this->assertIsString($result);
        $this->assertStringContainsString('compressed=1', $result);
        $this->assertStringNotContainsString('failed=', Events::maintain('20261022'));
        $this->assertStringContainsString('compressed=0', Events::maintain('20261023'));
        $rows = iterator_to_array(Events::lines([$this->plain . '.gz']), false);
        $this->assertSame($expected, array_map(static fn(array $row): int => $row['n'] ?? $row['ctx']['n'], $rows));
        $this->assertSame($pause === 'writing', $first === "waiting\n");
        $this->assertFileDoesNotExist($this->plain);
        $this->assertSame([], glob($this->dir . '*.tmp'));
    }

    #[TestWith(['root', 0666], 'rotacja tuż przed otwarciem pliku przez roota')]
    #[TestWith(['other', 0600], 'root zachowuje prawa pliku utworzonego przez innego użytkownika')]
    #[TestWith(['link', 0600], 'root nie zmienia praw pliku wskazanego dowiązaniem')]
    #[TestWith(['reused', null], 'ponowne użycie numeru i-węzła po dwóch rotacjach')]
    public function testAppendAfterRotationPreservesEntryAndPermissions(string $scenario, ?int $mode): void {
        if (in_array($scenario, ['other', 'link'], true)) {
            $this->assertStringContainsString('compressed=1', Events::maintain('20261021'));
        }
        $command = [PHP_BINARY, dirname(__DIR__) . '/fixtures/events-rotation.php', $this->dir, $scenario];
        $writer = proc_open($command, [], $pipes);
        $this->assertIsResource($writer);
        $this->assertSame(0, proc_close($writer));
        $this->assertSame([1, 2], $this->archived());
        $this->assertFileExists($this->plain);
        $rows = iterator_to_array(Events::lines([$this->plain]), false);
        $this->assertSame([3], array_column(array_column($rows, 'ctx'), 'n'));
        if ($mode !== null) {
            $this->assertSame($mode, fileperms($this->plain) & 0777);
        }
    }

    /** @return list<int> */
    private function archived(): array {
        return array_column(iterator_to_array(Events::lines([$this->plain . '.gz']), false), 'n');
    }

    /** @param callable(): bool $allowRemoval */
    private function runUntilCleanup(callable $allowRemoval): string {
        // Tylko proces potomny przechwytuje unlink. Archiwum jest już na dysku.
        $worker = <<<'PHP'
            namespace PFrame;
            function unlink(string $path): bool {
                echo "cleanup\n";
                $read = [STDIN];
                $write = $except = null;
                return stream_select($read, $write, $except, 5) === 1 && fgets(STDIN) === "remove\n" && \unlink($path);
            }
            require $argv[1];
            Events::configure(['enabled' => true, 'dir' => $argv[2]]);
            echo Events::maintain('20261021'), "\n";
            PHP;
        $process = proc_open(
            [PHP_BINARY, '-r', $worker, dirname(__DIR__, 2) . '/src/PFrame.php', $this->dir],
            [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']],
            $pipes,
        );
        $this->assertIsResource($process);
        [$input, $output, $errors] = $pipes;
        try {
            stream_set_timeout($output, 5);
            $this->assertSame("cleanup\n", fgets($output));
            $this->assertFileExists($this->plain . '.gz');
            fwrite($input, $allowRemoval() ? "remove\n" : "fail\n");
            $result = fgets($output);
            $this->assertIsString($result);
            return trim($result);
        } finally {
            fclose($input);
            fclose($output);
            fclose($errors);
            proc_close($process);
        }
    }
}
