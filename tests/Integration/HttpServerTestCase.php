<?php
declare(strict_types=1);

namespace PFrame\Tests\Integration;

use PHPUnit\Framework\TestCase;

/** Uruchamia router z tests/fixtures w osobnym procesie `php -S`, bo CLI nie odtwarza zachowania SAPI. */
abstract class HttpServerTestCase extends TestCase {
    protected const string ROUTER = '';
    /** @var list<string> */
    protected const array INI = ['-d', 'apc.enabled=0'];

    protected string $dir = '';
    protected string $serverLog = '';
    protected string $url = '';
    protected string $cookie = '';
    /** @var resource|false|null */
    private $server;

    protected function setUp(): void {
        $this->dir = sys_get_temp_dir() . '/pframe-http-' . bin2hex(random_bytes(8));
        $this->assertTrue(mkdir($this->dir, 0700));
        $this->serverLog = $this->dir . '/server.log';
        $env = ['PATH' => (string) getenv('PATH')];
        foreach (['TZ', 'PHP_INI_SCAN_DIR'] as $var) {
            $val = getenv($var);
            if ($val !== false) {
                $env[$var] = $val;
            }
        }
        // JIT razem z Xdebugiem ostrzega przy starcie serwera, a testy wymagają logu bez ostrzeżeń.
        $this->server = proc_open(
            [PHP_BINARY, '-d', 'opcache.jit=disable', '-d', 'output_buffering=0', '-d', 'session.name=SID', ...static::INI,
                '-S', '127.0.0.1:0', dirname(__DIR__) . '/fixtures/' . static::ROUTER],
            [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', $this->serverLog, 'a']],
            $pipes, $this->dir, $env,
        );
        $this->assertIsResource($this->server);
        $deadline = microtime(true) + 5.0;
        $log = '';
        while (microtime(true) < $deadline) {
            if (is_file($this->serverLog)) {
                $log = (string) file_get_contents($this->serverLog);
                if (preg_match('~Development Server \((http://127\.0\.0\.1:\d+)\) started~', $log, $match) === 1) {
                    $this->url = $match[1];
                    return;
                }
            }
            if (!proc_get_status($this->server)['running']) {
                break;
            }
            usleep(10000);
        }
        $this->fail('HTTP server startup failed: ' . $log);
    }

    protected function tearDown(): void {
        if (is_resource($this->server)) {
            proc_terminate($this->server);
            proc_close($this->server);
            $this->server = null;
        }
        if ($this->dir !== '' && is_dir($this->dir)) {
            foreach (new \FilesystemIterator($this->dir) as $file) {
                unlink($file->getPathname());
            }
            rmdir($this->dir);
        }
    }

    /** @return array{resource, array<string, string>} */
    protected function open(string $path, int $status, ?string $post = null): array {
        $headers = ['Connection: close'];
        if ($this->cookie !== '') {
            $headers[] = 'Cookie: ' . $this->cookie;
        }
        if ($post !== null) {
            $headers[] = 'Content-Type: application/x-www-form-urlencoded';
        }
        $context = stream_context_create(['http' => [
            'method' => $post === null ? 'GET' : 'POST', 'content' => $post ?? '',
            'header' => $headers, 'ignore_errors' => true, 'follow_location' => 0, 'timeout' => 5,
        ]]);
        $stream = fopen($this->url . $path, 'r', false, $context);
        $this->assertIsResource($stream);
        $lines = stream_get_meta_data($stream)['wrapper_data'];
        $statusLine = array_shift($lines);
        $logTail = is_file($this->serverLog) ? "\n" . (string) file_get_contents($this->serverLog) : '';
        $this->assertStringContainsString(" $status ", $statusLine, $path . $logTail);
        $response = [];
        foreach ($lines as $line) {
            [$name, $value] = explode(': ', $line, 2);
            $response[strtolower($name)] = $value;
        }
        if (isset($response['set-cookie'])) {
            $this->assertStringStartsWith('SID=', $response['set-cookie']);
            $this->cookie = explode(';', $response['set-cookie'])[0];
        }
        return [$stream, $response];
    }

    protected function request(string $path, int $status, ?string $post = null): array {
        [$stream, $headers] = $this->open($path, $status, $post);
        $body = stream_get_contents($stream);
        fclose($stream);
        return [$body, $headers];
    }
}
