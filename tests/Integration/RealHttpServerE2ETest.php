<?php
declare(strict_types=1);

namespace PFrame\Tests\Integration;

use PHPUnit\Framework\TestCase;

final class RealHttpServerE2ETest extends TestCase {
    private string $dir = '';
    private string $serverLog = '';
    private string $url = '';
    private \PDO $db;
    private string $cookie = '';
    /** @var resource|false|null */
    private $server;

    protected function setUp(): void {
        $this->dir = sys_get_temp_dir() . '/pframe-http-' . bin2hex(random_bytes(8));
        $this->assertTrue(mkdir($this->dir, 0700));
        $this->serverLog = $this->dir . '/server.log';
        $this->db = new \PDO('sqlite:' . $this->dir . '/sessions.sqlite');
        $this->db->exec((string) file_get_contents(dirname(__DIR__, 2) . '/db/sessions.sqlite.sql'));
        $env = ['PATH' => (string) getenv('PATH')];
        foreach (['TZ', 'PHP_INI_SCAN_DIR'] as $var) {
            $val = getenv($var);
            if ($val !== false) {
                $env[$var] = $val;
            }
        }
        $this->server = proc_open(
            [PHP_BINARY, '-d', 'apc.enabled=0', '-d', 'output_buffering=0', '-d', 'session.name=SID',
                '-S', '127.0.0.1:0', dirname(__DIR__) . '/fixtures/http-router.php'],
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
        $serverLogContent = ($this->serverLog !== '' && is_file($this->serverLog))
            ? (string) file_get_contents($this->serverLog)
            : '';
        if (is_resource($this->server)) {
            proc_terminate($this->server);
            proc_close($this->server);
            $this->server = null;
        }
        unset($this->db);
        if ($this->dir !== '' && is_dir($this->dir)) {
            foreach (new \FilesystemIterator($this->dir) as $file) {
                unlink($file->getPathname());
            }
            rmdir($this->dir);
        }
        if ($serverLogContent !== '') {
            $this->assertDoesNotMatchRegularExpression('/PHP (Warning|Deprecated|Fatal error|Parse error):/', $serverLogContent);
        }
    }

    /** @return array{resource, array<string, string>} */
    private function open(string $path, int $status, ?string $post = null): array {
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

    private function request(string $path, int $status, ?string $post = null): array {
        [$stream, $headers] = $this->open($path, $status, $post);
        $body = stream_get_contents($stream);
        fclose($stream);
        return [$body, $headers];
    }

    public function testSessionAndCsrfAcrossRequestsAndEventReplay(): void {
        [$body, $headers] = $this->request('/form/17', 200);
        $this->assertStringStartsWith('application/json', $headers['content-type']);
        $this->assertStringContainsString('HttpOnly', $headers['set-cookie']);
        $this->assertStringContainsString('SameSite=Lax', $headers['set-cookie']);
        $form = json_decode($body, true, flags: JSON_THROW_ON_ERROR);
        $this->assertSame('17', $form['id']);
        $post = http_build_query(['csrf_token' => $form['token']]);
        $original = $this->cookie;
        $this->assertSame([rawurldecode(substr($original, 4))], $this->sessionIds());
        [, $denied] = $this->request('/login', 403, '');
        $this->assertSame($original, $this->cookie);
        $this->request('/account', 302);
        [$body] = $this->request('/login', 200, $post);
        $this->assertSame(['user' => 42], json_decode($body, true, flags: JSON_THROW_ON_ERROR));
        $this->assertNotSame($original, $this->cookie);
        $this->assertSame([rawurldecode(substr($this->cookie, 4))], $this->sessionIds());

        [$html, $headers] = $this->request('/account', 200);
        $this->assertStringStartsWith('text/html', $headers['content-type']);
        $this->assertSame('DENY', $headers['x-frame-options']);
        $this->assertStringContainsString("script-src 'self';", $headers['content-security-policy']);
        $this->assertStringContainsString('Welcome', $html);
        $this->assertSame('<p></p>', $this->request('/account', 200)[0]);
        [, $redirect] = $this->request('/revoke', 302, $post);
        $this->assertSame('/account', $redirect['location']);
        $this->assertSame([], $this->sessionIds());
        $revoked = $this->cookie;
        [, $guest] = $this->request('/account', 302);
        $this->assertSame('/login', $guest['location']);
        $this->assertNotSame($revoked, $this->cookie);
        $this->assertSame([rawurldecode(substr($this->cookie, 4))], $this->sessionIds());

        $stats = json_decode($this->events('stats', '--json'), true, flags: JSON_THROW_ON_ERROR);
        $this->assertSame(8, $stats['actions']['http/request']);
        $this->assertSame(1, $stats['actions']['auth/csrf_failed']);
        $replay = $this->events('replay', '--request=' . $denied['x-request-id']);
        $this->assertStringContainsString('auth/csrf_failed', $replay);
        $this->assertStringContainsString('POST /login 403', $replay);
        $this->assertStringNotContainsString('POST /login 200', $replay);
    }

    public function testBodyLimitRateLimitAndStreaming(): void {
        $this->request('/login', 403, str_repeat('x', 128));
        $this->request('/login', 413, str_repeat('x', 129));
        $this->assertSame('allowed', $this->request('/limited', 200)[0]);
        [, $limited] = $this->request('/limited', 429);
        $this->assertGreaterThan(0, (int) $limited['retry-after']);

        $gate = fopen($this->dir . '/stream.lock', 'w');
        $this->assertTrue(flock($gate, LOCK_EX));
        try {
            [$stream, $headers] = $this->open('/stream', 200);
            $this->assertStringStartsWith('text/event-stream', $headers['content-type']);
            $this->assertSame("data: first\n", fgets($stream));
            $this->assertSame("\n", fgets($stream));
        } finally {
            fclose($gate);
        }
        $this->assertSame("data: last\n\n", stream_get_contents($stream));
        fclose($stream);
    }

    private function sessionIds(): array {
        return $this->db->query('SELECT session_id FROM sessions')->fetchAll(\PDO::FETCH_COLUMN);
    }

    private function events(string $command, string $option): string {
        $args = [PHP_BINARY, dirname(__DIR__, 2) . '/bin/events', $command, $this->dir, $option, '--from=' . date('Y-m-d', strtotime('yesterday')), '--to=' . date('Y-m-d')];
        exec(implode(' ', array_map('escapeshellarg', $args)), $lines, $code);
        $this->assertSame(0, $code);
        return implode("\n", $lines);
    }
}
