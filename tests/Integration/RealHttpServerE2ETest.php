<?php
declare(strict_types=1);

namespace PFrame\Tests\Integration;

final class RealHttpServerE2ETest extends HttpServerTestCase {
    protected const string ROUTER = 'http-router.php';

    private \PDO $db;

    protected function setUp(): void {
        parent::setUp();
        $this->db = new \PDO('sqlite:' . $this->dir . '/sessions.sqlite');
        $this->db->exec((string) file_get_contents(dirname(__DIR__, 2) . '/db/sessions.sqlite.sql'));
    }

    protected function tearDown(): void {
        $serverLogContent = is_file($this->serverLog) ? (string) file_get_contents($this->serverLog) : '';
        unset($this->db);
        parent::tearDown();
        if ($serverLogContent !== '') {
            $this->assertDoesNotMatchRegularExpression('/PHP (Warning|Deprecated|Fatal error|Parse error):/', $serverLogContent);
        }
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
