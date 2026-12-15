<?php
declare(strict_types=1);

namespace PFrame\Tests\Unit;

use PFrame\Request;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\TestCase;

class RequestTest extends TestCase {
    protected function tearDown(): void {
        $_SERVER = [];
        $_GET = [];
        $_POST = [];
        $_COOKIE = [];
        $_FILES = [];
    }

    public function testFromGlobals(): void {
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REQUEST_URI'] = '/test?foo=bar';
        $_SERVER['REMOTE_ADDR'] = '127.0.0.1';
        $_SERVER['HTTP_X_REQUESTED_WITH'] = 'XMLHttpRequest';
        $_SERVER['CONTENT_TYPE'] = 'application/json';
        $_GET = ['foo' => 'bar'];
        $_POST = [];

        $req = Request::fromGlobals();

        $this->assertSame('GET', $req->method);
        $this->assertSame('/test', $req->path);
        $this->assertSame('bar', $req->query('foo'));
        $this->assertSame('127.0.0.1', $req->ip);
        $this->assertSame('application/json', $req->header('content-type'));
        $this->assertTrue($req->isAjax());
    }

    public function testFromGlobalsIgnoresNonStringServerValues(): void {
        $_SERVER['REQUEST_METHOD'] = ['POST'];
        $_SERVER['REQUEST_URI'] = ['/unsafe'];
        $_SERVER['REMOTE_ADDR'] = ['127.0.0.1'];
        $_SERVER['HTTP_X_CUSTOM'] = ['value'];
        $_SERVER['CONTENT_TYPE'] = ['application/json'];

        $request = Request::fromGlobals();

        $this->assertSame('GET', $request->method);
        $this->assertSame('/', $request->path);
        $this->assertSame('', $request->ip);
        $this->assertNull($request->header('X-Custom'));
        $this->assertNull($request->header('Content-Type'));
    }

    public function testFromGlobalsTrustedProxiesUsesForwardedFor(): void {
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REQUEST_URI'] = '/';
        $_SERVER['REMOTE_ADDR'] = '10.0.0.1';
        $_SERVER['HTTP_X_FORWARDED_FOR'] = '203.0.113.5, 10.0.0.1';

        $req = Request::fromGlobalsWithProxies(['10.0.0.1']);
        $this->assertSame('203.0.113.5', $req->ip);
        $this->assertTrue($req->trustedProxiesResolved);
        $this->assertSame(['10.0.0.1'], $req->trustedProxies);
    }

    public function testFromGlobalsTrustedProxyHostnameUsesForwardedFor(): void {
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REQUEST_URI'] = '/';
        $_SERVER['REMOTE_ADDR'] = '127.0.0.1';
        $_SERVER['HTTP_X_FORWARDED_FOR'] = '203.0.113.5, 127.0.0.1';

        $req = Request::fromGlobalsWithProxies(['localhost']);
        $this->assertSame('203.0.113.5', $req->ip);
    }

    #[Group('apcu')]
    public function testTrustedProxyHostnameCacheServesKnownRemoteAddress(): void {
        $key = $this->trustedProxyCacheKey(['localhost']);
        apcu_store($key, ['localhost' => ['10.9.9.9']], 60);
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REQUEST_URI'] = '/';
        $_SERVER['REMOTE_ADDR'] = '10.9.9.9';
        $_SERVER['HTTP_X_FORWARDED_FOR'] = '203.0.113.5';

        $req = Request::fromGlobalsWithProxies(['localhost']);

        $this->assertSame('203.0.113.5', $req->ip);
        $this->assertSame(['10.9.9.9'], $req->trustedProxies);
        $this->assertSame(['192.0.2.1', '10.9.9.9'], Request::resolveTrustedProxies(['192.0.2.1', 'localhost'], '192.0.2.1'));
    }

    #[Group('apcu')]
    public function testTrustedProxyHostnameCacheIgnoresMalformedEntry(): void {
        $key = $this->trustedProxyCacheKey(['localhost']);
        apcu_store($key, ['127.0.0.1'], 60);

        $this->assertSame(['127.0.0.1'], Request::resolveTrustedProxies(['localhost'], '127.0.0.1'));
        $this->assertSame(['localhost' => ['127.0.0.1']], apcu_fetch($key));
    }

    public function testResolveTrustedProxiesKeepsConfiguredOrderAndSkipsBlanks(): void {
        $this->assertSame(
            ['127.0.0.1', '192.0.2.1'],
            Request::resolveTrustedProxies([' localhost ', '', '192.0.2.1', '127.0.0.1', 'invalid host!']),
        );
        $this->assertSame(
            ['192.0.2.1', '127.0.0.1'],
            Request::resolveTrustedProxies(['192.0.2.1', 'localhost']),
        );
    }

    #[Group('apcu')]
    public function testTrustedProxyHostnameCacheIsRefreshedForUnknownRemoteAddress(): void {
        $key = $this->trustedProxyCacheKey(['localhost']);
        apcu_store($key, ['localhost' => ['10.9.9.9']], 60);

        $this->assertSame(['127.0.0.1'], Request::resolveTrustedProxies(['localhost'], '127.0.0.1'));
        $this->assertSame(['localhost' => ['127.0.0.1']], apcu_fetch($key));

        apcu_store($key, ['localhost' => ['10.9.9.9']], 60);
        $this->assertSame(['127.0.0.1'], Request::resolveTrustedProxies(['localhost'], '198.51.100.7'));
        $this->assertSame(['localhost' => ['127.0.0.1']], apcu_fetch($key));
    }

    #[Group('apcu')]
    public function testTrustedProxyHostnameCacheIsSkippedWithoutRemoteAddress(): void {
        $key = $this->trustedProxyCacheKey(['localhost']);
        apcu_store($key, ['localhost' => ['10.9.9.9']], 60);

        $this->assertSame(['127.0.0.1'], Request::resolveTrustedProxies(['localhost']));
        $this->assertSame(['localhost' => ['10.9.9.9']], apcu_fetch($key));
    }

    /** @param list<string> $hosts */
    private function trustedProxyCacheKey(array $hosts): string {
        if (!function_exists('apcu_enabled') || !apcu_enabled()) {
            $this->markTestSkipped('Trusted proxy cache requires APCu (apc.enable_cli=1).');
        }
        apcu_clear_cache();

        return 'pframe:trusted_proxies:' . md5(implode("\0", $hosts));
    }

    public function testFromGlobalsUntrustedProxyIgnoresForwardedFor(): void {
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REQUEST_URI'] = '/';
        $_SERVER['REMOTE_ADDR'] = '198.51.100.10';
        $_SERVER['HTTP_X_FORWARDED_FOR'] = '203.0.113.9';

        $req = Request::fromGlobalsWithProxies(['10.0.0.1']);
        $this->assertSame('198.51.100.10', $req->ip);
    }

    public function testFromGlobalsTrustedProxySkipsInvalidForwardedFor(): void {
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REQUEST_URI'] = '/';
        $_SERVER['REMOTE_ADDR'] = '10.0.0.1';
        $_SERVER['HTTP_X_FORWARDED_FOR'] = 'bad-ip, 203.0.113.10';

        $req = Request::fromGlobalsWithProxies(['10.0.0.1']);
        $this->assertSame('203.0.113.10', $req->ip);
    }

    public function testFromGlobalsTrustedProxyIgnoresSpoofedLeftmostForwardedFor(): void {
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REQUEST_URI'] = '/';
        $_SERVER['REMOTE_ADDR'] = '10.0.0.1';
        $_SERVER['HTTP_X_FORWARDED_FOR'] = '1.1.1.1, 203.0.113.10, 10.0.0.1';

        $req = Request::fromGlobalsWithProxies(['10.0.0.1']);
        $this->assertSame('203.0.113.10', $req->ip);
    }

    public function testFromGlobalsTrustedProxyInvalidRealIpFallsBack(): void {
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REQUEST_URI'] = '/';
        $_SERVER['REMOTE_ADDR'] = '10.0.0.1';
        $_SERVER['HTTP_X_REAL_IP'] = 'bad-ip';

        $req = Request::fromGlobalsWithProxies(['10.0.0.1']);
        $this->assertSame('10.0.0.1', $req->ip);
    }

    public function testManualConstruction(): void {
        $req = new Request(
            method: 'POST',
            path: '/submit',
            query: ['a' => '1'],
            post: ['name' => 'Joe'],
            headers: ['Content-Type' => 'application/json'],
            cookies: ['sid' => 'x'],
            files: ['f' => ['name' => 'a.txt']],
            ip: '10.0.0.1',
        );

        $this->assertSame('POST', $req->method);
        $this->assertSame('/submit', $req->path);
        $this->assertSame('1', $req->query('a'));
        $this->assertSame('Joe', $req->post('name'));
        $this->assertSame('application/json', $req->header('Content-Type'));
        $this->assertSame('x', $req->cookie('sid'));
        $this->assertSame('a.txt', $req->file('f')['name']);
        $this->assertTrue($req->isPost());
        $this->assertFalse($req->isAjax());
    }

    public function testConstructorNormalizesMethodForAllRequestConsumers(): void {
        $post = new Request(method: 'post', path: '/submit');
        $this->assertSame('POST', $post->method);
        $this->assertTrue($post->isPost());

        $get = new Request(method: 'get', path: '/');
        $this->assertSame('GET', $get->method);
        $this->assertTrue($get->isGet());

        $this->assertSame('HEAD', (new Request(method: 'head', path: '/'))->method);
    }

    public function testParamsSetByRouter(): void {
        $req = new Request(method: 'GET', path: '/o/test-slug');
        $req->setParams(['slug' => 'test-slug']);
        $this->assertSame('test-slug', $req->param('slug'));
        $this->assertNull($req->param('missing'));
    }

    public function testOnly(): void {
        $req = new Request(method: 'POST', path: '/', post: ['a' => '1', 'b' => '2', 'c' => '3']);
        $result = $req->only(['a', 'c', 'missing']);
        $this->assertSame(['a' => '1', 'c' => '3', 'missing' => null], $result);
    }

    public function testJsonBody(): void {
        $req = new Request(method: 'POST', path: '/', body: '{"a":1}');
        $this->assertSame(['a' => 1], $req->jsonBody());

        $invalid = new Request(method: 'POST', path: '/', body: 'x');
        $this->assertNull($invalid->jsonBody());

        $empty = new Request(method: 'POST', path: '/');
        $this->assertNull($empty->jsonBody());
    }

    public function testBodyStreamDetectsLimitPlusOneWithoutRetainingMultipart(): void {
        $method = new \ReflectionMethod(Request::class, 'readBodyStream');
        $stream = fopen('php://memory', 'w+b');
        $this->assertIsResource($stream);
        fwrite($stream, '123456');
        rewind($stream);

        $tooLarge = $method->invoke(null, $stream, 5, true);
        $this->assertSame(['body' => '', 'too_large' => true], $tooLarge);
        fclose($stream);

        $multipart = fopen('php://memory', 'w+b');
        $this->assertIsResource($multipart);
        fwrite($multipart, '12345');
        rewind($multipart);
        $notCaptured = $method->invoke(null, $multipart, 5, false);
        $this->assertSame(['body' => '', 'too_large' => false], $notCaptured);
        fclose($multipart);

        $disabled = fopen('php://memory', 'w+b');
        $this->assertIsResource($disabled);
        fwrite($disabled, 'x');
        rewind($disabled);
        $body = $method->invoke(null, $disabled, 0, true);
        $this->assertSame(['body' => '', 'too_large' => true], $body);
        fclose($disabled);

        $requestMethod = new \ReflectionMethod(Request::class, 'readRequestBodyStream');
        foreach ([[], ['Content-Length' => '2'], ['Content-Length' => 'invalid']] as $headers) {
            $untrustedLength = fopen('php://memory', 'w+b');
            $this->assertIsResource($untrustedLength);
            fwrite($untrustedLength, '123456');
            rewind($untrustedLength);
            $result = $requestMethod->invoke(null, $untrustedLength, $headers, 5, 100);
            $this->assertSame(['body' => '', 'too_large' => true], $result);
            fclose($untrustedLength);
        }

        foreach ([
            [['Content-Type' => 'application/json', 'Content-Length' => '6'], 100, true],
            [['Content-Type' => 'multipart/form-data; boundary=test', 'Content-Length' => '6'], 6, false],
            [['Content-Type' => 'multipart/form-data; boundary=test', 'Content-Length' => '7'], 6, true],
        ] as [$headers, $multipartLimit, $expectedTooLarge]) {
            $typed = fopen('php://memory', 'w+b');
            $this->assertIsResource($typed);
            fwrite($typed, '123456');
            rewind($typed);
            $result = $requestMethod->invoke(null, $typed, $headers, 5, $multipartLimit);
            $this->assertSame('', $result['body']);
            $this->assertSame($expectedTooLarge, $result['too_large']);
            fclose($typed);
        }

        $multipartWithoutLength = fopen('php://memory', 'w+b');
        $this->assertIsResource($multipartWithoutLength);
        fwrite($multipartWithoutLength, '123456');
        rewind($multipartWithoutLength);
        $result = $requestMethod->invoke(
            null,
            $multipartWithoutLength,
            ['Content-Type' => 'Multipart/Form-Data; boundary=test'],
            5,
            6,
        );
        $this->assertSame(['body' => '', 'too_large' => false], $result);
        fclose($multipartWithoutLength);
    }

    public function testHeaderLookupCaseInsensitiveWithManualHeaders(): void {
        $request = new Request('GET', '/', headers: ['x-custom-header' => 'value']);
        $this->assertSame('value', $request->header('X-Custom-Header'));
        $this->assertSame('value', $request->header('x-custom-header'));
    }
}
