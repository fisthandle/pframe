<?php
/**
 * PFrame — PHP 8.4+ micro-framework
 * Single-file, zero dependencies
 *
 * Usage: require 'PFrame.php'; class P1 extends \PFrame\Base {}
 */
declare(strict_types=1);

namespace PFrame {

    /** @phpstan-consistent-constructor */
    class HttpException extends \RuntimeException {
        /** @param array<string, string> $headers */
        public function __construct(
            public readonly int $statusCode,
            string $message = '',
            ?\Throwable $previous = null,
            public readonly array $headers = [],
        ) {
            parent::__construct($message, $statusCode, $previous);
        }

        public static function notFound(string $msg = 'Not Found'): static {
            return new static(404, $msg);
        }

        public static function forbidden(string $msg = 'Forbidden'): static {
            return new static(403, $msg);
        }

        public static function unauthorized(string $msg = 'Unauthorized'): static {
            return new static(401, $msg);
        }

        /** @param list<string> $allowed */
        public static function methodNotAllowed(array $allowed, string $msg = 'Method Not Allowed'): static {
            $methods = [];
            foreach ($allowed as $method) {
                $m = strtoupper((string) $method);
                if (!isset($methods[$m])) {
                    $methods[$m] = true;
                }
            }
            $allow = implode(', ', array_keys($methods));
            return new static(405, $msg, null, ['Allow' => $allow]);
        }
    }

    /** Timeout blokady sesji: 503 z Retry-After zamiast pracy na pustej sesji. */
    class SessionLockException extends HttpException {
        public const RETRY_AFTER_SECONDS = 3;

        public static function timeout(): static {
            return new static(
                503,
                'Serwer jest zajęty innym żądaniem tej sesji, spróbuj ponownie.',
                null,
                ['Retry-After' => (string) self::RETRY_AFTER_SECONDS],
            );
        }
    }

    /** @phpstan-consistent-constructor */
    class Request {
        public const DEFAULT_MAX_BODY_BYTES = 8_388_608;
        private const PROXY_CACHE_SECONDS = 60;

        /** @var array<string, mixed> */
        private array $params = [];
        public readonly string $method;
        /** @var array<string, string> */
        public readonly array $headers;
        private bool $jsonBodyParsed = false;
        /** @var array<string|int, mixed>|null */
        private ?array $jsonBodyCache = null;

        /**
         * @param array<string, mixed> $query
         * @param array<string, mixed> $post
         * @param array<string, mixed> $server
         * @param array<string, string> $headers
         * @param array<string, mixed> $cookies
         * @param array<string, mixed> $files
         * @param list<string> $trustedProxies
         */
        public function __construct(
            string $method,
            public readonly string $path,
            public readonly array $query = [],
            public readonly array $post = [],
            public readonly array $server = [],
            array $headers = [],
            public readonly array $cookies = [],
            public readonly array $files = [],
            public readonly string $ip = '',
            public readonly string $body = '',
            public readonly bool $bodyTooLarge = false,
            public readonly array $trustedProxies = [],
            public readonly bool $trustedProxiesResolved = false,
        ) {
            $this->method = strtoupper($method);
            $normalized = [];
            foreach ($headers as $k => $v) {
                $normalized[ucwords(strtolower((string) $k), '-')] = (string) $v;
            }
            $this->headers = $normalized;
        }

        public static function fromGlobals(
            int $maxBodyBytes = self::DEFAULT_MAX_BODY_BYTES,
            ?int $maxMultipartBodyBytes = null,
        ): static {
            return self::buildFromGlobals(
                self::serverString($_SERVER, 'REMOTE_ADDR'),
                maxBodyBytes: $maxBodyBytes,
                maxMultipartBodyBytes: $maxMultipartBodyBytes,
            );
        }

        /** @param list<string> $trustedProxies */
        public static function fromGlobalsWithProxies(
            array $trustedProxies = [],
            int $maxBodyBytes = self::DEFAULT_MAX_BODY_BYTES,
            ?int $maxMultipartBodyBytes = null,
        ): static {
            $headers = self::parseServerHeaders($_SERVER);
            $trustedProxies = self::resolveTrustedProxies($trustedProxies, self::serverString($_SERVER, 'REMOTE_ADDR'));
            return self::buildFromGlobals(
                self::resolveIp($_SERVER, $trustedProxies),
                $headers,
                $maxBodyBytes,
                $maxMultipartBodyBytes,
                $trustedProxies,
                true,
            );
        }

        /**
         * Z podanym `$remoteAddr` i włączonym APCu adresy nazw hostów są pamiętane przez 60 s.
         *
         * @param list<string> $trustedProxies
         * @return list<string>
         */
        public static function resolveTrustedProxies(array $trustedProxies, ?string $remoteAddr = null): array {
            $entries = [];
            $hosts = [];
            $remoteIsLiteral = false;
            foreach ($trustedProxies as $proxy) {
                $proxy = trim($proxy);
                if ($proxy === '') {
                    continue;
                }
                $entries[] = $proxy;
                if (!filter_var($proxy, FILTER_VALIDATE_IP)) {
                    $hosts[] = $proxy;
                } elseif ($proxy === $remoteAddr) {
                    $remoteIsLiteral = true;
                }
            }

            $addresses = $hosts === [] ? [] : self::resolveHostnames($hosts, $remoteAddr, $remoteIsLiteral);
            $resolved = [];
            foreach ($entries as $proxy) {
                foreach ($addresses[$proxy] ?? [$proxy] as $ip) {
                    $resolved[$ip] = true;
                }
            }

            return array_keys($resolved);
        }

        /**
         * Zapamiętane adresy obowiązują tylko wtedy, gdy zawierają `$remoteAddr` (albo jest on literalnym IP z konfiguracji).
         * Każdy inny adres wymusza świeże zapytanie DNS, więc zmiana IP proxy działa od pierwszego żądania.
         *
         * @param non-empty-list<string> $hosts
         * @return array<array-key, list<string>> adresy według nazwy hosta
         */
        private static function resolveHostnames(array $hosts, ?string $remoteAddr, bool $remoteIsLiteral): array {
            $cacheKey = $remoteAddr !== null && function_exists('apcu_enabled') && apcu_enabled()
                ? 'pframe:trusted_proxies:' . md5(implode("\0", $hosts))
                : null;
            if ($cacheKey !== null) {
                $cached = self::cachedHostAddresses(apcu_fetch($cacheKey), $hosts);
                if ($cached !== null && ($remoteIsLiteral || in_array($remoteAddr, array_merge(...array_values($cached)), true))) {
                    return $cached;
                }
            }

            $addresses = [];
            foreach ($hosts as $host) {
                $addresses[$host] = array_values(array_unique(self::resolveHostname($host)));
            }
            if ($cacheKey !== null) {
                apcu_store($cacheKey, $addresses, self::PROXY_CACHE_SECONDS);
            }

            return $addresses;
        }

        /**
         * @param non-empty-list<string> $hosts
         * @return array<array-key, list<string>>|null
         */
        private static function cachedHostAddresses(mixed $cached, array $hosts): ?array {
            if (!is_array($cached)) {
                return null;
            }
            $addresses = [];
            foreach ($hosts as $host) {
                $ips = $cached[$host] ?? null;
                if (!is_array($ips)) {
                    return null;
                }
                $addresses[$host] = array_values(array_filter($ips, 'is_string'));
            }

            return $addresses;
        }

        /**
         * @return list<string>
         */
        private static function resolveHostname(string $host): array {
            if (!preg_match('/^[A-Za-z0-9_.-]+$/D', $host)) {
                return [];
            }

            $addresses = gethostbynamel($host);
            if (!is_array($addresses)) {
                return [];
            }

            return array_values(array_filter($addresses, static fn(string $ip): bool => filter_var($ip, FILTER_VALIDATE_IP) !== false));
        }

        /**
         * @param array<string, string>|null $headers
         * @param list<string> $trustedProxies
         */
        private static function buildFromGlobals(
            string $ip,
            ?array $headers = null,
            int $maxBodyBytes = self::DEFAULT_MAX_BODY_BYTES,
            ?int $maxMultipartBodyBytes = null,
            array $trustedProxies = [],
            bool $trustedProxiesResolved = false,
        ): static {
            $uri = self::serverString($_SERVER, 'REQUEST_URI', '/');
            $path = parse_url($uri, PHP_URL_PATH) ?: '/';
            $headers ??= self::parseServerHeaders($_SERVER);
            $body = self::readRequestBody(
                $headers,
                max(0, $maxBodyBytes),
                max(0, $maxMultipartBodyBytes ?? $maxBodyBytes),
            );

            return new static(
                method: self::serverString($_SERVER, 'REQUEST_METHOD', 'GET'),
                path: (string) $path,
                query: $_GET,
                post: $_POST,
                server: $_SERVER,
                headers: $headers,
                cookies: $_COOKIE,
                files: $_FILES,
                ip: $ip,
                body: $body['body'],
                bodyTooLarge: $body['too_large'],
                trustedProxies: $trustedProxies,
                trustedProxiesResolved: $trustedProxiesResolved,
            );
        }

        /**
         * @param array<string, string> $headers
         * @return array{body: string, too_large: bool}
         */
        private static function readRequestBody(
            array $headers,
            int $maxBodyBytes,
            int $maxMultipartBodyBytes,
        ): array {
            $stream = @fopen('php://input', 'rb');
            if ($stream === false) {
                return ['body' => '', 'too_large' => false];
            }

            try {
                return self::readRequestBodyStream($stream, $headers, $maxBodyBytes, $maxMultipartBodyBytes);
            } finally {
                fclose($stream);
            }
        }

        /**
         * @param resource $stream
         * @param array<string, string> $headers
         * @return array{body: string, too_large: bool}
         */
        private static function readRequestBodyStream(
            $stream,
            array $headers,
            int $maxBodyBytes,
            int $maxMultipartBodyBytes,
        ): array {
            $contentType = strtolower(trim(explode(';', (string) ($headers['Content-Type'] ?? ''), 2)[0]));
            $multipart = $contentType === 'multipart/form-data';
            $limit = $multipart ? $maxMultipartBodyBytes : $maxBodyBytes;
            $contentLength = trim((string) ($headers['Content-Length'] ?? ''));
            if (ctype_digit($contentLength) && (int) $contentLength > $limit) {
                return ['body' => '', 'too_large' => true];
            }

            return self::readBodyStream($stream, $limit, !$multipart);
        }

        /**
         * @param resource $stream
         * @return array{body: string, too_large: bool}
         */
        private static function readBodyStream($stream, int $maxBodyBytes, bool $capture): array {
            if ($maxBodyBytes === 0) {
                $byte = fread($stream, 1);
                return ['body' => '', 'too_large' => is_string($byte) && $byte !== ''];
            }

            $body = '';
            $read = 0;
            while (!feof($stream) && $read <= $maxBodyBytes) {
                $length = max(1, min(8192, ($maxBodyBytes + 1) - $read));
                $chunk = fread($stream, $length);
                if ($chunk === false || $chunk === '') {
                    break;
                }
                $read += strlen($chunk);
                if ($capture) {
                    $body .= $chunk;
                }
            }

            if ($read > $maxBodyBytes) {
                return ['body' => '', 'too_large' => true];
            }
            return ['body' => $capture ? $body : '', 'too_large' => false];
        }

        /**
         * @param array<string, mixed> $server
         * @return array<string, string>
         */
        private static function parseServerHeaders(array $server): array {
            $headers = [];
            foreach ($server as $key => $value) {
                if (!str_starts_with($key, 'HTTP_')) {
                    continue;
                }
                if (!is_string($value)) {
                    continue;
                }
                $name = str_replace('_', '-', substr($key, 5));
                $headers[ucwords(strtolower($name), '-')] = $value;
            }
            if (isset($server['CONTENT_TYPE']) && is_string($server['CONTENT_TYPE'])) {
                $headers['Content-Type'] = $server['CONTENT_TYPE'];
            }
            if (isset($server['CONTENT_LENGTH']) && is_string($server['CONTENT_LENGTH'])) {
                $headers['Content-Length'] = $server['CONTENT_LENGTH'];
            }
            return $headers;
        }

        /** @param array<string, mixed> $server */
        private static function serverString(array $server, string $key, string $default = ''): string {
            $value = $server[$key] ?? $default;
            return is_string($value) ? $value : $default;
        }

        /**
         * @param array<string, mixed> $server
         * @param list<string> $trustedProxies
         */
        private static function resolveIp(array $server, array $trustedProxies): string {
            $remoteAddr = self::serverString($server, 'REMOTE_ADDR');
            if ($remoteAddr === '') {
                return '';
            }

            if ($trustedProxies === [] || !in_array($remoteAddr, $trustedProxies, true)) {
                return $remoteAddr;
            }

            $xff = self::serverString($server, 'HTTP_X_FORWARDED_FOR');
            if ($xff !== '') {
                foreach (array_reverse(array_map('trim', explode(',', $xff))) as $ip) {
                    if ($ip === '' || in_array($ip, $trustedProxies, true)) {
                        continue;
                    }
                    if (filter_var($ip, FILTER_VALIDATE_IP)) {
                        return $ip;
                    }
                }
            }

            $realIp = self::serverString($server, 'HTTP_X_REAL_IP');
            if ($realIp !== '' && filter_var($realIp, FILTER_VALIDATE_IP)) {
                return $realIp;
            }

            return $remoteAddr;
        }

        public function query(string $key, mixed $default = null): mixed {
            return $this->query[$key] ?? $default;
        }

        public function post(string $key, mixed $default = null): mixed {
            return $this->post[$key] ?? $default;
        }

        public function cookie(string $key, mixed $default = null): mixed {
            return $this->cookies[$key] ?? $default;
        }

        public function file(string $key, mixed $default = null): mixed {
            return $this->files[$key] ?? $default;
        }

        public function header(string $name, ?string $default = null): ?string {
            return $this->headers[ucwords(strtolower($name), '-')] ?? $default;
        }

        public function param(string $key, mixed $default = null): mixed {
            return $this->params[$key] ?? $default;
        }

        /** @param array<string, mixed> $params */
        public function setParams(array $params): void {
            $this->params = $params;
        }

        /**
         * @param list<string> $keys
         * @return array<string, mixed>
         */
        public function only(array $keys): array {
            $merged = array_merge($this->query, $this->post);
            $out = [];
            foreach ($keys as $key) {
                $out[$key] = $merged[$key] ?? null;
            }
            return $out;
        }

        public function isPost(): bool {
            return $this->method === 'POST';
        }

        public function isGet(): bool {
            return $this->method === 'GET';
        }

        public function isAjax(): bool {
            return strtolower($this->header('X-Requested-With') ?? '') === 'xmlhttprequest';
        }

        /** @return array<string|int, mixed>|null */
        public function jsonBody(): ?array {
            if ($this->jsonBodyParsed) {
                return $this->jsonBodyCache;
            }

            $this->jsonBodyParsed = true;
            if ($this->body === '') {
                return null;
            }

            $decoded = json_decode($this->body, true);
            $this->jsonBodyCache = is_array($decoded) ? $decoded : null;
            return $this->jsonBodyCache;
        }
    }

    /** @phpstan-consistent-constructor */
    class Response {
        /** @param array<string, string> $headers */
        public function __construct(
            public string $body = '',
            public int $status = 200,
            public array $headers = [],
            public ?string $filePath = null,
        ) {
        }

        public static function html(string $body, int $status = 200): static {
            return new static($body, $status, ['Content-Type' => 'text/html; charset=UTF-8']);
        }

        public static function json(mixed $data, int $status = 200): static {
            return new static(
                json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE),
                $status,
                ['Content-Type' => 'application/json'],
            );
        }

        public static function redirect(string $url, int $status = 302): static {
            $url = ltrim($url, " \t\n\r\0\x0B");

            if (str_contains($url, '\\') || preg_match('/[\x00-\x1F\x7F]/', $url)) {
                throw new \InvalidArgumentException('External redirect not allowed: ' . $url);
            }

            if (str_starts_with($url, '//')) {
                throw new \InvalidArgumentException('External redirect not allowed: ' . $url);
            }

            if (!str_starts_with($url, '/')) {
                $parts = parse_url($url);
                if ($parts === false) {
                    throw new \InvalidArgumentException('Invalid redirect URL.');
                }
                if (isset($parts['scheme'])) {
                    if (!in_array(strtolower($parts['scheme']), ['http', 'https'], true) || !isset($parts['host'])) {
                        throw new \InvalidArgumentException('External redirect not allowed: ' . $url);
                    }
                }

                if (isset($parts['host'])) {
                    $currentHostValue = $_SERVER['HTTP_HOST'] ?? '';
                    $currentHost = is_string($currentHostValue) ? $currentHostValue : '';
                    if ($currentHost === '') {
                        throw new \InvalidArgumentException('External redirect not allowed: ' . $url);
                    }
                    $normalizedCurrentHost = parse_url('http://' . $currentHost, PHP_URL_HOST);
                    if (!is_string($normalizedCurrentHost) || strcasecmp($parts['host'], $normalizedCurrentHost) !== 0) {
                        throw new \InvalidArgumentException('External redirect not allowed: ' . $url);
                    }
                }
            }
            return new static('', $status, ['Location' => $url]);
        }

        /** @param array<string, string> $headers */
        public static function file(string $path, array $headers = [], int $status = 200): static {
            return new static('', $status, $headers, $path);
        }

        public function send(): void {
            if ($this->filePath !== null && (!is_file($this->filePath) || !is_readable($this->filePath))) {
                throw new \RuntimeException('Response file is not readable: ' . $this->filePath);
            }

            // Po fatalu PHP samo ustawia status 500, a ponowne ustawienie daje od PHP 8.5 ostrzeżenie.
            if (http_response_code() !== $this->status) {
                http_response_code($this->status);
            }
            foreach ($this->headers as $name => $value) {
                header($name . ': ' . $value);
            }
            if ($this->filePath !== null) {
                if (@readfile($this->filePath) === false) {
                    throw new \RuntimeException('Failed to send response file: ' . $this->filePath);
                }
                return;
            }
            echo $this->body;
        }

        public function sendAndExit(): never {
            $app = App::currentInstance();
            $app?->releaseSession();
            if ($app?->performance()->traceEnabled() === true) {
                $app->performance()->measure('response.send', fn() => $this->send());
            } else {
                $this->send();
            }
            exit;
        }
    }

    class SseResponse extends Response {
        private \Closure $callback;

        /**
         * Keep Response constructor compatibility while requiring a callback.
         *
         * @param mixed $body
         * @param array<string, string> $headers
         */
        public function __construct(mixed $body = '', int $status = 200, array $headers = [], ?string $filePath = null) {
            if (!$body instanceof \Closure) {
                throw new \InvalidArgumentException('SseResponse requires callback closure as first argument.');
            }

            parent::__construct('', $status, array_merge([
                'Content-Type' => 'text/event-stream',
                'Cache-Control' => 'no-cache',
                'Connection' => 'keep-alive',
                'X-Accel-Buffering' => 'no',
            ], $headers), $filePath);
            $this->callback = $body;
        }

        public static function json(mixed $data, int $status = 200): static {
            throw new \LogicException('SseResponse does not support json(). Use the callback to send SSE events.');
        }

        public static function html(string $body, int $status = 200): static {
            throw new \LogicException('SseResponse does not support html(). Use the callback to send SSE events.');
        }

        public static function file(string $path, array $headers = [], int $status = 200): static {
            throw new \LogicException('SseResponse does not support file(). Use the callback to send SSE events.');
        }

        public static function redirect(string $url, int $status = 302): static {
            throw new \LogicException('SseResponse does not support redirect(). Use the callback to send SSE events.');
        }

        public function send(): void {
            http_response_code($this->status);
            foreach ($this->headers as $name => $value) {
                header($name . ': ' . $value);
            }
            ($this->callback)();
        }
    }

    class Performance {
        private const MAX_SPANS = 64;
        private const MAX_TRACE_EVENTS = 5000;
        private const MAX_SERVER_TIMING_SPANS = 20;
        public const TRACE_VERSION = 2;

        private int $appStartNs;
        private float $appStartWall;
        private float $phpStartWall;
        private ?float $cpuStartMs;
        private ?float $childrenCpuStartMs;
        private ?string $requestId = null;

        /** @var array<string, array{ms: float, count: int}> */
        private array $spans = [];

        private bool $traceEnabled = false;

        /** @var list<array{id: int, parent: ?int, name: string, at_ms: float, ms: float, cpu_ms?: ?float, mem_kb?: int, details: array<string, int|string|float|null>}> */
        private array $events = [];

        /** @var array<int, array{name: string, start: int|float, parent: ?int, cpu: ?float, mem: int, details: array<string, int|string|float|null>}> */
        private array $activeTraceMeasures = [];
        private int $nextTraceEventId = 0;
        private int $droppedTraceEvents = 0;

        public function __construct() {
            $this->resetRequestState();
        }

        public function resetRequestState(): void {
            $this->appStartNs = hrtime(true);
            $this->appStartWall = microtime(true);
            $this->phpStartWall = $this->resolvePhpStartWall();
            $this->cpuStartMs = $this->cpuMilliseconds();
            $this->childrenCpuStartMs = $this->cpuMilliseconds(children: true);
            $this->requestId = null;
            $this->spans = [];
            $this->events = [];
            $this->activeTraceMeasures = [];
            $this->nextTraceEventId = 0;
            $this->droppedTraceEvents = 0;
        }

        /** Przychodzący `X-Request-ID` (8-64 znaki `[A-Za-z0-9._-]`) albo nowe 16 znaków hex; stały do resetu stanu requestu. */
        public function requestId(): string {
            if ($this->requestId === null) {
                $incoming = $_SERVER['HTTP_X_REQUEST_ID'] ?? null;
                $this->requestId = is_string($incoming) && preg_match('/^[A-Za-z0-9._-]{8,64}$/D', $incoming) === 1
                    ? $incoming
                    : bin2hex(random_bytes(8));
            }
            return $this->requestId;
        }

        public function setTraceEnabled(bool $enabled): void {
            $this->traceEnabled = $enabled;
            if (!$enabled) {
                $this->events = [];
                $this->activeTraceMeasures = [];
            }
        }

        public function traceEnabled(): bool {
            return $this->traceEnabled;
        }

        /** @return list<array{id: int, parent: ?int, name: string, at_ms: float, ms: float, cpu_ms?: ?float, mem_kb?: int, details: array<string, int|string|float|null>}> */
        public function traceEvents(): array {
            $events = $this->events;
            usort($events, static fn(array $a, array $b): int => $a['at_ms'] <=> $b['at_ms']);
            foreach ($events as &$event) {
                $event['at_ms'] = round($event['at_ms'], 3);
            }
            unset($event);
            return $events;
        }

        public function clearTraceEvents(): void {
            $this->events = [];
            $this->droppedTraceEvents = 0;
        }

        /** Zdarzenia pominięte po osiągnięciu limitu (długie procesy CLI i cron). */
        public function droppedTraceEvents(): int {
            return $this->droppedTraceEvents;
        }

        public function finishActiveTraceMeasures(): void {
            foreach ($this->activeTraceMeasures as $id => $measure) {
                $milliseconds = (hrtime(true) - $measure['start']) / 1_000_000;
                $this->record($measure['name'], $milliseconds);
                $this->traceSpanEvent($id, $measure, $milliseconds, $measure['details'] + ['incomplete' => 1]);
            }
            $this->activeTraceMeasures = [];
        }

        /**
         * Szczegóły spanu muszą być skalarne albo null (trafiają wprost do JSONL).
         *
         * @template T
         * @param callable(): T $callback
         * @param array<string, int|string|float|null> $details
         * @return T
         */
        public function measure(string $name, callable $callback, array $details = []): mixed {
            return $this->span($name, $callback, $details);
        }

        /**
         * `curl_exec()` w spanie `http.request` z czasami fazy DNS/TCP/TLS/TTFB; bez trace to zwykłe `curl_exec()`.
         */
        public function measureHttp(string $service, \CurlHandle $ch): string|bool {
            if (!$this->traceEnabled) {
                return curl_exec($ch);
            }
            return $this->span(
                'http.request',
                static fn(): string|bool => curl_exec($ch),
                ['service' => $service],
                static function () use ($ch): array {
                    $ms = static fn(int $option): float => self::intValue(curl_getinfo($ch, $option)) / 1000;
                    $dns = $ms(CURLINFO_NAMELOOKUP_TIME_T);
                    $connect = $ms(CURLINFO_CONNECT_TIME_T);
                    $tls = $ms(CURLINFO_APPCONNECT_TIME_T);
                    return [
                        'http_status' => self::intValue(curl_getinfo($ch, CURLINFO_RESPONSE_CODE)),
                        'total_ms' => round($ms(CURLINFO_TOTAL_TIME_T), 2),
                        'dns_ms' => round($dns, 2),
                        'connect_ms' => round(max(0.0, $connect - $dns), 2),
                        'tls_ms' => round(max(0.0, $tls - $connect), 2),
                        'ttfb_ms' => round(max(0.0, $ms(CURLINFO_STARTTRANSFER_TIME_T) - max($connect, $tls)), 2),
                        'bytes' => self::intValue(curl_getinfo($ch, CURLINFO_SIZE_DOWNLOAD_T)),
                        'curl_errno' => curl_errno($ch),
                    ];
                },
            );
        }

        /**
         * Proces zewnętrzny w spanie `process.exec` (`program` = $name) z `children_cpu_ms` (RUSAGE_CHILDREN)
         * i `exit_code`, gdy callback zwraca int albo tablicę z intowym kluczem `exit_code`; wynik callbacka wraca bez zmian.
         *
         * @template T
         * @param callable(): T $callback
         * @return T
         */
        public function measureProcess(string $name, callable $callback): mixed {
            $childrenStart = $this->traceEnabled ? $this->cpuMilliseconds(children: true) : null;
            return $this->span('process.exec', $callback, ['program' => $name], function (mixed $result) use ($childrenStart): array {
                $childrenNow = $this->cpuMilliseconds(children: true);
                $exitCode = is_array($result) ? ($result['exit_code'] ?? null) : $result;
                return [
                    'exit_code' => is_int($exitCode) ? $exitCode : null,
                    'children_cpu_ms' => $childrenStart === null || $childrenNow === null ? null : round(max(0.0, $childrenNow - $childrenStart), 2),
                ];
            });
        }

        /**
         * @template T
         * @param callable(): T $callback
         * @param array<string, int|string|float|null> $details
         * @param (\Closure(mixed): array<string, int|string|float|null>)|null $finish
         * @return T
         */
        private function span(string $name, callable $callback, array $details, ?\Closure $finish = null): mixed {
            $start = hrtime(true);
            $traceId = null;
            if ($this->traceEnabled) {
                $traceId = ++$this->nextTraceEventId;
                $this->activeTraceMeasures[$traceId] = [
                    'name' => $name,
                    'start' => $start,
                    'parent' => array_key_last($this->activeTraceMeasures),
                    'cpu' => $this->cpuMilliseconds(),
                    'mem' => memory_get_usage(false),
                    'details' => $details,
                ];
            }
            $result = null;
            try {
                return $result = $callback();
            } finally {
                $milliseconds = (hrtime(true) - $start) / 1_000_000;
                $this->record($name, $milliseconds);
                if ($traceId !== null && isset($this->activeTraceMeasures[$traceId])) {
                    $measure = $this->activeTraceMeasures[$traceId];
                    unset($this->activeTraceMeasures[$traceId]);
                    $this->traceSpanEvent($traceId, $measure, $milliseconds, $finish !== null ? $details + $finish($result) : $details);
                }
            }
        }

        /**
         * @param array{name: string, start: int|float, parent: ?int, cpu: ?float, mem: int, details: array<string, int|string|float|null>} $measure
         * @param array<string, int|string|float|null> $details
         */
        private function traceSpanEvent(int $id, array $measure, float $milliseconds, array $details): void {
            $cpuNow = $this->cpuMilliseconds();
            $this->appendEvent($id, $measure['parent'], $measure['name'], $measure['start'], $milliseconds, $details, [
                'cpu_ms' => $cpuNow === null || $measure['cpu'] === null ? null : round(max(0.0, $cpuNow - $measure['cpu']), 3),
                'mem_kb' => (int) round((memory_get_usage(false) - $measure['mem']) / 1024),
            ]);
        }

        /** @param array<string, int|string|float|null> $details */
        public function traceEvent(string $name, int|float $startNs, float $milliseconds, array $details = []): void {
            if ($this->traceEnabled) {
                $this->appendEvent(++$this->nextTraceEventId, array_key_last($this->activeTraceMeasures), $name, $startNs, $milliseconds, $details);
            }
        }

        /**
         * @param array<string, int|string|float|null> $details
         * @param array{cpu_ms?: ?float, mem_kb?: int} $spanMetrics
         */
        private function appendEvent(int $id, ?int $parent, string $name, int|float $startNs, float $milliseconds, array $details, array $spanMetrics = []): void {
            if (!$this->traceEnabled || !is_finite((float) $startNs) || $milliseconds < 0 || !is_finite($milliseconds)) {
                return;
            }
            if (count($this->events) >= self::MAX_TRACE_EVENTS) {
                $this->droppedTraceEvents++;
                return;
            }
            foreach ($details as $key => $value) {
                if (is_float($value) && !is_finite($value)) {
                    $details[$key] = null;
                }
            }
            $this->events[] = [
                'id' => $id,
                'parent' => $parent,
                'name' => $this->normalizeName($name),
                'at_ms' => ($startNs - $this->appStartNs) / 1_000_000,
                'ms' => round($milliseconds, 3),
            ] + $spanMetrics + ['details' => $details];
        }

        public function record(string $name, float $milliseconds): void {
            if ($milliseconds < 0 || !is_finite($milliseconds)) {
                return;
            }

            $name = $this->normalizeName($name);
            if (!isset($this->spans[$name]) && count($this->spans) >= self::MAX_SPANS - 1) {
                $name = 'other';
            }

            $this->spans[$name] ??= ['ms' => 0.0, 'count' => 0];
            $this->spans[$name]['ms'] += $milliseconds;
            $this->spans[$name]['count']++;
        }

        public function appMilliseconds(): float {
            return (hrtime(true) - $this->appStartNs) / 1_000_000;
        }

        public function appStartedAt(): float {
            return $this->appStartWall;
        }

        /** @return array{php_ms: float, app_ms: float, cpu_ms: ?float, wait_ms: ?float, children_cpu_ms: ?float, mem_mb: float, peak_mb: float, spans: array<string, array{ms: float, count: int}>} */
        public function snapshot(): array {
            $appMs = $this->appMilliseconds();
            $cpuNow = $this->cpuMilliseconds();
            $cpuMs = $cpuNow !== null && $this->cpuStartMs !== null
                ? max(0.0, $cpuNow - $this->cpuStartMs)
                : null;
            $childrenCpuNow = $this->cpuMilliseconds(children: true);

            return [
                'php_ms' => round(max(0.0, (microtime(true) - $this->phpStartWall) * 1000), 2),
                'app_ms' => round($appMs, 2),
                'cpu_ms' => $cpuMs === null ? null : round($cpuMs, 2),
                'wait_ms' => $cpuMs === null ? null : round(max(0.0, $appMs - $cpuMs), 2),
                'children_cpu_ms' => $childrenCpuNow === null || $this->childrenCpuStartMs === null
                    ? null
                    : round(max(0.0, $childrenCpuNow - $this->childrenCpuStartMs), 2),
                'mem_mb' => round(memory_get_usage(true) / 1048576, 2),
                'peak_mb' => round(memory_get_peak_usage(true) / 1048576, 2),
                'spans' => $this->roundedSpans(),
            ];
        }

        public function serverTiming(): string {
            $snapshot = $this->snapshot();
            $metrics = [
                $this->formatMetric('php', $snapshot['php_ms']),
                $this->formatMetric('app', $snapshot['app_ms']),
            ];
            if ($snapshot['cpu_ms'] !== null && $snapshot['wait_ms'] !== null) {
                $metrics[] = $this->formatMetric('cpu', $snapshot['cpu_ms']);
                $metrics[] = $this->formatMetric('wait', $snapshot['wait_ms']);
            }

            foreach (array_slice($snapshot['spans'], 0, self::MAX_SERVER_TIMING_SPANS, true) as $name => $span) {
                $metrics[] = $this->formatMetric($name, $span['ms']);
            }
            return implode(', ', $metrics);
        }

        /** @return array<string, array{ms: float, count: int}> */
        private function roundedSpans(): array {
            $spans = [];
            foreach ($this->spans as $name => $span) {
                $spans[$name] = ['ms' => round($span['ms'], 2), 'count' => $span['count']];
            }
            return $spans;
        }

        private function resolvePhpStartWall(): float {
            $now = microtime(true);
            $requestStartValue = $_SERVER['REQUEST_TIME_FLOAT'] ?? 0.0;
            $requestStart = is_numeric($requestStartValue) ? (float) $requestStartValue : 0.0;
            // min() zamiast `$requestStart <= $now`: tamto porównanie powodowało w PHP 8.4.25
            // tracing JIT nadpisanie grupy exit stubów przez kod trace'a (SIGSEGV/SIGILL w FPM).
            if (PHP_SAPI !== 'cli' && $requestStart > 0.0) {
                return min($requestStart, $now);
            }
            return $now;
        }

        private function cpuMilliseconds(bool $children = false): ?float {
            if (PHP_ZTS || !function_exists('getrusage')) {
                return null;
            }
            $usage = getrusage($children ? 1 : 0);
            if (!is_array($usage)) {
                return null;
            }
            return (($usage['ru_utime.tv_sec'] ?? 0) + ($usage['ru_stime.tv_sec'] ?? 0)) * 1000
                + (($usage['ru_utime.tv_usec'] ?? 0) + ($usage['ru_stime.tv_usec'] ?? 0)) / 1000;
        }

        private static function intValue(mixed $value): int {
            return is_int($value) ? $value : 0;
        }

        private function normalizeName(string $name): string {
            $name = (string) preg_replace('/[^A-Za-z0-9_-]/', '_', trim($name));
            return substr($name === '' ? 'custom' : $name, 0, 48);
        }

        private function formatMetric(string $name, float $milliseconds): string {
            return sprintf('%s;dur=%.2f', $this->normalizeName($name), $milliseconds);
        }
    }

    /** @phpstan-consistent-constructor */
    class App {
        private static ?self $instance = null;
        private static bool $shutdownRegistered = false;

        /** @var array<string, mixed> */
        private array $configData = [];

        /** @var array<int, array{methods: list<string>, pattern: string, prefix: ?string, controller: string, action: string, middleware: array<callable>, name: ?string, ajax: bool}> */
        private array $routes = [];

        /** @var array<int, array{regex: string, paramNames: list<string>}> */
        private array $compiledRoutes = [];

        /** @var array<string, list<string>> */
        private array $methodLists = [];

        /** @var array<string, array<int, int>> */
        private array $routesByMethod = [];

        /** @var array<string, array<string, array<int, int>>> */
        private array $staticRoutesByMethod = [];

        /** @var array<string, int> */
        private array $namedRoutes = [];

        /** @var array<string, list<'request'|'app'|'default'>> */
        private array $methodCallPlanCache = [];

        /** @var array<callable> */
        private array $middleware = [];

        /** @var array<string, string|null>|null */
        private ?array $securityHeaders = null;

        private const int FATAL_MEMORY_RESERVE_BYTES = 33_554_432;
        private const int UNSILENCEABLE_ERRORS = E_ERROR | E_PARSE | E_CORE_ERROR | E_COMPILE_ERROR | E_USER_ERROR | E_RECOVERABLE_ERROR;
        private const string SERVER_ERROR_MESSAGE = 'Wystąpił błąd serwera.';
        private const HTTP_STATUS_TEXT = [
            400 => 'Bad Request',
            401 => 'Unauthorized',
            403 => 'Forbidden',
            404 => 'Not Found',
            405 => 'Method Not Allowed',
            408 => 'Request Timeout',
            413 => 'Payload Too Large',
            422 => 'Unprocessable Entity',
            429 => 'Too Many Requests',
            500 => 'Internal Server Error',
            502 => 'Bad Gateway',
            503 => 'Service Unavailable',
        ];

        /** @var (callable(HttpException, Request, App): ?Response)|null */
        private $errorPageHandler = null;

        /** @var array<int, array{prefix: string, middleware: array<callable>, name_prefix: string}> */
        private array $routeGroups = [['prefix' => '', 'middleware' => [], 'name_prefix' => '']];

        private ?Db $db = null;
        private ?View $lastView = null;

        /** @var array{pattern: string, name: ?string, controller: string, action: string}|null */
        private ?array $matchedRoute = null;

        private ?Request $traceRequest = null;
        private ?Response $traceResponse = null;
        private ?string $traceError = null;
        private ?int $traceFatal = null;
        private bool $traceStarted = false;
        private bool $traceDeferred = false;
        private bool $traceWritten = false;
        private bool $eventDeferred = false;
        private bool $eventWritten = false;
        private ?string $eventException = null;
        private bool $workerRequestActive = false;
        private bool $handling = false;
        private ?SessionLockException $pendingSessionLock = null;

        private Performance $performance;

        public function __construct() {
            $this->performance = new Performance();
            self::$instance = $this;
            $this->registerErrorHandlers();
        }

        public function elapsed(): float {
            return $this->performance->appMilliseconds() / 1000;
        }

        public function performance(): Performance {
            return $this->performance;
        }

        /**
         * @template T
         * @param callable(): T $callback
         * @param array<string, int|string|float|null> $details
         * @return T
         */
        public function measure(string $name, callable $callback, array $details = []): mixed {
            return $this->performance->measure($name, $callback, $details);
        }

        public function measureHttp(string $service, \CurlHandle $ch): string|bool {
            return $this->performance->measureHttp($service, $ch);
        }

        /**
         * @template T
         * @param callable(): T $callback
         * @return T
         */
        public function measureProcess(string $name, callable $callback): mixed {
            return $this->performance->measureProcess($name, $callback);
        }

        public function requestId(): string {
            return $this->performance->requestId();
        }

        public static function instance(): static {
            if (self::$instance === null) {
                self::$instance = new static();
            }
            if (!self::$instance instanceof static) {
                throw new \LogicException('App instance already initialized as ' . self::$instance::class . ', requested ' . static::class . '.');
            }
            /** @var static $instance */
            $instance = self::$instance;
            return $instance;
        }

        public static function currentInstance(): ?self {
            return self::$instance;
        }

        public function resetRequestState(): void {
            $this->performance->resetRequestState();
            $this->lastView = null;
            $this->matchedRoute = null;
            $this->traceRequest = null;
            $this->traceResponse = null;
            $this->traceError = null;
            $this->traceFatal = null;
            $this->traceStarted = false;
            $this->traceDeferred = false;
            $this->traceWritten = false;
            $this->eventDeferred = false;
            $this->eventWritten = false;
            $this->eventException = null;
            $this->pendingSessionLock = null;
        }

        public function loadConfig(string $path): void {
            if (!is_file($path)) {
                throw new \RuntimeException('Config file not found: ' . $path);
            }
            $values = require $path;
            if (!is_array($values)) {
                throw new \RuntimeException('Config file must return array: ' . $path);
            }
            $values = self::stringKeyedArray($values, 'Config must use string keys: ' . $path);
            $this->configData = array_replace_recursive($this->configData, $values);
            $this->performance->setTraceEnabled($this->config('performance.trace', false) === true);
            if (isset($this->configData['timezone']) && is_string($this->configData['timezone'])) {
                date_default_timezone_set($this->configData['timezone']);
            }
        }

        public function config(string $key, mixed $default = null): mixed {
            if (array_key_exists($key, $this->configData)) {
                return $this->configData[$key];
            }

            $segments = explode('.', $key);
            $value = $this->configData;
            foreach ($segments as $segment) {
                if (!is_array($value) || !array_key_exists($segment, $value)) {
                    return $default;
                }
                $value = $value[$segment];
            }
            return $value;
        }

        /**
         * @param array<array-key, mixed> $values
         * @return array<string, mixed>
         */
        private static function stringKeyedArray(array $values, string $error): array {
            $result = [];
            foreach ($values as $key => $value) {
                if (!is_string($key)) {
                    throw new \RuntimeException($error);
                }
                $result[$key] = $value;
            }
            return $result;
        }

        private static function intValue(mixed $value, int $default): int {
            if (is_int($value)) {
                return $value;
            }
            if (is_float($value) || is_bool($value) || (is_string($value) && is_numeric($value))) {
                return (int) $value;
            }
            return $default;
        }

        private static function floatValue(mixed $value, float $default): float {
            if (is_int($value) || is_float($value) || is_bool($value) || (is_string($value) && is_numeric($value))) {
                return (float) $value;
            }
            return $default;
        }

        public function setConfig(string $key, mixed $value): void {
            $segments = explode('.', $key);
            if (count($segments) === 1) {
                $this->configData[$key] = $value;
                $this->performance->setTraceEnabled($this->config('performance.trace', false) === true);
                return;
            }

            $cursor = &$this->configData;
            $lastIndex = count($segments) - 1;
            foreach ($segments as $i => $segment) {
                if ($i === $lastIndex) {
                    $cursor[$segment] = $value;
                    break;
                }
                if (!isset($cursor[$segment]) || !is_array($cursor[$segment])) {
                    $cursor[$segment] = [];
                }
                $cursor = &$cursor[$segment];
            }
            $this->performance->setTraceEnabled($this->config('performance.trace', false) === true);
        }

        public function db(): Db {
            if ($this->db === null) {
                $config = $this->config('db');
                if (!is_array($config)) {
                    throw new \RuntimeException('Database not configured.');
                }
                $config = self::stringKeyedArray($config, 'Database config must use string keys.');
                $this->db = new Db($config, $this->performance);
            }
            return $this->db;
        }

        public function dbIfInitialized(): ?Db {
            return $this->db;
        }

        public function setDb(Db $db): void {
            $this->db = $db;
            $this->db->setPerformance($this->performance);
        }

        public function lastView(): ?View {
            return $this->lastView;
        }

        public function setLastView(View $view): void {
            $this->lastView = $view;
            $view->setPerformance($this->performance);
        }

        /** @param callable(HttpException, Request, self): ?Response $handler */
        public function setErrorPageHandler(callable $handler): void {
            $this->errorPageHandler = $handler;
        }

        /** @param array<callable> $mw */
        public function get(string $path, string $controller, string $action, array $mw = [], ?string $name = null, bool $ajax = false): void {
            $this->addRoute('GET|HEAD', $path, $controller, $action, $mw, $name, $ajax);
        }

        /** @param array<callable> $mw */
        public function post(string $path, string $controller, string $action, array $mw = [], ?string $name = null, bool $ajax = false): void {
            $this->addRoute('POST', $path, $controller, $action, $mw, $name, $ajax);
        }

        /** @param array<callable> $mw */
        public function route(string $methods, string $path, string $controller, string $action, array $mw = [], ?string $name = null, bool $ajax = false): void {
            $this->addRoute($methods, $path, $controller, $action, $mw, $name, $ajax);
        }

        /**
         * @param callable(self): void $callback
         * @param array<callable> $mw
         */
        public function group(string $prefix, callable $callback, array $mw = [], ?string $namePrefix = null): void {
            $group = $this->currentRouteGroup();
            $this->routeGroups[] = [
                'prefix' => $this->joinRoutePath($group['prefix'], $prefix),
                'middleware' => array_merge($group['middleware'], $mw),
                'name_prefix' => $group['name_prefix'] . ($namePrefix ?? ''),
            ];

            try {
                $callback($this);
            } finally {
                array_pop($this->routeGroups);
            }
        }

        /** @param array<callable> $middleware */
        private function addRoute(
            string $methods,
            string $pattern,
            string $controller,
            string $action,
            array $middleware,
            ?string $name,
            bool $ajax,
        ): void {
            $group = $this->currentRouteGroup();
            $pattern = $this->joinRoutePath($group['prefix'], $pattern);
            $middleware = array_merge($group['middleware'], $middleware);
            if ($name !== null && $group['name_prefix'] !== '') {
                $name = $group['name_prefix'] . $name;
            }
            if ($name !== null && isset($this->namedRoutes[$name])) {
                throw new \RuntimeException('Duplicate route name: ' . $name);
            }

            $methodList = $this->methodLists[$methods]
                ??= array_values(array_filter(array_map('trim', explode('|', strtoupper($methods)))));
            // Regex trasy powstaje dopiero przy dopasowaniu; literalny prefiks ASCII pozwala odrzucić trasę bez regexu.
            $prefixLength = strcspn($pattern, '{*');
            $prefix = substr($pattern, 0, $prefixLength);

            $index = count($this->routes);
            $this->routes[] = [
                'methods' => $methodList,
                'pattern' => $pattern,
                'prefix' => mb_check_encoding($prefix, 'ASCII') ? $prefix : null,
                'controller' => $controller,
                'action' => $action,
                'middleware' => $middleware,
                'name' => $name,
                'ajax' => $ajax,
            ];
            if ($name !== null) {
                $this->namedRoutes[$name] = $index;
            }

            foreach ($methodList as $method) {
                $this->routesByMethod[$method][] = $index;
            }

            if ($prefixLength === strlen($pattern)) {
                $normalizedPattern = $this->normalizeStaticPath($pattern);
                foreach ($methodList as $method) {
                    $this->staticRoutesByMethod[$method][$normalizedPattern][] = $index;
                }
            }
        }

        /** @param array<string|int, mixed> $params */
        public function url(string $name, array $params = []): string {
            if (!isset($this->namedRoutes[$name])) {
                throw new \RuntimeException('Route not found: ' . $name);
            }

            $route = $this->routes[$this->namedRoutes[$name]];
            $url = $route['pattern'];

            $usedParams = [];
            if (preg_match_all('/\{(\w+)\}/', $url, $matches) > 0) {
                foreach ($matches[1] as $placeholder) {
                    if (!array_key_exists($placeholder, $params)) {
                        throw new \RuntimeException('Missing route parameter "' . $placeholder . '" for route: ' . $name);
                    }
                    $value = $params[$placeholder];
                    if ($value !== null && !is_scalar($value) && !$value instanceof \Stringable) {
                        throw new \InvalidArgumentException('Route parameter "' . $placeholder . '" must be string-compatible.');
                    }
                    $url = str_replace('{' . $placeholder . '}', rawurlencode((string) ($value ?? '')), $url);
                    $usedParams[$placeholder] = true;
                }
            }

            $query = [];
            foreach ($params as $key => $value) {
                if (!isset($usedParams[(string) $key])) {
                    $query[$key] = $value;
                }
            }

            if ($query !== []) {
                $queryString = http_build_query($query, '', '&', PHP_QUERY_RFC3986);
                if ($queryString !== '') {
                    $url .= (str_contains($url, '?') ? '&' : '?') . $queryString;
                }
            }

            return $url;
        }

        public function addMiddleware(callable $middleware): void {
            $this->middleware[] = $middleware;
        }

        public function trackRequestEvent(): void {
            if (Events::enabled()) {
                Events::beginRequest();
                $this->eventDeferred = true;
            }
        }

        /**
         * Timeout blokady sesji: w trakcie handle() rzuca SessionLockException (503), a przed nim
         * (bootstrap front controllera, worker) zwraca false i odkłada 503 do najbliższego handle().
         *
         * @param array<string, mixed> $options
         */
        public function startSession(array $options = []): bool {
            $this->trackRequestEvent();
            if ($this->performance->traceEnabled()) {
                $this->traceStarted = true;
            }
            if (session_status() === PHP_SESSION_ACTIVE) {
                return true;
            }
            try {
                $started = $this->performance->measure(
                    'session.start',
                    static fn(): bool => session_start($options),
                );
            } catch (SessionLockException $e) {
                if ($this->performance->traceEnabled()) {
                    $this->traceError = 'session.lock';
                }
                if ($this->handling) {
                    throw $e;
                }
                $this->pendingSessionLock = $e;
                return false;
            } catch (\Throwable $e) {
                if ($this->performance->traceEnabled()) {
                    $this->traceError = 'session.start:' . $e::class;
                }
                throw $e;
            }
            if (!$started && $this->performance->traceEnabled()) {
                $this->traceError = 'session.start';
            }
            if ($started) {
                Events::sessionStarted();
            }
            return $started;
        }

        public function handle(Request $request): Response {
            $this->matchedRoute = null;
            $this->traceRequest = $request;
            $this->traceResponse = null;
            $this->eventWritten = false;
            $this->eventException = null;
            Events::beginRequest();
            if ($this->performance->traceEnabled()) {
                $this->traceStarted = true;
                $this->traceError = null;
                $this->traceWritten = false;
            }
            return $this->withErrorHandler(function () use ($request): Response {
                $response = $this->performance->measure('dispatch', function () use ($request): Response {
                    try {
                        if ($this->pendingSessionLock !== null) {
                            $sessionLock = $this->pendingSessionLock;
                            $this->pendingSessionLock = null;
                            if ($this->performance->traceEnabled()) {
                                $this->traceError = 'session.lock';
                            }
                            throw $sessionLock;
                        }
                        if ($request->bodyTooLarge) {
                            throw new HttpException(413, 'Payload Too Large');
                        }
                        return $this->applyMiddleware(
                            $request,
                            fn (Request $req): Response => $this->dispatch($req),
                            $this->middleware,
                            'global',
                        );
                    } catch (HttpException $e) {
                        return $this->handleHttpException($e, $request);
                    } catch (\Throwable $e) {
                        return $this->handleException($e, $request);
                    }
                });

                try {
                    $response = $this->performance->measure(
                        'finalize',
                        fn(): Response => $this->finalizeResponse($response, $request),
                    );
                } catch (\Throwable $e) {
                    $response = $this->performance->measure(
                        'finalize',
                        fn(): Response => $this->finalizeResponse($this->handleException($e, $request), $request),
                    );
                }
                return $this->addPerformanceDiagnostics($response, $request);
            });
        }

        private function dispatch(Request $request): Response {
            $match = $this->performance->measure(
                'route',
                fn(): ?array => $this->matchRoute($request->method, $request->path, $request->isAjax()),
            );
            if ($match === null) {
                throw HttpException::notFound();
            }

            $request->setParams($match['params']);
            $this->matchedRoute = [
                'pattern' => $match['pattern'],
                'name' => $match['name'],
                'controller' => $match['controller'],
                'action' => $match['action'],
            ];

            return $this->applyMiddleware(
                $request,
                fn (Request $req): Response => $this->performance->measure(
                    'controller',
                    fn(): Response => $this->invokeController(
                        $req,
                        $match['controller'],
                        $match['action'],
                    ),
                ),
                $match['middleware'],
                'route',
            );
        }

        /**
         * @return array{pattern: string, name: ?string, controller: string, action: string, params: array<string, string>, middleware: array<callable>}|null
         */
        private function matchRoute(string $method, string $path, bool $isAjax): ?array {
            $match = $this->findRoute($method, $path, $isAjax);
            if ($match !== null) {
                return $match;
            }

            $allowed = $this->allowedMethodsForPath($method, $path, $isAjax);
            if ($allowed !== []) {
                throw HttpException::methodNotAllowed($allowed);
            }

            return null;
        }

        /**
         * @return array{pattern: string, name: ?string, controller: string, action: string, params: array<string, string>, middleware: array<callable>}|null
         */
        private function findRoute(string $method, string $path, bool $isAjax): ?array {
            $normalizedPath = $this->normalizeStaticPath($path);

            return $this->matchRouteIndexes($this->staticRoutesByMethod[$method][$normalizedPath] ?? [], $path, $isAjax, true)
                ?? $this->matchRouteIndexes($this->routesByMethod[$method] ?? [], $path, $isAjax);
        }

        /**
         * @param array<callable> $middleware
         * @param callable(Request): Response $destination
         */
        private function applyMiddleware(Request $request, callable $destination, array $middleware, string $scope): Response {
            $handler = $destination;
            foreach (array_reverse($middleware, true) as $index => $mw) {
                $next = $handler;
                $handler = $this->config('performance.trace', false) === true
                    ? fn (Request $req): Response => $this->performance->measure(
                        'middleware',
                        fn(): Response => $mw($req, $next),
                        ['scope' => $scope, 'index' => $index],
                    )
                    : fn (Request $req): Response => $mw($req, $next);
            }

            return $handler($request);
        }

        /**
         * @param array<int, int> $indexes
         * @return array{pattern: string, name: ?string, controller: string, action: string, params: array<string, string>, middleware: array<callable>}|null
         */
        private function matchRouteIndexes(array $indexes, string $path, bool $isAjax, bool $staticRoute = false): ?array {
            $ajaxPreference = $isAjax ? [true, false] : [false];
            // Dla ścieżki ASCII porównanie prefiksu jest równoważne dopasowaniu regexu z flagami `ui`.
            $asciiPath = !$staticRoute && mb_check_encoding($path, 'ASCII');
            foreach ($ajaxPreference as $ajax) {
                foreach ($indexes as $i) {
                    $route = $this->routes[$i];
                    if ($route['ajax'] !== $ajax) {
                        continue;
                    }
                    if ($staticRoute) {
                        return $this->buildMatchedRoute($route, []);
                    }

                    $prefix = $route['prefix'];
                    if ($asciiPath && $prefix !== null && strncasecmp($path, $prefix, strlen($prefix)) !== 0) {
                        continue;
                    }

                    $compiled = $this->compiledRoutes[$i] ??= $this->compileRoute($route['pattern']);
                    $matches = [];
                    if (!preg_match($compiled['regex'], $path, $matches)) {
                        continue;
                    }

                    return $this->buildMatchedRoute($route, $compiled['paramNames'], $matches);
                }
            }

            return null;
        }

        /** @return array{regex: string, paramNames: list<string>} */
        private function compileRoute(string $pattern): array {
            $paramNames = [];
            $parts = preg_split('/(\{\w+\}|\*)/', $pattern, -1, PREG_SPLIT_DELIM_CAPTURE);
            if ($parts === false) {
                throw new \RuntimeException('Failed to parse route pattern: ' . $pattern);
            }
            $regex = '';
            foreach ($parts as $part) {
                if (preg_match('/^\{(\w+)\}$/D', $part, $matches)) {
                    $paramNames[] = $matches[1];
                    $regex .= '([^/]+)';
                    continue;
                }
                if ($part === '*') {
                    $paramNames[] = '*';
                    $regex .= '(.*)';
                    continue;
                }
                $regex .= preg_quote($part, '#');
            }

            return ['regex' => '#^' . $regex . '/?$#uiD', 'paramNames' => $paramNames];
        }

        /**
         * @param array{methods: list<string>, pattern: string, prefix: ?string, controller: string, action: string, middleware: array<callable>, name: ?string, ajax: bool} $route
         * @param list<string> $paramNames
         * @param array<int, string> $matches
         * @return array{pattern: string, name: ?string, controller: string, action: string, params: array<string, string>, middleware: array<callable>}
         */
        private function buildMatchedRoute(array $route, array $paramNames, array $matches = []): array {
            $params = [];
            foreach ($paramNames as $paramIndex => $name) {
                $params[$name] = $matches[$paramIndex + 1] ?? '';
            }

            return [
                'pattern' => $route['pattern'],
                'name' => $route['name'],
                'controller' => $route['controller'],
                'action' => $route['action'],
                'params' => $params,
                'middleware' => $route['middleware'],
            ];
        }

        /** @return list<string> */
        private function allowedMethodsForPath(string $method, string $path, bool $isAjax): array {
            $allowed = [];
            foreach (array_keys($this->routesByMethod) as $httpMethod) {
                if ($httpMethod !== $method && $this->findRoute($httpMethod, $path, $isAjax) !== null) {
                    $allowed[] = $httpMethod;
                }
            }

            return $allowed;
        }

        /** @return list<'request'|'app'|'default'> */
        private function buildControllerMethodPlan(object $controller, string $method): array {
            $ref = new \ReflectionMethod($controller, $method);
            $argTypes = [];
            foreach ($ref->getParameters() as $param) {
                $type = $param->getType();
                if ($type instanceof \ReflectionNamedType) {
                    $typeName = $type->getName();
                    if ($typeName === Request::class || is_subclass_of($typeName, Request::class)) {
                        $argTypes[] = 'request';
                        continue;
                    }
                    if ($typeName === App::class || is_subclass_of($typeName, App::class)) {
                        $argTypes[] = 'app';
                        continue;
                    }
                }

                if ($param->isDefaultValueAvailable()) {
                    $argTypes[] = 'default';
                    continue;
                }
                $typeName = $type instanceof \ReflectionNamedType ? $type->getName() : (string) $type;
                throw new \LogicException(
                    sprintf('Controller %s::%s() parameter $%s has unsupported type %s. Only Request and App are injectable.',
                        get_class($controller), $method, $param->getName(), $typeName)
                );
            }

            return $argTypes;
        }

        private function callControllerMethod(object $controller, string $method, Request $request): mixed {
            $key = get_class($controller) . '::' . $method;
            $plan = $this->methodCallPlanCache[$key] ??= $this->buildControllerMethodPlan($controller, $method);
            $args = [];
            foreach ($plan as $argType) {
                if ($argType === 'default') {
                    break;
                }
                $args[] = match ($argType) {
                    'request' => $request,
                    'app' => $this,
                };
            }

            return $controller->{$method}(...$args);
        }

        private function invokeController(Request $request, string $controllerClass, string $action): Response {
            $controller = new $controllerClass();

            if (property_exists($controller, 'request')) {
                $controller->request = $request;
            }

            if (method_exists($controller, 'beforeRoute')) {
                $hook = $this->callControllerMethod($controller, 'beforeRoute', $request);
                if ($hook instanceof Response) {
                    return $hook;
                }
            }

            if (!method_exists($controller, $action)) {
                throw new \RuntimeException('Action not found: ' . $controllerClass . '::' . $action);
            }

            $result = $this->callControllerMethod($controller, $action, $request);

            if (method_exists($controller, 'afterRoute')) {
                $hook = $this->callControllerMethod($controller, 'afterRoute', $request);
                if ($hook instanceof Response) {
                    return $hook;
                }
            }

            if ($result instanceof Response) {
                return $result;
            }

            if ($result !== null && !is_scalar($result) && !$result instanceof \Stringable) {
                throw new \UnexpectedValueException($controllerClass . '::' . $action . ' must return a Response or string-compatible value.');
            }

            return new Response((string) ($result ?? ''));
        }

        private function handleHttpException(HttpException $e, Request $request): Response {
            if ($e->statusCode >= 300 && $e->statusCode < 400) {
                return new Response($e->getMessage(), $e->statusCode, $e->headers);
            }
            if ($e->statusCode >= 500 || $e->getPrevious() !== null) {
                $this->eventException = ($e->getPrevious() ?? $e)::class;
            }

            if ($e->statusCode >= 500) {
                Log::error("HTTP {$e->statusCode}", $this->exceptionContext($e->getPrevious() ?? $e));
            }
            return $this->errorResponse($e, $request);
        }

        private function errorResponse(HttpException $e, Request $request): Response {
            if ($this->errorPageHandler !== null) {
                try {
                    $response = ($this->errorPageHandler)($e, $request, $this);
                    if ($response instanceof Response) {
                        return $response;
                    }
                } catch (\Throwable $handlerError) {
                    Log::error('Error page handler failed', $this->exceptionContext($handlerError));
                }
            }

            if ($e instanceof SessionLockException
                && ($request->isAjax() || str_contains(strtolower($request->header('Accept') ?? ''), 'application/json'))) {
                $response = Response::json(['success' => false, 'message' => $e->getMessage()], $e->statusCode);
                $response->headers = array_merge($e->headers, $response->headers);
                return $response;
            }

            $debug = self::intValue($this->config('debug', 0), 0);
            if ($request->isAjax()) {
                $body = $debug >= 3
                    ? $e->getMessage()
                    : (self::HTTP_STATUS_TEXT[$e->statusCode] ?? 'Error');
                return new Response($body, $e->statusCode, array_merge(
                    $e->headers,
                    ['Content-Type' => 'text/plain; charset=UTF-8'],
                ));
            }

            $html = $this->renderDefaultErrorPage($e);
            return new Response($html, $e->statusCode, array_merge(
                $e->headers,
                ['Content-Type' => 'text/html; charset=UTF-8'],
            ));
        }

        private function handleException(\Throwable $e, Request $request): Response {
            $debug = self::intValue($this->config('debug', 0), 0);
            $message = $debug >= 3
                ? $e->getMessage() . "\n" . $e->getTraceAsString()
                : '';
            return $this->handleHttpException(new HttpException(500, $message, $e), $request);
        }

        /** @return array<string, mixed> `message` zostaje pierwszym kluczem, bo czyta go monitoring logów */
        private function exceptionContext(\Throwable $e): array {
            $calls = [];
            foreach ($e->getTrace() as $frame) {
                if (count($calls) === 5) {
                    break;
                }
                if (isset($frame['file'], $frame['line']) && $frame['file'] !== __FILE__) {
                    $calls[] = $frame['file'] . ':' . $frame['line'];
                }
            }
            return [
                'message' => $e->getMessage(),
                'file' => $e->getFile(),
                'line' => $e->getLine(),
                'exception' => $e::class,
                ...$this->requestContext(),
                'trace' => $calls,
            ];
        }

        /** @return array<string, string|null> */
        private function requestContext(): array {
            if (PHP_SAPI === 'cli' && $this->traceRequest === null) {
                return [];
            }
            $target = $this->requestTarget();
            $route = $this->matchedRoute['pattern'] ?? null;
            $context = ['request_id' => $this->performance->requestId(), 'method' => $target['method'], 'route' => $route];
            if ($route === null) {
                $context['path'] = Events::safePath($target['path']);
            }
            return $context;
        }

        /** @return array{method: string, path: string} */
        private function requestTarget(): array {
            if ($this->traceRequest !== null) {
                return ['method' => $this->traceRequest->method, 'path' => $this->traceRequest->path];
            }
            $method = $_SERVER['REQUEST_METHOD'] ?? null;
            $uri = $_SERVER['REQUEST_URI'] ?? null;
            $path = is_string($uri) ? parse_url($uri, PHP_URL_PATH) : null;
            return [
                'method' => is_string($method) ? strtoupper($method) : 'UNKNOWN',
                'path' => is_string($path) ? $path : '/',
            ];
        }

        private function renderDefaultErrorPage(HttpException $e): string {
            $code = $e->statusCode;
            $status = self::HTTP_STATUS_TEXT[$code] ?? 'Error';
            $debug = self::intValue($this->config('debug', 0), 0);
            $showMessage = $debug >= 1 || in_array($code, [400, 422, 429], true) || $e instanceof SessionLockException;
            $message = $showMessage ? $e->getMessage() : '';
            if ($message === '' && $code >= 500) {
                $message = self::SERVER_ERROR_MESSAGE;
            }
            $msgHtml = $message !== ''
                ? '<p style="color:#666;margin:1rem 0 0;">' . htmlspecialchars($message, ENT_QUOTES | ENT_HTML5, 'UTF-8') . '</p>'
                : '';

            return <<<HTML
                <!DOCTYPE html>
                <html>
                <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width,initial-scale=1">
                <title>Error {$code}</title>
                <style>body{font-family:system-ui,-apple-system,sans-serif;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;background:#f8f9fa;color:#212529}.e{text-align:center;max-width:480px;padding:2rem}.c{font-size:5rem;font-weight:700;color:#dee2e6;line-height:1}h1{font-size:1.5rem;margin:.5rem 0}a{color:#0d6efd}</style>
                </head>
                <body><div class="e"><div class="c">{$code}</div><h1>{$status}</h1>{$msgHtml}</div></body>
                </html>
                HTML;
        }

        /** @param array<string, string|null> $overrides */
        public function addSecurityHeaders(array $overrides = []): void {
            $headers = [
                'X-Frame-Options' => 'DENY',
                'X-Content-Type-Options' => 'nosniff',
                'Referrer-Policy' => 'strict-origin-when-cross-origin',
                'Permissions-Policy' => 'geolocation=(), microphone=(), camera=()',
            ];
            foreach ($overrides as $name => $value) {
                $headers[$name] = $value;
            }

            $this->securityHeaders = $headers;
        }

        private function finalizeResponse(Response $response, Request $request): Response {
            if ($response->filePath !== null && (!is_file($response->filePath) || !is_readable($response->filePath))) {
                throw new \RuntimeException('Response file is not readable: ' . $response->filePath);
            }

            if ($request->method === 'HEAD') {
                $response = new Response('', $response->status, $response->headers);
            }
            if (!$this->hasHeader($response->headers, 'X-Request-ID')) {
                $response->headers['X-Request-ID'] = $this->performance->requestId();
            }

            if ($this->securityHeaders === null) {
                return $response;
            }

            $finalHeaders = $this->securityHeaders;
            if (!$this->hasHeader($finalHeaders, 'Content-Security-Policy')) {
                $finalHeaders['Content-Security-Policy'] = $this->defaultContentSecurityPolicy();
            }
            if (!$this->hasHeader($finalHeaders, 'Strict-Transport-Security') && $this->isHttps($request)) {
                $finalHeaders['Strict-Transport-Security'] = 'max-age=63072000; includeSubDomains; preload';
            }

            foreach ($finalHeaders as $name => $value) {
                if ($value === null) {
                    continue;
                }
                if (!$this->hasHeader($response->headers, $name)) {
                    $response->headers[$name] = $value;
                }
            }

            return $response;
        }

        private function addPerformanceDiagnostics(Response $response, Request $request): Response {
            $this->traceResponse = $response;
            if ($response instanceof SseResponse) {
                if (!$this->traceDeferred) {
                    $this->logRequestTrace();
                }
                if (!$this->eventDeferred) {
                    $this->logRequestEvent();
                }
                return $response;
            }

            if ((bool) $this->config('performance.server_timing', false)) {
                $timing = $this->performance->serverTiming();
                $this->appendHeader($response, 'Server-Timing', $timing);
            }

            $slowMs = max(0.0, self::floatValue($this->config('performance.slow_ms', 0.0), 0.0));
            if ($slowMs > 0.0) {
                $snapshot = $this->performance->snapshot();
                if ($snapshot['php_ms'] >= $slowMs) {
                    $this->logSlowRequest($request, $response, $snapshot);
                }
            }
            if (!$this->traceDeferred) {
                $this->logRequestTrace();
            }
            if (!$this->eventDeferred) {
                $this->logRequestEvent();
            }
            return $response;
        }

        private function eventLocation(string $location): string {
            $parts = parse_url($location);
            $path = is_array($parts) ? (string) ($parts['path'] ?? '/') : '/';
            if (is_array($parts) && isset($parts['host'])) {
                return ($parts['scheme'] ?? 'https') . '://' . $parts['host'] . '/…';
            }
            $match = $this->findRoute('GET', $path, false);
            if ($match === null) {
                $segments = explode('/', trim($path, '/'));
                return Events::safePath('/' . $segments[0]) . (count($segments) > 1 ? '/…' : '');
            }
            return $match['pattern'];
        }

        private function logRequestEvent(bool $fatal = false): void {
            if ($this->eventWritten) {
                return;
            }
            $this->eventWritten = true;
            try {
                $request = $this->traceRequest;
                $response = $this->traceResponse;
                $code = http_response_code();
                $status = $fatal ? 500 : ($response->status ?? (is_int($code) ? $code : 200));
                $location = null;
                foreach ($response->headers ?? [] as $name => $value) {
                    if (strcasecmp((string) $name, 'Location') === 0) {
                        $location = $value;
                    }
                }
                if ($response === null) {
                    foreach (headers_list() as $header) {
                        if (stripos($header, 'Location:') === 0) {
                            $location = trim(substr($header, 9));
                        }
                    }
                }
                $location = $location === null ? null : $this->eventLocation($location);
                $route = $this->matchedRoute['pattern'] ?? null;
                $params = [];
                if ($request !== null && $route !== null && preg_match_all('/\{(\w+)\}/', $route, $names) > 0) {
                    foreach ($names[1] as $name) {
                        $params[$name] = $request->param($name);
                    }
                }
                Events::finishRequest([
                    ...$this->requestTarget(),
                    'route' => $route,
                    'params' => $params,
                    'query' => $request->query ?? [],
                    'post' => $request->post ?? [],
                    'files' => $request->files ?? [],
                    'ajax' => $request?->isAjax() ?? false,
                    'status' => $status,
                    'location' => $location,
                    'exception' => $fatal ? 'fatal' : $this->eventException,
                ]);
            } catch (\Throwable $e) {
                error_log('[PFrame] Request event failed: ' . $e::class);
            }
        }

        private function logRequestTrace(): void {
            if (!$this->performance->traceEnabled() || $this->traceWritten) {
                return;
            }
            $this->traceWritten = true;
            $this->performance->finishActiveTraceMeasures();
            $db = $this->dbIfInitialized();
            $httpStatus = http_response_code();
            $status = $this->traceError !== null ? 500 : (is_int($httpStatus) ? $httpStatus : 200);
            if ($this->traceResponse !== null) {
                $status = $this->traceResponse->status;
            }
            $trace = [
                'v' => Performance::TRACE_VERSION,
                'timestamp' => $this->performance->appStartedAt(),
                'request_id' => $this->performance->requestId(),
                'pid' => (int) getmypid(),
                'sapi' => PHP_SAPI,
                ...$this->requestTarget(),
                'status' => $status,
                'connection_aborted' => connection_aborted() === 1,
                'fatal' => $this->traceFatal,
                'route' => $this->matchedRoute,
                'performance' => $this->performance->snapshot(),
                'db_count' => $db?->totalQueryCount() ?? 0,
                'db_ms' => round(($db?->totalQueryTime() ?? 0.0) * 1000, 2),
                'db_rows' => $db?->totalFetchedRows() ?? 0,
                'events' => $this->performance->traceEvents(),
                'dropped_events' => $this->performance->droppedTraceEvents(),
            ];
            if ($this->traceError !== null) {
                $trace['error'] = $this->traceError;
            }
            try {
                Log::toFile('perf.jsonl', json_encode($trace, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR), prefixTimestamp: false, daily: true);
            } catch (\Throwable $e) {
                error_log('[PFrame] Request trace failed: ' . $e::class);
            } finally {
                $this->performance->clearTraceEvents();
            }
        }

        /** @param array{php_ms: float, app_ms: float, cpu_ms: ?float, wait_ms: ?float, children_cpu_ms: ?float, mem_mb: float, peak_mb: float, spans: array<string, array{ms: float, count: int}>} $snapshot */
        private function logSlowRequest(Request $request, Response $response, array $snapshot): void {
            $db = $this->dbIfInitialized();
            Log::warn('Slow request', [
                'method' => $request->method,
                'route' => $this->matchedRoute['pattern'] ?? null,
                'status' => $response->status,
                'performance' => $snapshot,
                'db_count' => $db?->totalQueryCount() ?? 0,
                'db_ms' => round(($db?->totalQueryTime() ?? 0.0) * 1000, 2),
                'db_rows' => $db?->totalFetchedRows() ?? 0,
            ]);
        }

        private function appendHeader(Response $response, string $name, string $value): void {
            foreach ($response->headers as $key => $existing) {
                if (strcasecmp($key, $name) === 0) {
                    $response->headers[$key] = $existing . ', ' . $value;
                    return;
                }
            }
            $response->headers[$name] = $value;
        }

        /** @param array<string, string|null> $headers */
        private function hasHeader(array $headers, string $name): bool {
            foreach ($headers as $key => $_) {
                if (strcasecmp((string) $key, $name) === 0) {
                    return true;
                }
            }

            return false;
        }

        private function defaultContentSecurityPolicy(): string {
            return "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";
        }

        private function isHttps(Request $request): bool {
            $httpsValue = $request->server['HTTPS'] ?? '';
            $https = is_string($httpsValue) ? strtolower($httpsValue) : '';
            if ($https !== '' && $https !== 'off') {
                return true;
            }
            if (!$this->isFromTrustedProxy($request)) {
                return false;
            }
            return strtolower((string) ($request->header('X-Forwarded-Proto') ?? '')) === 'https';
        }

        /** @return array{prefix: string, middleware: array<callable>, name_prefix: string} */
        private function currentRouteGroup(): array {
            $key = array_key_last($this->routeGroups);
            if ($key === null) {
                return ['prefix' => '', 'middleware' => [], 'name_prefix' => ''];
            }
            return $this->routeGroups[$key];
        }

        private function normalizeStaticPath(string $path): string {
            $normalized = strtolower(rtrim($path, '/'));
            return $normalized === '' ? '/' : $normalized;
        }

        private function joinRoutePath(string $prefix, string $path): string {
            if ($path === '') {
                $path = '/';
            }
            if (!str_starts_with($path, '/')) {
                $path = '/' . $path;
            }

            if ($prefix === '' || $prefix === '/') {
                return $path;
            }

            $normalizedPrefix = '/' . trim($prefix, '/');
            if ($path === '/') {
                return $normalizedPrefix;
            }

            return rtrim($normalizedPrefix, '/') . $path;
        }

        private function isFromTrustedProxy(Request $request): bool {
            $remoteValue = $request->server['REMOTE_ADDR'] ?? '';
            $remote = is_string($remoteValue) ? $remoteValue : '';
            if ($request->trustedProxiesResolved) {
                $trusted = $request->trustedProxies;
            } else {
                $trusted = $this->config('trusted_proxies', []);
                if (!is_array($trusted) || $trusted === []) {
                    return false;
                }
                $trusted = array_values(array_filter($trusted, static fn(mixed $ip): bool => is_string($ip) && $ip !== ''));
                $trusted = Request::resolveTrustedProxies($trusted, $remote);
            }
            return $remote !== '' && in_array($remote, $trusted, true);
        }

        private function withErrorHandler(callable $callback): Response {
            set_error_handler($this->handlePhpError(...));
            $wasHandling = $this->handling;
            $this->handling = true;

            try {
                return $callback();
            } finally {
                $this->handling = $wasHandling;
                restore_error_handler();
            }
        }

        /** Zwraca `false`, gdy ostrzeżenie ma jeszcze trafić do natywnego logu PHP. */
        private function handlePhpError(int $severity, string $message, string $file, int $line): bool {
            $enabled = error_reporting();
            // `@` zostawia włączone tylko błędy fatalne; typ wyłączony w php.ini nadal trafia do pliku ostrzeżeń.
            if (!($enabled & ($severity | ~self::UNSILENCEABLE_ERRORS))) {
                return false;
            }
            $deprecated = $severity === E_DEPRECATED || $severity === E_USER_DEPRECATED;
            $logged = $this->config('warnings_log', true) === true
                && Log::phpWarning($severity, $message, $file, $line, $this->requestContext());
            // Po fatalu i exit() PHP pomija finally, więc handler zostaje aktywny do końca shutdownu.
            if ($this->handling && !$deprecated && ($enabled & $severity)) {
                throw new \ErrorException($message, 0, $severity, $file, $line);
            }
            return $deprecated && $logged;
        }

        private function registerErrorHandlers(): void {
            if (self::$shutdownRegistered) {
                return;
            }

            if (PHP_SAPI !== 'cli') {
                // Komunikat wypisany przez PHP ujawnia ścieżki i wysyła status 200, zanim powstanie strona błędu.
                // Bez php.ini PHP tylko wyświetla błędy, więc samo ukrycie zgubiłoby je bez śladu.
                ini_set('display_errors', '0');
                ini_set('log_errors', '1');
                if (set_error_handler($this->handlePhpError(...)) !== null) {
                    restore_error_handler(); // własny handler aplikacji ma pierwszeństwo
                }
            }
            register_shutdown_function(static function (): void {
                $error = error_get_last();
                $fatal = $error !== null && in_array($error['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR], true);
                self::$instance?->finishAtShutdown($fatal ? $error : null);
            });

            self::$shutdownRegistered = true;
        }

        /** @param array{type: int, message: string, file: string, line: int}|null $fatal */
        private function finishAtShutdown(?array $fatal): void {
            $this->handling = false;
            if ($fatal === null) {
                $this->finishTraceAtShutdown(null);
                $this->finishEventAtShutdown(false);
                return;
            }
            $this->traceResponse = null;
            if (str_starts_with($fatal['message'], 'Allowed memory size')) {
                // Zapas na trace: przy wyczerpanym limicie właśnie on pokazuje, co zajęło pamięć.
                ini_set('memory_limit', (string) (ini_parse_quantity((string) ini_get('memory_limit')) + self::FATAL_MEMORY_RESERVE_BYTES));
            }
            Log::error('Fatal error', [
                'message' => $fatal['message'],
                'file' => $fatal['file'],
                'line' => $fatal['line'],
                ...$this->requestContext(),
            ]);
            if (PHP_SAPI !== 'cli') {
                $this->trackFatalRequest();
            }
            $this->performance->finishActiveTraceMeasures();
            $this->closeSessionAtShutdown();
            $this->finishEventAtShutdown(true);
            $this->sendFatalResponse(new \ErrorException($fatal['message'], 0, $fatal['type'], $fatal['file'], $fatal['line']));
            // Rozmiar trace'a nie ma górnej granicy, więc idzie ostatni: kolejny OOM zabierze najwyżej jego.
            $this->finishTraceAtShutdown($fatal['type']);
        }

        /** Awaria przed handle() (np. brak połączenia z bazą) też ma zostawić trace i zdarzenie. */
        private function trackFatalRequest(): void {
            $this->traceStarted = true;
            try {
                $this->trackRequestEvent();
            } catch (\Throwable $e) {
                error_log('[PFrame] Request event failed: ' . $e::class);
            }
        }

        private function sendFatalResponse(\ErrorException $fatal): void {
            $debug = self::intValue($this->config('debug', 0), 0);
            $message = $debug >= 3 ? $fatal->getMessage() . ' in ' . $fatal->getFile() . ':' . $fatal->getLine() : '';
            if (PHP_SAPI === 'cli') {
                echo $message !== '' ? $message : self::SERVER_ERROR_MESSAGE;
                return;
            }
            if (headers_sent()) {
                return;
            }
            // Bez adresów proxy i treści żądania: awaria nie może czekać na DNS ani czytać dużego uploadu.
            $request = $this->traceRequest ?? Request::fromGlobalsWithProxies(maxBodyBytes: 0);
            $response = $this->withErrorHandler(fn(): Response => $this->finalizeResponse(
                $this->errorResponse(new HttpException(500, $message, $fatal), $request),
                $request,
            ));
            while (ob_get_level() > 0 && @ob_end_clean()) {
            }
            // Rozłączony klient nie może przerwać shutdownu przed zapisem trace'a.
            ignore_user_abort(true);
            $response->send();
        }

        private function finishTraceAtShutdown(?int $fatal): void {
            if (!$this->performance->traceEnabled() || $this->traceWritten || (!$this->traceDeferred && !$this->traceStarted)) {
                return;
            }
            if ($fatal !== null) {
                $this->traceError = 'fatal';
                $this->traceFatal = $fatal;
            }
            $this->closeSessionAtShutdown();
            $this->logRequestTrace();
        }

        private function closeSessionAtShutdown(): void {
            if (session_status() !== PHP_SESSION_ACTIVE) {
                return;
            }
            try {
                if (!$this->performance->measure('session.close', static fn(): bool => session_write_close())) {
                    $this->traceError ??= 'session.close';
                }
            } catch (\Throwable $e) {
                $this->traceError ??= 'session.close:' . $e::class;
                error_log('[PFrame] Event shutdown session close failed: ' . $e::class);
            }
        }

        private function finishEventAtShutdown(bool $fatal): void {
            if (!$this->eventDeferred || $this->eventWritten) {
                return;
            }
            $this->closeSessionAtShutdown();
            $this->logRequestEvent($fatal);
        }

        public function run(): void {
            $this->eventDeferred = Events::enabled();
            if ($this->performance->traceEnabled()) {
                $this->traceDeferred = true;
                $this->traceWritten = false;
            }
            try {
                $trusted = $this->config('trusted_proxies', []);
                if (!is_array($trusted)) {
                    $trusted = [];
                }
                $trusted = array_values(array_filter($trusted, static fn(mixed $ip): bool => is_string($ip) && $ip !== ''));
                $maxBodyBytes = max(0, self::intValue(
                    $this->config('max_request_body_bytes', Request::DEFAULT_MAX_BODY_BYTES),
                    Request::DEFAULT_MAX_BODY_BYTES,
                ));
                $maxMultipartBodyBytes = max(0, self::intValue(
                    $this->config('max_multipart_body_bytes', $maxBodyBytes),
                    $maxBodyBytes,
                ));
                $request = $this->performance->measure(
                    'request',
                    fn(): Request => Request::fromGlobalsWithProxies(
                        $trusted,
                        $maxBodyBytes,
                        $maxMultipartBodyBytes,
                    ),
                );
                $response = $this->handle($request);
                try {
                    $this->sendResponse($response);
                } catch (\Throwable $e) {
                    $this->traceError = 'response.send:' . $e::class;
                    Log::error('Response send failed', $this->exceptionContext($e));

                    if ($response instanceof SseResponse || headers_sent()) {
                        return;
                    }

                    $fallback = $this->finalizeResponse($this->handleException($e, $request), $request);
                    $this->traceResponse = $fallback;
                    $this->sendResponse($fallback);
                }
            } catch (\Throwable $e) {
                $this->traceError ??= $e::class;
                throw $e;
            }
        }

        /**
         * Zapisuje sesję i zwalnia jej blokadę przed wysyłką, aby wolny klient nie blokował kolejnych żądań użytkownika.
         * W workerze najpierw cofa pozostawioną transakcję, aby nie objęła zapisu sesji.
         * Zapisy do $_SESSION po tym momencie (callback SSE, shutdown) nie są utrwalane.
         */
        public function releaseSession(): void {
            if ($this->workerRequestActive) {
                $db = $this->dbIfInitialized();
                if ($db !== null && $db->trans()) {
                    $db->rollbackAll();
                }
            }
            if (session_status() !== PHP_SESSION_ACTIVE) {
                return;
            }
            if (!$this->performance->traceEnabled()) {
                session_write_close();
                return;
            }
            if (!$this->performance->measure('session.close', static fn(): bool => session_write_close())) {
                $this->traceError ??= 'session.close';
            }
        }

        private function sendResponse(Response $response): void {
            $this->releaseSession();
            if ($this->performance->traceEnabled()) {
                $this->performance->measure('response.send', fn() => $response->send());
                return;
            }
            $response->send();
        }

        public function runWorkerRequest(bool $startSession = false): void {
            $this->prepareWorkerRequest();

            $this->traceDeferred = $this->performance->traceEnabled();
            $this->eventDeferred = Events::enabled();
            Events::beginRequest(true);
            $this->workerRequestActive = true;

            try {
                if ($startSession && session_status() !== PHP_SESSION_ACTIVE) {
                    // Timeout blokady nie przerywa workera: run() odpowie odłożonym 503.
                    if (!$this->startSession() && $this->pendingSessionLock === null) {
                        throw new \RuntimeException('Failed to start worker session.');
                    }
                }

                $this->run();
            } catch (\Throwable $e) {
                $this->traceError ??= $e::class;
                throw $e;
            } finally {
                try {
                    $this->finishWorkerRequest();
                } finally {
                    $this->workerRequestActive = false;
                }
            }
        }

        private function prepareWorkerRequest(): void {
            $db = $this->dbIfInitialized();
            if ($db !== null && $db->trans()) {
                try {
                    $db->rollbackAll();
                } catch (\Throwable $e) {
                    if (session_status() === PHP_SESSION_ACTIVE) {
                        try {
                            session_abort();
                        } catch (\Throwable $sessionError) { // @phpstan-ignore catch.neverThrown (session_abort() wywołuje close() własnego handlera, który może rzucić wyjątek.)
                            error_log('[PFrame] Stale worker session cleanup also failed: ' . $sessionError->getMessage());
                        }
                    }
                    throw $e;
                }
            }

            if (session_status() === PHP_SESSION_ACTIVE) {
                if (!session_write_close()) {
                    throw new \RuntimeException('Failed to close stale worker session.');
                }
            }

            if ($db !== null) {
                $db->resetRequestState();
            }

            $this->resetRequestState();
        }

        private function finishWorkerRequest(): void {
            $cleanupError = null;
            $db = $this->dbIfInitialized();
            if ($db !== null) {
                try {
                    if ($db->trans()) {
                        $db->rollbackAll();
                    }
                } catch (\Throwable $e) {
                    $cleanupError = $e;
                }
            }

            if (session_status() === PHP_SESSION_ACTIVE) {
                try {
                    $closed = $this->performance->traceEnabled()
                        ? $this->performance->measure('session.close', static fn(): bool => session_write_close())
                        : session_write_close();
                    if (!$closed) {
                        throw new \RuntimeException('Failed to close worker session.');
                    }
                } catch (\Throwable $e) {
                    if ($cleanupError === null) {
                        $cleanupError = $e;
                    } else {
                        error_log('[PFrame] Worker session cleanup also failed: ' . $e->getMessage());
                    }
                }
            }

            if ($cleanupError !== null) {
                $this->traceError ??= 'worker.cleanup:' . $cleanupError::class;
            }
            $this->logRequestTrace();
            $this->logRequestEvent();

            if ($db !== null) {
                try {
                    $db->resetRequestState();
                } catch (\Throwable $e) {
                    $cleanupError ??= $e;
                }
            }

            if ($cleanupError !== null) {
                throw $cleanupError;
            }
        }
    }

    class Db {
        private \PDO $pdo;
        private readonly string $driver;
        private ?Performance $performance = null;

        /** @var array<int, array{sql: string, time: float, execute_time: float, fetch_time: float, rows: int}> */
        private array $log = [];
        private int $savepointLevel = 0;
        private readonly bool $configuredLogQueries;
        private bool $logQueries;
        private int $lastRowCount = 0;
        private int $totalQueryCount = 0;
        private float $totalQueryTime = 0.0;
        private int $totalFetchedRows = 0;

        /** @param array<string, mixed> $config */
        public function __construct(array $config, ?Performance $performance = null) {
            $this->performance = $performance;
            if (array_key_exists('dsn', $config)) {
                $dsn = $config['dsn'];
                if (!is_string($dsn)) {
                    throw new \InvalidArgumentException('Database config "dsn" must be a string.');
                }
            } else {
                $host = $config['host'] ?? 'localhost';
                $port = $config['port'] ?? 3306;
                $name = $config['name'] ?? '';
                if (!is_string($host)) {
                    throw new \InvalidArgumentException('Database config "host" must be a string.');
                }
                if (!is_int($port) && !(is_string($port) && ctype_digit($port))) {
                    throw new \InvalidArgumentException('Database config "port" must be an integer.');
                }
                if (!is_string($name)) {
                    throw new \InvalidArgumentException('Database config "name" must be a string.');
                }
                $dsn = sprintf(
                    'mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4',
                    $host,
                    (int) $port,
                    $name,
                );
            }

            $user = $config['user'] ?? null;
            $password = $config['pass'] ?? null;
            if ($user !== null && !is_string($user)) {
                throw new \InvalidArgumentException('Database config "user" must be a string or null.');
            }
            if ($password !== null && !is_string($password)) {
                throw new \InvalidArgumentException('Database config "pass" must be a string or null.');
            }

            $connectStart = hrtime(true);
            try {
                $this->pdo = new \PDO(
                    $dsn,
                    $user,
                    $password,
                    [
                        \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION,
                        \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
                        \PDO::ATTR_EMULATE_PREPARES => false,
                    ],
                );
            } finally {
                $connectMs = (hrtime(true) - $connectStart) / 1_000_000;
                $this->performance?->record('db.connect', $connectMs);
                $this->performance?->traceEvent('db.connect', $connectStart, $connectMs);
            }
            $driver = $this->pdo->getAttribute(\PDO::ATTR_DRIVER_NAME);
            if (!is_string($driver)) {
                throw new \RuntimeException('PDO returned an invalid driver name.');
            }
            $this->driver = $driver;
            $sqlitePragmas = $config['sqlite_pragmas'] ?? [];
            if (!is_array($sqlitePragmas) || ($sqlitePragmas !== [] && $driver !== 'sqlite')) {
                throw new \InvalidArgumentException('Database config "sqlite_pragmas" requires SQLite and an array.');
            }
            $this->configureSqlitePragmas($sqlitePragmas);
            $logQueries = $config['log_queries'] ?? false;
            if (!is_bool($logQueries)) {
                throw new \InvalidArgumentException('Database config "log_queries" must be a boolean.');
            }
            $this->configuredLogQueries = $logQueries;
            $this->logQueries = $this->configuredLogQueries;
        }

        public function pdo(): \PDO {
            return $this->pdo;
        }

        public function driver(): string {
            return $this->driver;
        }

        public function setPerformance(?Performance $performance): void {
            $this->performance = $performance;
        }

        public function performance(): ?Performance {
            return $this->performance;
        }

        /** @param array<array-key, mixed> $pragmas */
        private function configureSqlitePragmas(array $pragmas): void {
            foreach ($pragmas as $name => $value) {
                if (!is_string($name) || !is_string($value) && !is_int($value)) {
                    throw new \InvalidArgumentException('Invalid SQLite pragma name or value.');
                }
                $value = strtoupper((string) $value);
                $expected = match ($name) {
                    'foreign_keys', 'trusted_schema' => match ($value) {
                        'ON', '1' => '1',
                        'OFF', '0' => '0',
                        default => null,
                    },
                    'journal_mode' => in_array($value, ['DELETE', 'TRUNCATE', 'PERSIST', 'MEMORY', 'WAL', 'OFF'], true)
                        ? strtolower($value) : null,
                    'synchronous' => match ($value) {
                        'OFF', '0' => '0',
                        'NORMAL', '1' => '1',
                        'FULL', '2' => '2',
                        'EXTRA', '3' => '3',
                        default => null,
                    },
                    'busy_timeout' => ctype_digit($value) ? (ltrim($value, '0') ?: '0') : null,
                    default => null,
                };
                if ($expected === null) {
                    throw new \InvalidArgumentException("Unsupported SQLite pragma {$name}={$value}.");
                }
                $this->pdo->exec("PRAGMA {$name} = {$value}");
                $statement = $this->pdo->query("PRAGMA {$name}");
                if ($statement === false) {
                    throw new \RuntimeException("SQLite pragma {$name} could not be read.");
                }
                $actual = $statement->fetchColumn();
                if (strtolower((string) $actual) !== $expected) {
                    throw new \RuntimeException("SQLite pragma {$name} is {$actual}, expected {$expected}.");
                }
            }
        }

        /**
         * @template T
         * @param array<int|string, mixed>|string|null $params
         * @param callable(\PDOStatement): T $consume
         * @return T
         */
        private function executeQuery(string $sql, array|string|null $params, ?bool $fetchesRows, callable $consume): mixed {
            $start = hrtime(true);
            $norm = is_string($params) ? [$params] : $params;
            $executeEnd = null;
            $this->lastRowCount = 0;
            try {
                $stmt = $this->pdo->prepare($sql);
                $stmt->execute($norm);
                $executeEnd = hrtime(true);
                $fetchesRows ??= $stmt->columnCount() > 0;
                $result = $consume($stmt);
                Events::recordStatement(spl_object_id($this), $sql, $this->lastRowCount, fn(): string|false => $this->pdo->lastInsertId());
                return $result;
            } finally {
                $end = hrtime(true);
                $this->recordQuery($sql, $norm, $start, $executeEnd ?? $end, $end, $fetchesRows === true && $executeEnd !== null);
            }
        }

        /** @param array<int|string, mixed>|null $params */
        private function recordQuery(string $sql, ?array $params, int $start, int $executeEnd, int $end, bool $fetchesRows): void {
            $executeSeconds = ($executeEnd - $start) / 1_000_000_000;
            $fetchSeconds = $fetchesRows ? ($end - $executeEnd) / 1_000_000_000 : 0.0;
            $totalSeconds = ($end - $start) / 1_000_000_000;
            $this->totalQueryCount++;
            $this->totalQueryTime += $totalSeconds;
            $this->totalFetchedRows += $fetchesRows ? $this->lastRowCount : 0;
            $this->performance?->record('db.execute', $executeSeconds * 1000);
            if ($fetchesRows) {
                $this->performance?->record('db.fetch', $fetchSeconds * 1000);
            }
            $this->performance?->record('db', $totalSeconds * 1000);
            $this->performance?->traceEvent('sql', $start, $totalSeconds * 1000, [
                'sql' => $sql,
                'execute_ms' => round($executeSeconds * 1000, 3),
                'fetch_ms' => round($fetchSeconds * 1000, 3),
                'rows' => $this->lastRowCount,
            ]);

            if ($this->logQueries) {
                $this->log[] = [
                    'sql' => $this->interpolate($sql, $params),
                    'time' => $totalSeconds,
                    'execute_time' => $executeSeconds,
                    'fetch_time' => $fetchSeconds,
                    'rows' => $this->lastRowCount,
                ];
            }
        }

        /** @param array<int|string, mixed>|null $params */
        private function interpolate(string $sql, ?array $params): string {
            if ($params === null || $params === []) {
                return $sql;
            }
            $i = 0;
            $replaced = preg_replace_callback('/\?/', function () use ($params, &$i): string {
                $v = $params[$i++] ?? null;
                if ($v === null) {
                    return 'NULL';
                }
                if (is_int($v) || is_float($v)) {
                    return (string) $v;
                }
                if (is_bool($v)) {
                    return $this->formatLogValue($v ? '1' : '');
                }
                if (is_string($v) || $v instanceof \Stringable) {
                    return $this->formatLogValue((string) $v);
                }
                return $this->formatLogValue('[unsupported ' . get_debug_type($v) . ']');
            }, $sql);
            return $replaced ?? $sql;
        }

        private function formatLogValue(string $value): string {
            if (preg_match('//u', $value) !== 1 || preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $value) === 1) {
                return "'[binary " . strlen($value) . " bytes]'";
            }

            if (mb_strlen($value) > 240) {
                $value = mb_substr($value, 0, 240) . '…';
            }

            return "'" . addslashes($value) . "'";
        }

        public function startQueryLog(): void {
            $this->log = [];
            $this->logQueries = true;
        }

        public function stopQueryLog(): void {
            $this->logQueries = $this->configuredLogQueries;
        }

        /** @return array<int, array{sql: string, time: float, execute_time: float, fetch_time: float, rows: int}> */
        public function queryLog(): array {
            return $this->log;
        }

        public function queryCount(): int {
            return count($this->log);
        }

        public function queryTime(): float {
            return array_sum(array_column($this->log, 'time'));
        }

        public function totalQueryCount(): int {
            return $this->totalQueryCount;
        }

        public function totalQueryTime(): float {
            return $this->totalQueryTime;
        }

        public function totalFetchedRows(): int {
            return $this->totalFetchedRows;
        }

        /** @return array{count: int, logged_count: int, total_ms: float, rows: int, queries: list<array{sql: string, ms: float, execute_ms: float, fetch_ms: float, rows: int}>, duplicates: list<array{pattern: string, count: int, total_ms: float}>, slowest: list<array{sql: string, ms: float, execute_ms: float, fetch_ms: float, rows: int}>} */
        public function queryDiagnostics(): array {
            $queries = [];
            foreach ($this->log as $entry) {
                $queries[] = [
                    'sql' => $entry['sql'],
                    'ms' => round($entry['time'] * 1000, 2),
                    'execute_ms' => round($entry['execute_time'] * 1000, 2),
                    'fetch_ms' => round($entry['fetch_time'] * 1000, 2),
                    'rows' => $entry['rows'],
                ];
            }

            $patterns = [];
            foreach ($queries as $query) {
                $pattern = (string) preg_replace(
                    ['/\'[^\']*\'/', '/\b\d+\b/', '/\s+/'],
                    ['?', '?', ' '],
                    $query['sql'],
                );
                $patterns[$pattern] ??= ['pattern' => $pattern, 'count' => 0, 'total_ms' => 0.0];
                $patterns[$pattern]['count']++;
                $patterns[$pattern]['total_ms'] += $query['ms'];
            }

            $duplicates = array_values(array_filter(
                $patterns,
                static fn(array $pattern): bool => $pattern['count'] > 1,
            ));
            usort($duplicates, static fn(array $a, array $b): int => $b['count'] <=> $a['count']);
            foreach ($duplicates as &$duplicate) {
                $duplicate['total_ms'] = round($duplicate['total_ms'], 2);
            }
            unset($duplicate);

            $slowest = $queries;
            usort($slowest, static fn(array $a, array $b): int => $b['ms'] <=> $a['ms']);

            return [
                'count' => $this->totalQueryCount,
                'logged_count' => count($queries),
                'total_ms' => round($this->totalQueryTime * 1000, 2),
                'rows' => $this->totalFetchedRows,
                'queries' => $queries,
                'duplicates' => $duplicates,
                'slowest' => array_slice($slowest, 0, 3),
            ];
        }

        /**
         * @param array<int|string, mixed>|string|null $params
         * @return int|list<array<string, mixed>>
         */
        public function exec(string $sql, array|string|null $params = null): int|array {
            return $this->executeQuery($sql, $params, null, function (\PDOStatement $stmt): int|array {
                if ($stmt->columnCount() > 0) {
                    $rows = $stmt->fetchAll(\PDO::FETCH_ASSOC);
                    self::assertAssociativeRows($rows);
                    $this->lastRowCount = count($rows);
                    return $rows;
                }
                $this->lastRowCount = $stmt->rowCount();
                return $this->lastRowCount;
            });
        }

        /** Execute a trusted SQLite migration script containing multiple statements. */
        public function execScript(string $sql): void {
            if ($this->driver !== 'sqlite') {
                throw new \LogicException('Multi-statement scripts require SQLite.');
            }
            $start = hrtime(true);
            $this->lastRowCount = 0;
            try {
                $this->pdo->exec($sql);
            } finally {
                $end = hrtime(true);
                $this->recordQuery($sql, null, $start, $end, $end, false);
            }
        }

        /** @param array<int|string, mixed>|string|null $params */
        public function var(string $sql, array|string|null $params = null): mixed {
            return $this->executeQuery($sql, $params, true, function (\PDOStatement $stmt): mixed {
                $row = $stmt->fetch(\PDO::FETCH_NUM);
                $this->lastRowCount = $row === false ? 0 : 1;
                if ($row === false) {
                    return null;
                }
                if (!is_array($row)) {
                    throw new \RuntimeException('PDO returned an invalid numeric row.');
                }
                return $row[0] ?? null;
            });
        }

        /**
         * @param array<int|string, mixed>|string|null $params
         * @return array<string, mixed>|null
         */
        public function row(string $sql, array|string|null $params = null): ?array {
            return $this->executeQuery($sql, $params, true, function (\PDOStatement $stmt): ?array {
                $row = $stmt->fetch(\PDO::FETCH_ASSOC);
                $this->lastRowCount = $row === false ? 0 : 1;
                if ($row === false) {
                    return null;
                }
                if (!is_array($row)) {
                    throw new \RuntimeException('PDO returned an invalid associative row.');
                }
                self::assertAssociativeRow($row);
                return $row;
            });
        }

        /**
         * @param array<int|string, mixed>|string|null $params
         * @return list<array<string, mixed>>
         */
        public function results(string $sql, array|string|null $params = null): array {
            return $this->executeQuery($sql, $params, true, function (\PDOStatement $stmt): array {
                $rows = $stmt->fetchAll(\PDO::FETCH_ASSOC);
                self::assertAssociativeRows($rows);
                $this->lastRowCount = count($rows);
                return $rows;
            });
        }

        /**
         * @param array<array-key, mixed> $row
         * @phpstan-assert array<string, mixed> $row
         */
        private static function assertAssociativeRow(array $row): void {
            foreach ($row as $column => $value) {
                if (!is_string($column)) {
                    throw new \RuntimeException('Database result columns must have non-numeric names; alias numeric expressions.');
                }
            }
        }

        /**
         * @param array<array-key, mixed> $rows
         * @phpstan-assert list<array<string, mixed>> $rows
         */
        private static function assertAssociativeRows(array $rows): void {
            if (!array_is_list($rows)) {
                throw new \RuntimeException('PDO returned an invalid result list.');
            }
            // Wiersze jednego zapytania mają te same nazwy kolumn, więc wystarczy sprawdzić pierwszy.
            $first = $rows[0] ?? [];
            if (!is_array($first)) {
                throw new \RuntimeException('PDO returned an invalid associative row.');
            }
            self::assertAssociativeRow($first);
        }

        /**
         * @param array<int|string, mixed>|string|null $params
         * @return list<mixed>
         */
        public function col(string $sql, array|string|null $params = null): array {
            return $this->executeQuery($sql, $params, true, function (\PDOStatement $stmt): array {
                $values = array_values($stmt->fetchAll(\PDO::FETCH_COLUMN));
                $this->lastRowCount = count($values);
                return $values;
            });
        }

        /** @param array<int|string, mixed>|string|null $params */
        public function insertGetId(string $sql, array|string|null $params = null): int {
            $this->executeQuery($sql, $params, false, function (\PDOStatement $stmt): void {
                $this->lastRowCount = $stmt->rowCount();
            });
            if ($this->lastRowCount === 0) {
                return 0;
            }
            return (int) $this->pdo->lastInsertId();
        }

        public function lastInsertId(?string $name = null): string|false {
            return $this->pdo->lastInsertId($name);
        }

        /**
         * @param array<int, string> $columns
         * @param array<int, array<int, mixed>> $rows
         */
        public function batchInsert(string $table, array $columns, array $rows, string $mode = 'INSERT'): void {
            if ($rows === [] || $columns === []) {
                return;
            }

            $allowedModes = ['INSERT', 'REPLACE', 'INSERT OR REPLACE', 'INSERT OR IGNORE', 'INSERT IGNORE'];
            $mode = strtoupper($mode);
            if (!in_array($mode, $allowedModes, true)) {
                throw new \InvalidArgumentException('Invalid insert mode: ' . $mode);
            }

            $colCount = count($columns);
            foreach ($rows as $row) {
                if (count($row) !== $colCount) {
                    throw new \InvalidArgumentException('Each insert row must match the number of columns.');
                }
            }

            $quoteIdentifier = static fn(string $identifier): string => '`' . str_replace('`', '``', $identifier) . '`';
            $colList = implode(', ', array_map($quoteIdentifier, $columns));
            $quotedTable = $quoteIdentifier($table);
            $rowPlaceholder = '(' . implode(',', array_fill(0, $colCount, '?')) . ')';
            $maxParams = $this->driver === 'sqlite' ? 999 : 65535;
            $chunkSize = max(1, (int) floor($maxParams / $colCount));

            foreach (array_chunk($rows, $chunkSize) as $chunk) {
                $placeholders = implode(',', array_fill(0, count($chunk), $rowPlaceholder));
                $params = [];
                foreach ($chunk as $row) {
                    foreach ($row as $value) {
                        $params[] = $value;
                    }
                }
                $this->exec("$mode INTO $quotedTable ($colList) VALUES $placeholders", $params);
            }
        }

        public function begin(string $mode = 'deferred'): bool {
            if ($mode !== 'deferred' && $mode !== 'immediate') {
                throw new \InvalidArgumentException('Transaction mode must be deferred or immediate.');
            }
            if ($mode === 'immediate' && $this->driver !== 'sqlite') {
                throw new \LogicException('Immediate transactions require SQLite.');
            }
            if ($this->pdo->inTransaction()) {
                if ($mode === 'immediate') {
                    throw new \LogicException('Cannot start an immediate transaction inside an active transaction.');
                }
                $nextLevel = $this->savepointLevel + 1;
                $this->pdo->exec("SAVEPOINT sp_{$nextLevel}");
                $this->savepointLevel = $nextLevel;
                Events::transactionBegin(spl_object_id($this), "sp_{$nextLevel}");
                return true;
            }

            $this->savepointLevel = 0;
            if ($mode === 'immediate') {
                $begin = fn(): bool => $this->pdo->exec('BEGIN IMMEDIATE') !== false;
                $started = $this->performance?->measure('db.begin', $begin) ?? $begin();
            } else {
                $started = $this->pdo->beginTransaction();
            }
            if ($started) {
                Events::transactionBegin(spl_object_id($this));
            }
            return $started;
        }

        /**
         * @template T
         * @param callable(self): T $callback
         * @return T
         */
        public function transaction(callable $callback, string $mode = 'deferred'): mixed {
            $hadTransaction = $this->trans();
            $previousLevel = $this->savepointLevel;
            $this->begin($mode);
            $ownedLevel = $this->savepointLevel;
            try {
                $result = $callback($this);
                if (!$this->trans() || $this->savepointLevel !== $ownedLevel) {
                    throw new \LogicException('Transaction callback left a nested transaction open or closed its transaction.');
                }
                $this->commit();
                return $result;
            } catch (\Throwable $error) {
                if (!$hadTransaction) {
                    $this->rollbackAll();
                } else {
                    while ($this->trans() && $this->savepointLevel > $previousLevel) {
                        $this->rollback();
                    }
                }
                throw $error;
            }
        }

        public function commit(): bool {
            if ($this->savepointLevel > 0) {
                $this->pdo->exec("RELEASE SAVEPOINT sp_{$this->savepointLevel}");
                Events::transactionCommit(spl_object_id($this), false, "sp_{$this->savepointLevel}");
                $this->savepointLevel--;
                return true;
            }

            $committed = $this->pdo->commit();
            if ($committed) {
                Events::transactionCommit(spl_object_id($this), true);
            }
            return $committed;
        }

        public function rollback(): bool {
            if ($this->savepointLevel > 0) {
                $this->pdo->exec("ROLLBACK TO SAVEPOINT sp_{$this->savepointLevel}");
                $this->pdo->exec("RELEASE SAVEPOINT sp_{$this->savepointLevel}");
                Events::transactionRollback(spl_object_id($this), false, "sp_{$this->savepointLevel}");
                $this->savepointLevel--;
                return true;
            }

            $rolledBack = $this->pdo->rollBack();
            Events::transactionRollback(spl_object_id($this), true);
            return $rolledBack;
        }

        public function rollbackAll(): bool {
            if (!$this->pdo->inTransaction()) {
                $this->savepointLevel = 0;
                return false;
            }

            $rolledBack = $this->pdo->rollBack();
            if ($rolledBack) {
                $this->savepointLevel = 0;
            }
            Events::transactionRollback(spl_object_id($this), true);
            return $rolledBack;
        }

        public function trans(): bool {
            return $this->pdo->inTransaction();
        }

        public function count(): int {
            return $this->lastRowCount;
        }

        /** @param array<int, mixed> $items */
        public function placeholders(array $items): string {
            return implode(', ', array_fill(0, count($items), '?'));
        }

        public function log(): string {
            if ($this->log === []) {
                return '';
            }
            $lines = [];
            foreach ($this->log as $entry) {
                $lines[] = sprintf('(%.2fms) %s', $entry['time'] * 1000, $entry['sql']);
            }
            return implode("\n", $lines);
        }

        public function resetRequestState(): void {
            $this->log = [];
            $this->logQueries = $this->configuredLogQueries;
            $this->lastRowCount = 0;
            $this->totalQueryCount = 0;
            $this->totalQueryTime = 0.0;
            $this->totalFetchedRows = 0;
            if (!$this->pdo->inTransaction()) {
                $this->savepointLevel = 0;
            }
        }
    }

    class View {
        private ?string $layoutFile = null;
        private readonly string $realBasePath;
        private ?Performance $performance = null;

        /** @var array<string, mixed> */
        private array $layoutData = [];

        /** @var list<array{template: string, ms: float}> */
        private array $renderLog = [];

        public function __construct(private readonly string $basePath) {
            $resolved = realpath($basePath);
            if ($resolved === false) {
                throw new \RuntimeException('View base path not found: ' . $basePath);
            }
            $this->realBasePath = $resolved;
        }

        /** @return list<array{template: string, ms: float}> */
        public function renderLog(): array {
            return $this->renderLog;
        }

        public function renderTime(): float {
            return array_sum(array_column($this->renderLog, 'ms'));
        }

        public function setPerformance(?Performance $performance): void {
            $this->performance = $performance;
        }

        /** @param array<string, mixed> $data */
        public function render(string $template, array $data = []): string {
            $this->layoutFile = null;
            $this->layoutData = [];

            $content = $this->renderFile($template, $data);
            $layoutFile = $this->layoutFile;
            /** @phpstan-ignore-next-line dynamic include can call View::layout() */
            if ($layoutFile !== null) {
                $layoutData = array_merge($data, $this->layoutData, ['content' => $content]);
                $this->layoutFile = null;
                $content = $this->renderFile($layoutFile, $layoutData);
            }
            return $content;
        }

        /** @param array<string, mixed> $data */
        public function layout(string $file, array $data = []): void {
            $this->layoutFile = $file;
            $this->layoutData = $data;
        }

        /** @param array<string, mixed> $data */
        public function partial(string $template, array $data = []): string {
            return $this->renderFile($template, $data);
        }

        /** @param array<string, mixed> $data */
        private function renderFile(string $template, array $data): string {
            $filePath = rtrim($this->basePath, '/') . '/' . ltrim($template, '/');
            $realBase = $this->realBasePath;
            $realFile = realpath($filePath);
            if ($realFile === false || !str_starts_with($realFile, $realBase . '/')) {
                throw new \RuntimeException('Template not found: ' . $template);
            }

            $start = hrtime(true);
            $initialBufferLevel = ob_get_level();
            ob_start();
            try {
                (static function (array $__pframeData, string $__pframePath, View $__pframeView): void {
                    extract($__pframeData, EXTR_SKIP);
                    $view = $__pframeView;
                    include $__pframePath;
                })($data, $realFile, $this);
            } catch (\Throwable $e) {
                while (ob_get_level() > $initialBufferLevel) {
                    $levelBeforeClean = ob_get_level();
                    @ob_end_clean();
                    if (ob_get_level() >= $levelBeforeClean) {
                        break;
                    }
                }
                $milliseconds = (hrtime(true) - $start) / 1_000_000;
                $this->performance?->record('view', $milliseconds);
                $this->performance?->traceEvent('template', $start, $milliseconds, [
                    'template' => $template,
                    'error' => $e::class,
                ]);
                throw $e;
            }

            if (ob_get_level() <= $initialBufferLevel) {
                throw new \RuntimeException('Template closed the framework output buffer: ' . $template);
            }

            $result = '';
            while (ob_get_level() > $initialBufferLevel) {
                $levelBeforeClean = ob_get_level();
                $chunk = ob_get_clean();
                if (ob_get_level() >= $levelBeforeClean) {
                    while (ob_get_level() > $initialBufferLevel) {
                        $levelBeforeFallbackClean = ob_get_level();
                        @ob_end_clean();
                        if (ob_get_level() >= $levelBeforeFallbackClean) {
                            break;
                        }
                    }
                    throw new \RuntimeException('Failed to collect template output: ' . $template);
                }
                $result = $chunk . $result;
            }
            $milliseconds = (hrtime(true) - $start) / 1_000_000;
            $this->renderLog[] = ['template' => $template, 'ms' => round($milliseconds, 2)];
            $this->performance?->record('view', $milliseconds);
            $this->performance?->traceEvent('template', $start, $milliseconds, ['template' => $template]);
            return $result;
        }
    }

    class Session implements \SessionHandlerInterface, \SessionUpdateTimestampHandlerInterface {
        public const INTENDED_URL_KEY = '_intended_url';
        // Niezmieniona sesja odświeża `stamp` najwyżej raz na tyle sekund (i nie rzadziej niż co 1/10 czasu życia).
        private const STAMP_REFRESH_SECONDS = 60;
        private ?string $lockName = null;
        private ?string $lockedSessionId = null;
        private bool $lockAcquired = false;
        private bool $lockTimedOut = false;
        private readonly bool $useAdvisoryLock;
        private readonly ?string $fileLockDir;
        /** @var resource|null */
        private $fileLockHandle = null;
        private string $initialData = '';
        private bool $initialDataLoaded = false;
        private ?string $stampSessionId = null;
        private int $stamp = 0;
        private readonly ?Performance $performance;

        public function __construct(
            private readonly Db $db,
            private readonly bool $advisory = true,
            private readonly int $lockTimeout = 5,
            ?string $lockDir = null,
        ) {
            $this->performance = $this->db->performance();
            $this->useAdvisoryLock = $this->advisory && $this->db->driver() === 'mysql';
            $this->fileLockDir = $this->advisory && !$this->useAdvisoryLock
                ? $this->resolveFileLockDir($lockDir)
                : null;
            $this->lockAcquired = !$this->advisory;
        }

        /**
         * @param array{
         *     lifetime?: int,
         *     path?: string|null,
         *     domain?: string|null,
         *     secure?: bool,
         *     httponly?: bool,
         *     samesite?: 'Lax'|'lax'|'None'|'none'|'Strict'|'strict'
         * } $cookieParams
         */
        public function register(array $cookieParams = []): void {
            session_set_save_handler($this, true);
            $defaults = [
                'lifetime' => 7200,
                'path' => '/',
                'domain' => '',
                'secure' => true,
                'httponly' => true,
                'samesite' => 'Lax',
            ];
            $params = array_merge($defaults, $cookieParams);

            $ini = [
                'session.use_strict_mode' => '1',
                'session.use_only_cookies' => '1',
                'session.use_trans_sid' => '0',
                'session.sid_length' => '64',
                'session.sid_bits_per_character' => '6',
                'session.cookie_httponly' => $params['httponly'] ? '1' : '0',
                'session.cookie_secure' => $params['secure'] ? '1' : '0',
                'session.cookie_samesite' => (string) $params['samesite'],
            ];
            if ($params['lifetime'] !== 0) {
                $ini['session.gc_maxlifetime'] = (string) $params['lifetime'];
            }
            foreach ($ini as $key => $value) {
                @ini_set($key, $value);
            }

            $params['path'] ??= '';
            $params['domain'] ??= '';
            session_set_cookie_params($params);
        }

        public function regenerate(bool $deleteOld = true): bool {
            return session_regenerate_id($deleteOld);
        }

        public function open(string $path, string $name): bool {
            $this->releaseLock();
            $this->initialData = '';
            $this->initialDataLoaded = false;
            $this->stampSessionId = null;
            return true;
        }

        public function read(string $id): string|false {
            if (!$this->ensureLock($id)) {
                // Timeout blokady nie może skończyć się pustą sesją (utrata CSRF/logowania); session_start() przerywa się bez zapisu.
                if ($this->lockTimedOut) {
                    throw SessionLockException::timeout();
                }
                return false;
            }

            try {
                $row = $this->db->row(
                    'SELECT data, stamp FROM sessions WHERE session_id = ? AND stamp >= ?',
                    [$id, $this->sessionCutoff()],
                );
                $data = $row['data'] ?? null;
                $stamp = $row['stamp'] ?? null;
                $result = is_string($data) ? $data : '';
                $this->initialData = $result;
                $this->initialDataLoaded = true;
                $this->stampSessionId = is_numeric($stamp) ? $id : null;
                $this->stamp = is_numeric($stamp) ? (int) $stamp : 0;
                return $result;
            } catch (\Throwable $e) {
                $this->releaseLock();
                throw $e;
            }
        }

        public function validateId(string $id): bool {
            try {
                return $this->db->var(
                    'SELECT 1 FROM sessions WHERE session_id = ? AND stamp >= ?',
                    [$id, $this->sessionCutoff()],
                ) !== null;
            } catch (\Throwable $e) {
                error_log('[SESSION] ID validation failed for ' . $this->sessionLabel($id) . ': ' . $e->getMessage());
                return false;
            }
        }

        public function write(string $id, string $data): bool {
            if (!$this->ensureLock($id)) {
                error_log('[SESSION] Refusing write without session lock for ' . $this->sessionLabel($id));
                return false;
            }

            try {
                if ($this->initialDataLoaded && $data === $this->initialData) {
                    return $this->refreshTimestamp($id, $data);
                }

                $this->persist($id, $data);
            } finally {
                $this->releaseLock();
            }

            return true;
        }

        public function updateTimestamp(string $id, string $data): bool {
            if (!$this->ensureLock($id)) {
                error_log('[SESSION] Refusing timestamp update without session lock for ' . $this->sessionLabel($id));
                return false;
            }

            try {
                return $this->refreshTimestamp($id, $data);
            } finally {
                $this->releaseLock();
            }
        }

        public function close(): bool {
            $this->releaseLock();
            return true;
        }

        public function destroy(string $id): bool {
            if (!$this->ensureLock($id)) {
                error_log('[SESSION] Refusing destroy without session lock for ' . $this->sessionLabel($id));
                return false;
            }

            try {
                $this->db->exec('DELETE FROM sessions WHERE session_id = ?', [$id]);
            } finally {
                $this->initialData = '';
                $this->initialDataLoaded = false;
                $this->stampSessionId = null;
                $this->releaseLock();
            }
            return true;
        }

        public function gc(int $max_lifetime): int|false {
            $result = $this->db->exec('DELETE FROM sessions WHERE stamp < ?', [time() - $max_lifetime]);
            return is_int($result) ? $result : false;
        }

        public static function pullIntendedUrl(string $default = '/'): string {
            $url = $_SESSION[self::INTENDED_URL_KEY] ?? null;
            unset($_SESSION[self::INTENDED_URL_KEY]);

            if (
                !is_string($url) || !str_starts_with($url, '/') || str_starts_with($url, '//')
                || str_contains($url, '\\') || preg_match('/[\x00-\x1F\x7F]/', $url) === 1
            ) {
                return $default;
            }

            return $url;
        }

        private function ensureLock(string $id): bool {
            if (!$this->advisory) {
                $this->lockAcquired = true;
                return true;
            }
            if ($this->lockAcquired && $this->lockedSessionId === $id) {
                return true;
            }
            if ($this->lockAcquired) {
                $this->releaseLock();
            }

            $this->lockTimedOut = false;
            $acquire = fn(): bool => $this->useAdvisoryLock
                ? $this->acquireAdvisoryLock($id)
                : $this->acquireFileLock($id);
            if ($this->performance === null) {
                return $acquire();
            }
            return $this->performance->measure('session.lock', $acquire);
        }

        private function acquireAdvisoryLock(string $id): bool {
            $this->lockName = 'sess_' . substr(hash('sha256', $id), 0, 32);
            $this->lockAcquired = false;
            $this->lockedSessionId = null;

            try {
                $timeout = max(0, $this->lockTimeout);
                $result = $this->db->var('SELECT GET_LOCK(?, ?)', [$this->lockName, $timeout]);
                if ($result === 1 || $result === '1') {
                    $this->lockAcquired = true;
                    $this->lockedSessionId = $id;
                    return true;
                }

                error_log('[SESSION] Advisory lock timeout for ' . $this->lockName);
                $this->lockName = null;
                $this->lockTimedOut = true;
            } catch (\Throwable $e) {
                error_log('[SESSION] Advisory lock error for ' . ($this->lockName ?? 'unknown') . ': ' . $e->getMessage());
                $this->lockName = null;
            }

            return false;
        }

        private function refreshTimestamp(string $id, string $data): bool {
            if ($this->stampSessionId !== $id) {
                $this->refreshOrCreate($id, $data);
                return true;
            }

            $now = time();
            if ($now - $this->stamp < $this->stampRefreshSeconds()) {
                return true;
            }

            $updated = $this->db->exec('UPDATE sessions SET stamp = ? WHERE session_id = ?', [$now, $id]);
            if ($updated === 0 && $this->rowMissing($id)) {
                return true;
            }
            $this->rememberRow($id, $data, $now);

            return true;
        }

        /**
         * Niezmienione dane bez trafionego read() (nowe ID, wiersz przeterminowany przy odczycie albo wywołanie bez read()):
         * aktywny wiersz dostaje sam stamp, przeterminowany jest zastępowany, a brakujący powstaje.
         */
        private function refreshOrCreate(string $id, string $data): void {
            [$ip, $agent] = $this->clientMetadata();
            $stamp = time();
            $cutoff = $this->sessionCutoff();
            // Aktualność wiersza ocenia sama instrukcja, bo mógł zostać odświeżony już po read().
            // MySQL przypisuje od lewej, więc stamp jest ostatni: warunki pozostałych kolumn czytają stary.
            $onConflict = $this->db->driver() === 'sqlite'
                ? 'ON CONFLICT(session_id) DO UPDATE SET '
                    . 'data = CASE WHEN sessions.stamp < ? THEN excluded.data ELSE sessions.data END, '
                    . 'ip = CASE WHEN sessions.stamp < ? THEN excluded.ip ELSE sessions.ip END, '
                    . 'agent = CASE WHEN sessions.stamp < ? THEN excluded.agent ELSE sessions.agent END, '
                    . 'stamp = excluded.stamp'
                : 'ON DUPLICATE KEY UPDATE '
                    . 'data = IF(stamp < ?, VALUES(data), data), '
                    . 'ip = IF(stamp < ?, VALUES(ip), ip), '
                    . 'agent = IF(stamp < ?, VALUES(agent), agent), '
                    . 'stamp = VALUES(stamp)';
            $this->db->exec(
                'INSERT INTO sessions (session_id, data, ip, agent, stamp) VALUES (?, ?, ?, ?, ?) ' . $onConflict,
                [$id, $data, $ip, $agent, $stamp, $cutoff, $cutoff, $cutoff],
            );
            $this->rememberRow($id, $data, $stamp);
        }

        private function rowMissing(string $id): bool {
            return $this->db->var('SELECT 1 FROM sessions WHERE session_id = ?', [$id]) === null;
        }

        private function rememberRow(string $id, string $data, int $stamp): void {
            $this->initialData = $data;
            $this->initialDataLoaded = true;
            $this->stampSessionId = $id;
            $this->stamp = $stamp;
        }

        /** @return array{string, string} IP i User-Agent żądania przycięte do rozmiaru kolumn */
        private function clientMetadata(): array {
            $ip = $_SERVER['REMOTE_ADDR'] ?? '';
            $agent = $_SERVER['HTTP_USER_AGENT'] ?? '';

            return [
                substr(is_string($ip) ? $ip : '', 0, 45),
                mb_substr(mb_scrub(is_string($agent) ? $agent : '', 'UTF-8'), 0, 5000),
            ];
        }

        private function sessionLifetime(): int {
            return max(0, (int) ini_get('session.gc_maxlifetime'));
        }

        private function sessionCutoff(): int {
            return time() - $this->sessionLifetime();
        }

        private function stampRefreshSeconds(): int {
            return min(self::STAMP_REFRESH_SECONDS, intdiv($this->sessionLifetime(), 10));
        }

        private function persist(string $id, string $data): void {
            [$ip, $agent] = $this->clientMetadata();
            $stamp = time();

            if ($this->stampSessionId === $id) {
                // Wiersz istniał przy read(); jego brak teraz to unieważnienie sesji (np. „wyloguj wszędzie”), nie odtwarzaj go.
                $updated = $this->db->exec(
                    'UPDATE sessions SET data = ?, ip = ?, agent = ?, stamp = ? WHERE session_id = ?',
                    [$data, $ip, $agent, $stamp, $id],
                );
                if ($updated === 0 && $this->rowMissing($id)) {
                    return;
                }
            } elseif ($this->db->driver() === 'sqlite') {
                $this->db->exec(
                    'INSERT OR REPLACE INTO sessions (session_id, data, ip, agent, stamp) VALUES (?, ?, ?, ?, ?)',
                    [$id, $data, $ip, $agent, $stamp],
                );
            } else {
                $this->db->exec(
                    'INSERT INTO sessions (session_id, data, ip, agent, stamp) VALUES (?, ?, ?, ?, ?) '
                    . 'ON DUPLICATE KEY UPDATE data=VALUES(data), ip=VALUES(ip), agent=VALUES(agent), stamp=VALUES(stamp)',
                    [$id, $data, $ip, $agent, $stamp],
                );
            }

            $this->rememberRow($id, $data, $stamp);
        }

        private function sessionLabel(string $id): string {
            return substr(hash('sha256', $id), 0, 16);
        }

        private function acquireFileLock(string $id): bool {
            if ($this->fileLockDir === null) {
                return false;
            }

            $path = $this->fileLockPath($id);
            $handle = @fopen($path, 'c');
            if ($handle === false) {
                error_log('[SESSION] Cannot open file lock: ' . $path);
                return false;
            }
            @chmod($path, 0600);

            $timeout = max(0, $this->lockTimeout);
            $deadline = microtime(true) + $timeout;
            do {
                if (@flock($handle, LOCK_EX | LOCK_NB)) {
                    $this->fileLockHandle = $handle;
                    $this->lockAcquired = true;
                    $this->lockedSessionId = $id;
                    return true;
                }
                if ($timeout === 0 || microtime(true) >= $deadline) {
                    break;
                }
                usleep(10_000);
            } while (true);

            fclose($handle);
            error_log('[SESSION] File lock timeout for session ' . hash('sha256', $id));
            $this->lockTimedOut = true;
            return false;
        }

        private function fileLockPath(string $id): string {
            if ($this->fileLockDir === null) {
                throw new \LogicException('Session file lock directory is not configured.');
            }

            return $this->fileLockDir . '/' . substr(hash('sha256', $id), 0, 3) . '.lock';
        }

        private function releaseLock(): void {
            if (is_resource($this->fileLockHandle)) {
                @flock($this->fileLockHandle, LOCK_UN);
                fclose($this->fileLockHandle);
                $this->fileLockHandle = null;
            }

            if ($this->lockName !== null) {
                try {
                    $this->db->var('SELECT RELEASE_LOCK(?)', [$this->lockName]);
                } catch (\Throwable $e) {
                    error_log("[SESSION] Lock release failed ({$this->lockName}): " . $e->getMessage());
                }
            }

            $this->lockName = null;
            $this->lockedSessionId = null;
            $this->lockAcquired = !$this->advisory;
        }

        private function resolveFileLockDir(?string $lockDir): string {
            $isDefault = $lockDir === null;
            if ($lockDir === null) {
                $uid = function_exists('posix_geteuid') ? posix_geteuid() : getmyuid();
                $lockDir = sys_get_temp_dir() . '/pframe-session-locks-' . (string) $uid;
            }

            if (is_link($lockDir)) {
                throw new \RuntimeException('Session lock directory cannot be a symlink: ' . $lockDir);
            }
            if (!is_dir($lockDir) && !@mkdir($lockDir, 0700, true) && !is_dir($lockDir)) {
                throw new \RuntimeException('Cannot create session lock directory: ' . $lockDir);
            }

            $resolved = realpath($lockDir);
            if ($resolved === false || !is_dir($resolved) || !is_writable($resolved)) {
                throw new \RuntimeException('Session lock directory is not writable: ' . $lockDir);
            }

            if ($isDefault) {
                @chmod($resolved, 0700);
                $owner = fileowner($resolved);
                $uid = function_exists('posix_geteuid') ? posix_geteuid() : getmyuid();
                if ($owner !== false && $uid !== false && $owner !== $uid) {
                    throw new \RuntimeException('Session lock directory has unexpected owner: ' . $resolved);
                }
            }

            return $resolved;
        }
    }

    class Csrf {
        private const SESSION_KEY = '_csrf_token';

        private const SECRET_KEY = '_csrf_secret';

        public const FIELD_NAME = 'csrf_token';
        public const EXPIRED_MESSAGE = 'Sesja wygasła. Odśwież stronę.';

        public static function token(): string {
            $token = $_SESSION[self::SESSION_KEY] ?? null;
            if (!is_string($token) || $token === '') {
                $token = bin2hex(random_bytes(32));
                $_SESSION[self::SESSION_KEY] = $token;
            }

            return $token;
        }

        public static function validate(?string $token): bool {
            if ($token === null || $token === '') {
                return false;
            }

            $stored = $_SESSION[self::SESSION_KEY] ?? null;
            if (!is_string($stored) || $stored === '') {
                return false;
            }

            return hash_equals($stored, $token);
        }

        public static function requestToken(Request $request): ?string {
            $raw = $request->post(self::FIELD_NAME) ?? $request->header('X-Csrf-Token');
            return is_scalar($raw) ? (string) $raw : null;
        }

        public static function nonce(string $action): string {
            $secret = $_SESSION[self::SECRET_KEY] ?? null;
            if (!is_string($secret) || $secret === '') {
                $secret = bin2hex(random_bytes(32));
                $_SESSION[self::SECRET_KEY] = $secret;
            }

            return hash_hmac('sha256', $action, $secret);
        }

        public static function verifyNonce(string $action, ?string $token): bool {
            $secret = $_SESSION[self::SECRET_KEY] ?? null;
            if ($token === null || $token === '' || !is_string($secret) || $secret === '') {
                return false;
            }

            return hash_equals(hash_hmac('sha256', $action, $secret), $token);
        }

        public static function hiddenInput(?string $action = null): string {
            $token = $action !== null ? self::nonce($action) : self::token();
            $escaped = htmlspecialchars($token, ENT_QUOTES, 'UTF-8');
            return '<input type="hidden" name="' . self::FIELD_NAME . '" value="' . $escaped . '">';
        }
    }

    class Flash {
        private const SESSION_KEY = '_flash_messages';
        // Leave room for authentication and other data in the TEXT-backed session.
        private const MAX_SERIALIZED_BYTES = 16384;

        public function add(string $type, string $text): void {
            $messages = $this->messages();
            $message = ['type' => $type, 'text' => $text];
            if (!in_array($message, $messages, true)) {
                $messages[] = $message;
            }
            while (strlen(serialize($messages)) > self::MAX_SERIALIZED_BYTES) {
                array_shift($messages);
            }
            $_SESSION[self::SESSION_KEY] = $messages;
            Events::record('ui', 'flash_added', Events::flashContext($type, $text));
        }

        /** @return list<array{type: string, text: string}> */
        public function get(): array {
            $messages = $this->messages();
            unset($_SESSION[self::SESSION_KEY]);
            foreach ($messages as $message) {
                Events::record('ui', 'flash_rendered', Events::flashContext($message['type'], $message['text']), null, 'shown');
            }
            return $messages;
        }

        public function has(): bool {
            return $this->messages() !== [];
        }

        /** @return list<array{type: string, text: string}> */
        private function messages(): array {
            $stored = $_SESSION[self::SESSION_KEY] ?? [];
            if (!is_array($stored)) {
                return [];
            }

            $messages = [];
            foreach ($stored as $message) {
                if (!is_array($message)) {
                    continue;
                }
                $type = $message['type'] ?? null;
                $text = $message['text'] ?? null;
                if (is_string($type) && is_string($text)) {
                    $messages[] = ['type' => $type, 'text' => $text];
                }
            }
            return $messages;
        }

        public function success(string $text): void {
            $this->add('success', $text);
        }

        public function error(string $text): void {
            $this->add('error', $text);
        }

        public function warning(string $text): void {
            $this->add('warning', $text);
        }

        public function info(string $text): void {
            $this->add('info', $text);
        }
    }

    class Middleware {
        /** @return callable(Request, callable): Response */
        public static function auth(string $loginRoute = 'login', string $message = 'Musisz się zalogować.'): callable {
            return function (Request $req, callable $next) use ($loginRoute, $message): Response {
                $user = $_SESSION['user'] ?? null;
                $hasValidUser = is_array($user)
                    && array_filter(array_keys($user), 'is_string') !== [];
                if (!$hasValidUser) {
                    if (in_array($req->method, ['GET', 'HEAD'], true)) {
                        $queryString = http_build_query($req->query, '', '&', PHP_QUERY_RFC3986);
                        $_SESSION[Session::INTENDED_URL_KEY] = $req->path . ($queryString !== '' ? '?' . $queryString : '');
                    }

                    (new Flash())->warning($message);
                    try {
                        return Response::redirect(App::instance()->url($loginRoute));
                    } catch (\Throwable) {
                        return Response::redirect('/login');
                    }
                }

                return $next($req);
            };
        }

        /**
         * @param list<string> $methods
         * @return callable(Request, callable): Response
         */
        public static function csrf(array $methods = ['POST', 'PUT', 'PATCH', 'DELETE'], string $message = Csrf::EXPIRED_MESSAGE): callable {
            $allowedMethods = array_values(array_unique(array_map(static fn($method) => strtoupper((string) $method), $methods)));

            return function (Request $req, callable $next) use ($allowedMethods, $message): Response {
                if (in_array($req->method, $allowedMethods, true)) {
                    if (!Csrf::validate(Csrf::requestToken($req))) {
                        Events::record('auth', 'csrf_failed', [], null, 'rejected');
                        throw HttpException::forbidden($message);
                    }
                }

                return $next($req);
            };
        }
    }

    abstract class Controller {
        public Request $request;
        /** @var array<string, mixed> */
        protected array $data = [];

        protected function set(string $key, mixed $value): static {
            $this->data[$key] = $value;
            return $this;
        }

        protected function get(string $key, mixed $default = null): mixed {
            return $this->data[$key] ?? $default;
        }

        /** @param array<string, mixed> $data */
        protected function render(string $template, array $data = []): Response {
            $app = App::instance();
            $viewPath = $app->config('view_path', 'templates');
            if (!is_string($viewPath)) {
                throw new \RuntimeException('Config "view_path" must be a string.');
            }
            $view = new View($viewPath);
            $app->setLastView($view);

            $merged = array_merge($this->data, $data);
            $merged['flash'] = (new Flash())->get();
            $merged['csrf_token'] = Csrf::token();
            $merged['csrf_input'] = Csrf::hiddenInput();
            $merged['url'] = static fn(string $name, array $params = []): string => $app->url($name, $params);

            return Response::html($view->render($template, $merged));
        }

        protected function json(mixed $data, int $status = 200): Response {
            return Response::json($data, $status);
        }

        /** @param array<string, mixed> $data */
        protected function jsonSuccess(array $data = []): Response {
            return Response::json(array_merge(['success' => true], $data));
        }

        /** @param array<string, mixed> $extra */
        protected function jsonError(string $message, int $status = 400, array $extra = []): Response {
            return Response::json(array_merge(['success' => false, 'message' => $message], $extra), $status);
        }

        protected function flash(string $type, string $message): void {
            (new Flash())->add($type, $message);
        }

        protected function redirect(string $url, int $status = 302): Response {
            return Response::redirect($url, $status);
        }

        /** @param array<string|int, mixed> $params */
        protected function redirectRoute(string $name, array $params = [], int $status = 302): Response {
            return $this->redirect(App::instance()->url($name, $params), $status);
        }

        protected function flashAndRedirect(string $type, string $message, string $url): Response {
            $this->flash($type, $message);
            return $this->redirect($url);
        }

        protected function requireAuth(): void {
            if (!$this->currentUser()) {
                $this->flash('warning', 'Musisz się zalogować.');
                throw HttpException::unauthorized();
            }
        }

        protected function requireAdmin(): void {
            $this->requireAuth();
            if (($this->currentUser()['role'] ?? '') !== 'admin') {
                throw HttpException::forbidden();
            }
        }

        /** @return array<string, mixed>|null */
        protected function currentUser(): ?array {
            $user = $_SESSION['user'] ?? null;
            if (!is_array($user)) {
                return null;
            }

            $result = [];
            foreach ($user as $key => $value) {
                if (is_string($key)) {
                    $result[$key] = $value;
                }
            }
            return $result === [] ? null : $result;
        }

        protected function currentUserId(): int {
            $id = $this->currentUser()['id'] ?? 0;
            if (is_int($id)) {
                return $id;
            }
            if (is_string($id)) {
                $parsed = filter_var($id, FILTER_VALIDATE_INT);
                return is_int($parsed) ? $parsed : 0;
            }
            return 0;
        }

        protected function isAuthenticated(): bool {
            return $this->currentUser() !== null;
        }

        protected function validateCsrf(): void {
            if (!Csrf::validate(Csrf::requestToken($this->request))) {
                throw HttpException::forbidden(Csrf::EXPIRED_MESSAGE);
            }
        }

        protected function param(string $key, mixed $default = null): mixed {
            return $this->request->param($key, $default);
        }

        /**
         * Extract request data (POST body + query string) for the given keys.
         *
         * @param list<string> $keys
         * @return array<string, mixed>
         */
        protected function postData(array $keys): array {
            return $this->request->only($keys);
        }

        /** @return array{page: int, offset: int, total_pages: int, per_page: int, total: int} */
        protected function paginate(int $total, int $perPage = 20): array {
            $perPage = max(1, $perPage);
            $page = filter_var($this->request->query('page', 1), FILTER_VALIDATE_INT);
            $page = is_int($page) ? max(1, $page) : 1;
            $totalPages = max(1, (int) ceil($total / $perPage));
            $page = min($page, $totalPages);
            $offset = ($page - 1) * $perPage;

            return [
                'page' => $page,
                'offset' => $offset,
                'total_pages' => $totalPages,
                'per_page' => $perPage,
                'total' => $total,
            ];
        }
    }

    class Log {
        private const LEVELS = [
            'trace' => 1,
            'debug' => 3,
            'info' => 5,
            'warn' => 7,
            'error' => 9,
        ];
        private const int JSON_FLAGS = JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR;

        private static ?string $basePath = null;

        private static int $minLevel = 5;

        private static string $filePeriod = 'Y';

        /** @var array<string, array<string, true>> plik dnia => miejsca już w nim zapisane */
        private static array $warnedPlaces = [];

        /** @param string $filePeriod date() format of the log file prefix, e.g. 'y.m' for monthly files */
        public static function init(string $basePath, int $minLevel = 5, string $filePeriod = 'Y'): void {
            self::$basePath = rtrim($basePath, '/');
            self::$minLevel = $minLevel;
            self::$filePeriod = $filePeriod;
        }

        public static function basePath(): ?string {
            return self::$basePath;
        }

        /** @param array<string, mixed> $ctx */
        public static function trace(string $msg, array $ctx = []): void {
            self::log('trace', $msg, $ctx);
        }

        /** @param array<string, mixed> $ctx */
        public static function debug(string $msg, array $ctx = []): void {
            self::log('debug', $msg, $ctx);
        }

        /** @param array<string, mixed> $ctx */
        public static function info(string $msg, array $ctx = []): void {
            self::log('info', $msg, $ctx);
        }

        /** @param array<string, mixed> $ctx */
        public static function warn(string $msg, array $ctx = []): void {
            self::log('warn', $msg, $ctx);
        }

        /** @param array<string, mixed> $ctx */
        public static function error(string $msg, array $ctx = []): void {
            self::log('error', $msg, $ctx);
        }

        public static function toFile(string $filename, string $message, bool $prefixTimestamp = true, bool $daily = false): void {
            if (self::$basePath === null) {
                error_log('[PFrame] ' . $message);
                return;
            }
            if (str_contains($filename, '/') || str_contains($filename, '\\') || str_contains($filename, "\0")) {
                throw new \InvalidArgumentException('Invalid log filename: ' . $filename);
            }

            $path = self::path(self::$basePath, date($daily ? 'Ymd' : self::$filePeriod) . '_' . $filename);
            $written = @file_put_contents($path, ($prefixTimestamp ? date('[Y-m-d H:i:s] ') : '') . $message . "\n", FILE_APPEND | LOCK_EX);
            if ($written === false) {
                error_log('[PFrame] Log write failed (' . $path . '): ' . $message);
            }
        }

        /**
         * Zapisuje ostrzeżenie PHP w `YYYYMMDD_php_warnings.log`, każde miejsce w kodzie raz na dobę, więc plik nie rośnie z ruchem.
         * @param array<string, mixed> $ctx
         * @return bool czy miejsce jest w pliku; `false` także bez katalogu z `Log::init()`
         */
        public static function phpWarning(int $severity, string $message, string $file, int $line, array $ctx = []): bool {
            if (self::$basePath === null) {
                return false;
            }
            $level = match ($severity) {
                E_DEPRECATED, E_USER_DEPRECATED => 'DEPRECATED',
                E_NOTICE, E_USER_NOTICE => 'NOTICE',
                E_WARNING, E_USER_WARNING => 'WARNING',
                default => 'ERROR',
            };
            $place = '] ' . $level . ' ' . substr((string) json_encode(['file' => $file, 'line' => $line], self::JSON_FLAGS), 0, -1) . ',';
            $path = self::path(self::$basePath, date('Ymd') . '_php_warnings.log');
            if (!isset(self::$warnedPlaces[$path])) {
                self::$warnedPlaces = [$path => []];
            }
            if (!isset(self::$warnedPlaces[$path][$place])) {
                // Bez is_file() brak pliku nadpisałby error_get_last(), z którego korzysta obsługa błędów fatalnych.
                if (!is_file($path) || !str_contains((string) @file_get_contents($path), $place)) {
                    $entry = date('[Y-m-d H:i:s') . $place . substr((string) json_encode(['message' => mb_substr($message, 0, 500), ...$ctx], self::JSON_FLAGS), 1) . "\n";
                    if (@file_put_contents($path, $entry, FILE_APPEND | LOCK_EX) === false) {
                        return false;
                    }
                }
                self::$warnedPlaces[$path][$place] = true;
            }
            return true;
        }

        private static function path(string $dir, string $filename): string {
            if (!is_dir($dir)) {
                @mkdir($dir, 0755, true);
            }
            return $dir . '/' . $filename;
        }

        /** @param array<string, mixed> $ctx */
        private static function log(string $level, string $msg, array $ctx): void {
            if ((self::LEVELS[$level] ?? 9) < self::$minLevel) {
                return;
            }

            $line = strtoupper($level) . ' ' . $msg;
            if ($ctx !== []) {
                $line .= ' ' . json_encode($ctx, self::JSON_FLAGS);
            }

            self::toFile('app.log', $line);
        }
    }

    class Events {
        public const FILE = 'events.jsonl';
        public const VERSION = 1;
        public const SENSITIVE_KEY = '/(^|_)(pass|password|passwd|haslo|pesel|phone|telefon|token|tokens|secret|csrf|cookie|session|authorization|auth|hash|sig|signature|kod|apikey)($|_)|(^|_)(api|private|secret|access)_key$|^(code|code_verifier|key|state|ru|w|t|h)$/';
        private const SLUG = '/^[a-z0-9]+(?:-[a-z0-9]+){2,}$/iD';
        private const DATE = '/^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/D';
        public const FREE_TEXT_PARAMS = ['q', 'query', 'search', 'szukaj', 'text', 'msg', 'message', 'to', 'from', 'p', 'u', 'email', 'tel', 'return_to'];
        private const TOKEN = '/(?=[\w+=-]*\d)(?=[\w+=-]*[A-Za-z])[\w+=-]{16,}/';
        private const MAX_STRING = 200;
        private const MAX_IDS = 5;
        private const POLL_PREFIX = 'pframe-events-poll:';
        private const FORGET_FILE = 'events_forget.pending';
        private const ARCHIVE_SOURCE = '.pframe-source.tmp';
        private const ARCHIVE_STAGE = '.pframe-merge.tmp';

        private static bool $active = false;
        private static string $source = '';
        private static string $runId = '';
        private static float $runStart = 0.0;
        private static int $emitted = 0;
        /** @var array<string, array{rows: int, ids?: list<int>}> */
        private static array $writes = [];
        /** @var array<int, list<array<string, array{rows: int, ids?: list<int>}>>> */
        private static array $transactions = [];
        /** @var array<int, list<string|null>> */
        private static array $savepoints = [];
        /** @var array<int, list<list<array<string, mixed>>>> */
        private static array $pending = [];
        private static ?int $lastConnection = null;
        private static int $rollbacks = 0;
        /** @var array{start: float, actor: string, sid: string}|null */
        private static ?array $request = null;
        /** @var (callable(): string)|null */
        private static $actorResolver = null;
        /** @var (callable(): string)|null */
        private static $sessionResolver = null;
        private static ?string $prunedDay = null;
        private static bool $warnedNoDir = false;
        /** @var array<string, mixed>|null */
        private static ?array $configured = null;

        /** @param array<string, mixed>|null $config the `events.*` keys for processes without an App, null restores App config */
        public static function configure(?array $config): void {
            self::$configured = $config;
        }

        public static function enabled(): bool {
            return self::config('enabled', false) === true;
        }

        public static function disable(): void {
            self::$active = false;
            self::$source = '';
            self::$runId = '';
            self::$request = null;
            self::$writes = [];
            self::$transactions = [];
            self::$savepoints = [];
            self::$pending = [];
            self::$lastConnection = null;
            self::$rollbacks = 0;
            self::$emitted = 0;
        }

        /** @param callable(): string $resolver returns "type:id" or '' */
        public static function setActorResolver(?callable $resolver): void {
            self::$actorResolver = $resolver;
        }

        /** @param callable(): string $resolver returns a non-reversible session key or '' */
        public static function setSessionResolver(?callable $resolver): void {
            self::$sessionResolver = $resolver;
        }

        public static function beginRequest(bool $restart = false): void {
            if (!$restart && self::$request !== null && self::$active && self::$source === 'web') {
                return;
            }
            if (!self::enabled()) {
                self::$active = false;
                return;
            }
            self::reset('web', '');
            self::$request = ['start' => microtime(true), 'actor' => self::actor(), 'sid' => self::sessionKey()];
        }

        /** @return array{type: string, text_id: string, length: int} */
        public static function flashContext(string $type, string $text): array {
            return ['type' => $type, 'text_id' => substr(hash('sha256', $text), 0, 10), 'length' => mb_strlen($text)];
        }

        public static function sessionStarted(): void {
            if (self::$request !== null && self::$active && self::$source === 'web') {
                self::$request['actor'] = self::actor();
                self::$request['sid'] = self::sessionKey();
            }
        }

        public static function runId(): string {
            return self::$active && self::$source !== 'web' ? self::$runId : '';
        }

        /** @param array{method: string, path: string, route: ?string, params: array<string, mixed>, query: array<array-key, mixed>, post: array<array-key, mixed>, files: array<array-key, mixed>, ajax: bool, status: int, location: ?string, exception: ?string} $info */
        public static function finishRequest(array $info): void {
            $request = self::$request;
            self::$request = null;
            if ($request === null || !self::$active || self::$source !== 'web') {
                return;
            }
            $actor = self::actor();
            $route = $info['route'];
            if ($route !== null && $info['status'] < 500 && in_array($route, self::aggregateRoutes(), true)) {
                $claimed = $actor !== '' ? $actor : (is_numeric($info['params']['userId'] ?? null) ? 'user:' . $info['params']['userId'] : '');
                if (self::countPoll($route, $claimed, $info['status'])) {
                    self::flushPolls();
                    return;
                }
                if ($info['status'] < 400 && !self::hasApcu()) {
                    return;
                }
            }
            $ctx = ['method' => $info['method'], 'route' => $route, 'status' => $info['status']];
            if ($route === null) {
                $ctx['path'] = self::safePath($info['path']);
            }
            $ctx += array_filter([
                'params' => self::safeParams($info['params']),
                'query' => self::safeParams($info['query']),
                'post' => array_slice(array_values(array_filter(array_map('strval', array_keys($info['post'])), static fn(string $name): bool => stripos($name, 'csrf') === false)), 0, 30),
                'files' => array_map('strval', array_keys($info['files'])),
                'ajax' => $info['ajax'] ? true : null,
                'location' => $info['location'],
                'exception' => $info['exception'],
                'writes' => self::$writes,
                'rollbacks' => self::$rollbacks,
            ], static fn(mixed $value): bool => $value !== null && $value !== [] && $value !== 0);
            $sid = self::sessionKey();
            $line = self::envelope('http', 'request', $ctx, $actor, $request['sid'], null, self::outcome($info['status']));
            $line['ts'] = self::timestamp($request['start']);
            $line['duration_ms'] = (int) round((microtime(true) - $request['start']) * 1000);
            if ($request['actor'] !== $actor) {
                $line['actor_start'] = $request['actor'];
            }
            if ($sid !== $request['sid']) {
                $line['sid_new'] = $sid;
            }
            self::write(array_filter($line, static fn(mixed $value): bool => $value !== '' && $value !== null));
            self::flushPolls();
        }

        /** @return array{bool, string, string, float, int, array<string, array{rows: int, ids?: list<int>}>, array<int, list<array<string, array{rows: int, ids?: list<int>}>>>, int, array<int, list<string|null>>, array<int, list<list<array<string, mixed>>>>, int|null} */
        public static function startRun(string $source, ?string $runId = null): array {
            $previous = [self::$active, self::$source, self::$runId, self::$runStart, self::$emitted, self::$writes, self::$transactions, self::$rollbacks, self::$savepoints, self::$pending, self::$lastConnection];
            if (!self::enabled()) {
                self::$active = false;
                return $previous;
            }
            self::reset($source, $runId ?? bin2hex(random_bytes(8)));
            return $previous;
        }

        /** @param array{bool, string, string, float, int, array<string, array{rows: int, ids?: list<int>}>, array<int, list<array<string, array{rows: int, ids?: list<int>}>>>, int, array<int, list<string|null>>, array<int, list<list<array<string, mixed>>>>, 10?: int|null} $previous */
        public static function resume(array $previous): void {
            [self::$active, self::$source, self::$runId, self::$runStart, self::$emitted, self::$writes, self::$transactions, self::$rollbacks, self::$savepoints, self::$pending] = $previous;
            self::$lastConnection = $previous[10] ?? null;
        }

        /** @param array<string, mixed> $ctx */
        public static function finishRun(array $ctx = [], ?string $outcome = null, bool $onlyIfUsed = false): void {
            if (!self::$active || self::$source === 'web') {
                return;
            }
            if (!$onlyIfUsed || self::$writes !== [] || self::$emitted > 0) {
                $ctx = self::redact($ctx) + array_filter(['writes' => self::$writes, 'rollbacks' => self::$rollbacks]);
                $line = self::envelope('run', 'end', $ctx, '', '', null, $outcome);
                $line['duration_ms'] = (int) round((microtime(true) - self::$runStart) * 1000);
                self::write($line);
            }
            self::$writes = [];
            self::$rollbacks = 0;
            self::$emitted = 0;
        }

        public static function startCli(string $script): void {
            $inherited = getenv('PFRAME_RUN_ID');
            self::startRun('cli:' . basename($script), is_string($inherited) && $inherited !== '' ? $inherited : null);
            register_shutdown_function(static fn() => self::finishRun([], null, true));
        }

        /** @param array<string, mixed> $ctx */
        public static function record(string $category, string $action, array $ctx = [], ?string $subject = null, ?string $outcome = null): void {
            if (!self::$active) {
                return;
            }
            $line = self::line($category, $action, $ctx, $subject, $outcome);
            if ($line !== null) {
                self::write($line);
            }
        }

        /** @param array<string, mixed> $ctx */
        public static function recordOnCommit(string $category, string $action, array $ctx = [], ?string $subject = null, ?string $outcome = null, ?Db $db = null): void {
            $connection = $db === null ? self::$lastConnection : spl_object_id($db);
            if (!self::$active || $connection === null || (self::$transactions[$connection] ?? []) === []) {
                self::record($category, $action, $ctx, $subject, $outcome);
                return;
            }
            $line = self::line($category, $action, $ctx, $subject, $outcome);
            if ($line !== null) {
                self::$pending[$connection][count(self::$pending[$connection]) - 1][] = $line;
            }
        }

        /**
         * @param array<string, mixed> $ctx
         * @return array<string, mixed>|null
         */
        private static function line(string $category, string $action, array $ctx, ?string $subject, ?string $outcome): ?array {
            self::$emitted++;
            try {
                $web = self::$source === 'web';
                return self::envelope($category, $action, self::redact($ctx), $web ? self::actor() : '', $web ? self::sessionKey() : '', $subject, $outcome);
            } catch (\Throwable $e) {
                error_log('[PFrame] Events record failed: ' . $e::class);
                return null;
            }
        }

        /** @param callable(): (string|false) $lastInsertId */
        public static function recordStatement(int $connection, string $sql, int $rows, callable $lastInsertId): void {
            if (!self::$active) {
                return;
            }
            if (preg_match('/^\s*(BEGIN|START\s+TRANSACTION|SAVEPOINT|RELEASE|ROLLBACK(?:\s+(?:TRANSACTION|WORK))?\s+TO|ROLLBACK|COMMIT|END)\b(?:\s+SAVEPOINT)?\s*[`"]?(\w*)/i', $sql, $control) === 1) {
                $verb = strtoupper((string) preg_replace('/\s+/', ' ', $control[1]));
                $verb = str_starts_with($verb, 'ROLLBACK ') && str_ends_with($verb, ' TO') ? 'ROLLBACK TO' : $verb;
                $name = in_array($verb, ['SAVEPOINT', 'RELEASE', 'ROLLBACK TO'], true) && $control[2] !== '' ? strtolower($control[2]) : null;
                match ($verb) {
                    'BEGIN', 'START TRANSACTION', 'SAVEPOINT' => self::transactionBegin($connection, $name),
                    'RELEASE' => self::transactionCommit($connection, false, $name),
                    'COMMIT', 'END' => self::transactionCommit($connection, true),
                    'ROLLBACK TO' => self::transactionRollbackTo($connection, $name),
                    default => self::transactionRollback($connection, true),
                };
                return;
            }
            $key = self::writeKey($sql);
            if ($rows === 0 || $key === null || in_array(substr($key, strpos($key, ' ') + 1), self::ignoredTables(), true)) {
                return;
            }
            $stack = self::$transactions[$connection] ?? [];
            $writes = $stack === [] ? self::$writes : $stack[array_key_last($stack)];
            $entry = $writes[$key] ?? ['rows' => 0];
            $entry['rows'] += $rows;
            if ($rows > 0 && str_starts_with($key, 'insert ') && count($entry['ids'] ?? []) < self::MAX_IDS) {
                $id = (int) $lastInsertId();
                if ($id > 0) {
                    $entry['ids'][] = $id;
                }
            }
            $writes[$key] = $entry;
            if ($stack === []) {
                self::$writes = $writes;
                return;
            }
            $stack[array_key_last($stack)] = $writes;
            self::$transactions[$connection] = $stack;
        }

        public static function transactionBegin(int $connection, ?string $savepoint = null): void {
            if (self::$active) {
                self::$transactions[$connection][] = [];
                self::$savepoints[$connection][] = $savepoint;
                self::$pending[$connection][] = [];
                self::$lastConnection = $connection;
            }
        }

        public static function transactionCommit(int $connection, bool $all = false, ?string $savepoint = null): void {
            $frames = $all ? count(self::$transactions[$connection] ?? []) : self::framesAbove($connection, $savepoint);
            for ($i = 0; $i < $frames; $i++) {
                $stack = self::$transactions[$connection];
                $frame = array_pop($stack) ?? [];
                array_pop(self::$savepoints[$connection]);
                $events = array_pop(self::$pending[$connection]) ?? [];
                if ($stack === []) {
                    self::$writes = self::merge(self::$writes, $frame);
                    foreach ($events as $line) {
                        self::write($line);
                    }
                } else {
                    $last = array_key_last($stack);
                    $stack[$last] = self::merge($stack[$last], $frame);
                    self::$pending[$connection][$last] = array_merge(self::$pending[$connection][$last], $events);
                }
                self::$transactions[$connection] = $stack;
            }
        }

        public static function transactionRollback(int $connection, bool $all = false, ?string $savepoint = null): void {
            $count = count(self::$transactions[$connection] ?? []);
            if ($count === 0) {
                return;
            }
            self::dropFrames($connection, $all ? $count : self::framesAbove($connection, $savepoint));
            self::$rollbacks++;
        }

        private static function transactionRollbackTo(int $connection, ?string $savepoint): void {
            $frames = self::framesAbove($connection, $savepoint);
            if ($frames === 0) {
                return;
            }
            self::dropFrames($connection, $frames - 1);
            $top = count(self::$transactions[$connection]) - 1;
            self::$transactions[$connection][$top] = [];
            self::$pending[$connection][$top] = [];
            self::$rollbacks++;
        }

        private static function framesAbove(int $connection, ?string $savepoint): int {
            $names = self::$savepoints[$connection] ?? [];
            if ($names === []) {
                return 0;
            }
            if ($savepoint !== null) {
                for ($i = count($names) - 1; $i >= 0; $i--) {
                    if ($names[$i] === $savepoint) {
                        return count($names) - $i;
                    }
                }
            }
            return 1;
        }

        private static function dropFrames(int $connection, int $frames): void {
            for ($i = 0; $i < $frames; $i++) {
                array_pop(self::$transactions[$connection]);
                array_pop(self::$savepoints[$connection]);
                array_pop(self::$pending[$connection]);
            }
        }

        public static function writeKey(string $sql): ?string {
            if (preg_match('/^\s*(?:(INSERT|REPLACE)(?:\s+(?:OR\s+\w+|IGNORE|LOW_PRIORITY|DELAYED|HIGH_PRIORITY))*\s+(?:INTO\s+)?|(UPDATE)(?:\s+(?:OR\s+\w+|IGNORE|LOW_PRIORITY))*\s+|(DELETE)\b.*?\bFROM\s+)[`"]?(\w+)[`"]?/is', $sql, $match) !== 1) {
                return null;
            }
            $verb = strtolower($match[1] !== '' ? $match[1] : ($match[2] !== '' ? $match[2] : $match[3]));
            return ($verb === 'replace' ? 'insert' : $verb) . ' ' . $match[4];
        }

        public static function sensitiveKey(string $key): bool {
            $normalized = strtolower(str_replace('-', '_', (string) preg_replace('/([a-z\d])([A-Z])/', '$1_$2', $key)));
            return preg_match(self::SENSITIVE_KEY, $normalized) === 1;
        }

        public static function safeText(string $text): string {
            $text = trim((string) preg_replace('/\s+/u', ' ', html_entity_decode(strip_tags(str_ireplace(['<br/>', '<br />', '<br>'], ' ', $text)), ENT_QUOTES | ENT_HTML5, 'UTF-8')));
            $text = (string) preg_replace_callback(self::TOKEN, static fn(array $match): string => preg_match(self::SLUG, $match[0]) === 1 ? $match[0] : '[tok]', $text);
            $text = (string) preg_replace('/[\w.+-]+@[\w-]+(?:\.[\w-]+)+/u', '[email]', $text);
            $text = (string) preg_replace('/(?<![\d-])(?!\d{4}-\d{2}-\d{2})(?:\+?48[ -]?)?\d(?:[ -]?\d){8,10}(?![\d-])/', '[num]', $text);
            return mb_substr($text, 0, self::MAX_STRING);
        }

        public static function safeValue(string $key, string $value): string {
            $text = self::safeText($value);
            if (preg_match('/(^|_)(title|label)$/', $key) === 1 || preg_match('/^[\p{L}\d_.:\/\\\\@#+=,\[\]-]{0,64}$/u', $text) === 1) {
                return $text;
            }
            return '[text:' . mb_strlen($value) . ']';
        }

        public static function safePath(string $path): string {
            $segments = array_map(static fn(string $segment): string => strlen($segment) >= 12 && preg_match('/\d/', $segment) === 1 ? '[x]' : $segment, explode('/', $path));
            return self::safeText(implode('/', $segments));
        }

        /**
         * @param array<array-key, mixed> $data
         * @return array<string, mixed>
         */
        public static function redact(array $data, int $depth = 0): array {
            $out = [];
            foreach ($data as $key => $value) {
                $key = (string) $key;
                if (self::sensitiveKey($key)) {
                    $out[$key] = '[x]';
                    continue;
                }
                $out[$key] = match (true) {
                    is_string($value) && self::isIdentifier($key, $value) => $value,
                    is_array($value) => $depth < 2 ? self::redact($value, $depth + 1) : '[array]',
                    is_string($value) => self::safeValue($key, $value),
                    is_int($value), is_float($value), is_bool($value), $value === null => $value,
                    default => get_debug_type($value),
                };
            }
            return $out;
        }

        /** @param array<string, mixed> $line */
        public static function concerns(array $line, string $actor): bool {
            $shared = self::ctx($line)['actors'] ?? null;
            return self::namesActor($line, $actor) || (is_array($shared) && isset($shared[$actor]));
        }

        /** @param array<string, mixed> $line */
        private static function namesActor(array $line, string $actor): bool {
            return in_array($actor, [$line['actor'] ?? '', $line['actor_start'] ?? '', $line['subject'] ?? '', self::ctx($line)['user'] ?? ''], true);
        }

        /**
         * @param array<string, mixed> $line
         * @return array<string, mixed>
         */
        private static function ctx(array $line): array {
            return is_array($line['ctx'] ?? null) ? self::stringKeys($line['ctx']) : [];
        }

        /**
         * @param array<array-key, mixed> $data
         * @return array<string, mixed>
         */
        private static function stringKeys(array $data): array {
            $out = [];
            foreach ($data as $key => $value) {
                $out[(string) $key] = $value;
            }
            return $out;
        }

        private static function str(mixed $value): string {
            return is_scalar($value) ? (string) $value : '';
        }

        /** @return list<string> */
        public static function files(string $from, string $to, string $name = self::FILE, ?string $dir = null): array {
            $dir = self::dir($dir);
            $files = [];
            for ($day = strtotime($from); $day !== false && $day <= strtotime($to); $day = strtotime('+1 day', $day)) {
                $base = $dir . date('Ymd', $day) . '_' . $name;
                // Odłączona partia pozostaje widoczna do chwili publikacji archiwum.
                if ($name === self::FILE && is_file($base . self::ARCHIVE_STAGE)) {
                    $source = $base . self::ARCHIVE_SOURCE;
                    if (is_file($source) && !self::sameFile($base, $source)) {
                        $files[] = $source;
                    }
                }
                foreach (['', '.gz'] as $suffix) {
                    $path = $base . $suffix;
                    if (is_file($path)) {
                        $files[] = $path;
                    }
                }
            }
            return $files;
        }

        /**
         * @param list<string> $files
         * @return \Generator<int, array<string, mixed>>
         */
        public static function lines(array $files): \Generator {
            foreach ($files as $file) {
                $handle = gzopen($file, 'r');
                if ($handle === false) {
                    continue;
                }
                try {
                    while (($raw = gzgets($handle)) !== false) {
                        $line = json_decode($raw, true);
                        if (is_array($line)) {
                            yield self::stringKeys($line);
                        }
                    }
                } finally {
                    gzclose($handle);
                }
            }
        }

        /**
         * @param list<string> $files
         * @return list<array<string, mixed>>
         */
        public static function select(array $files, string $actor = '', string $requestId = ''): array {
            $sids = [];
            $requests = [];
            $links = [];
            foreach (self::lines($files) as $line) {
                $sid = self::str($line['sid'] ?? '');
                if (isset($line['sid_new']) && $sid !== '') {
                    $links[self::str($line['sid_new'])][] = $sid;
                }
                $own = $requestId !== ''
                    ? ($line['request_id'] ?? '') === $requestId
                    : ($line['source'] ?? '') === 'web' && (($line['actor'] ?? '') === $actor || ($line['actor_start'] ?? '') === $actor);
                if ($own) {
                    if ($sid !== '' && $requestId === '') {
                        $sids[$sid] = true;
                    }
                    if (isset($line['request_id'])) {
                        $requests[self::str($line['request_id'])][$sid] = true;
                    }
                }
            }
            $queue = array_keys($sids);
            while (($sid = array_pop($queue)) !== null) {
                foreach ($links[$sid] ?? [] as $previous) {
                    if (!isset($sids[$previous])) {
                        $sids[$previous] = true;
                        $queue[] = $previous;
                    }
                }
            }
            $out = [];
            foreach (self::lines($files) as $line) {
                $sid = self::str($line['sid'] ?? '');
                $lineActor = self::str($line['actor'] ?? '');
                $startActor = self::str($line['actor_start'] ?? '');
                $rid = self::str($line['request_id'] ?? '');
                $page = self::str(self::ctx($line)['page_request_id'] ?? '');
                $sameRequest = isset($requests[$rid])
                    && ($requestId !== '' || ($sid !== '' && isset($requests[$rid][$sid])) || ($lineActor !== '' && $lineActor === $actor));
                $ownPage = $page !== '' && isset($requests[$page])
                    && (($sid !== '' && isset($requests[$page][$sid])) || ($lineActor !== '' && $lineActor === $actor));
                $anonymousSession = $requestId === '' && $page === '' && isset($sids[$sid])
                    && in_array($lineActor, ['', $actor], true) && in_array($startActor, ['', $actor], true);
                if ($sameRequest || $ownPage || $anonymousSession || ($requestId === '' && self::concerns($line, $actor))) {
                    $out[] = $line;
                }
            }
            return $out;
        }

        /** @param list<array<string, mixed>> $lines */
        public static function render(array $lines): string {
            usort($lines, static fn(array $a, array $b): int => strcmp(self::str($a['ts'] ?? ''), self::str($b['ts'] ?? '')));
            $out = '';
            foreach ($lines as $line) {
                $ts = self::str($line['ts'] ?? '');
                $ctx = self::ctx($line);
                $text = self::str($line['actor'] ?? $line['actor_start'] ?? '') . (isset($line['subject']) ? ' → ' . self::str($line['subject']) : '');
                if (($line['category'] ?? '') === 'http' && ($line['action'] ?? '') === 'request') {
                    $text .= ' ' . self::str($ctx['method'] ?? '') . ' ' . self::str($ctx['path'] ?? $ctx['route'] ?? '') . ' ' . self::str($ctx['status'] ?? '') . (isset($ctx['location']) ? ' → ' . self::str($ctx['location']) : '');
                    unset($ctx['method'], $ctx['route'], $ctx['path'], $ctx['status'], $ctx['location']);
                }
                $out .= sprintf("%s %s  %-22s %-16s %s%s\n", substr($ts, 0, 10), substr($ts, 11, 12), self::str($line['category'] ?? '') . '/' . self::str($line['action'] ?? ''), self::str($line['request_id'] ?? $line['run_id'] ?? ''), trim($text), $ctx === [] ? '' : ' ' . json_encode($ctx, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
            }
            return $out;
        }

        /**
         * @param list<string> $files
         * @return array{lines: int, sources: array<string, int>, actions: array<string, int>, outcomes: array<string, int>, routes: list<array{route: string, count: int, failed: int, p95_ms: int}>, exceptions: array<string, int>}
         */
        public static function stats(array $files, int $top = 15): array {
            $stats = ['lines' => 0, 'sources' => [], 'actions' => [], 'outcomes' => [], 'routes' => [], 'exceptions' => []];
            $durations = [];
            $failed = [];
            foreach (self::lines($files) as $line) {
                $stats['lines']++;
                $source = (string) preg_replace('/:.*/', '', self::str($line['source'] ?? ''));
                $stats['sources'][$source] = ($stats['sources'][$source] ?? 0) + 1;
                $action = self::str($line['category'] ?? '') . '/' . self::str($line['action'] ?? '');
                $stats['actions'][$action] = ($stats['actions'][$action] ?? 0) + 1;
                $outcome = self::str($line['outcome'] ?? '');
                if ($outcome !== '') {
                    $stats['outcomes'][$outcome] = ($stats['outcomes'][$outcome] ?? 0) + 1;
                }
                $ctx = self::ctx($line);
                if ($action === 'http/request') {
                    $route = self::str($ctx['method'] ?? '') . ' ' . self::str($ctx['route'] ?? 'unmatched');
                    $durations[$route][] = is_int($line['duration_ms'] ?? null) ? $line['duration_ms'] : 0;
                    $failed[$route] = ($failed[$route] ?? 0) + (int) ($outcome === 'failed');
                }
                $exception = self::str($ctx['exception'] ?? '');
                if ($exception !== '') {
                    $stats['exceptions'][$exception] = ($stats['exceptions'][$exception] ?? 0) + 1;
                }
            }
            foreach ($durations as $route => $values) {
                sort($values);
                $stats['routes'][] = ['route' => $route, 'count' => count($values), 'failed' => $failed[$route], 'p95_ms' => $values[max(0, (int) ceil(0.95 * count($values)) - 1)]];
            }
            usort($stats['routes'], static fn(array $a, array $b): int => $b['count'] <=> $a['count']);
            $stats['routes'] = array_slice($stats['routes'], 0, $top);
            foreach (['sources', 'actions', 'outcomes', 'exceptions'] as $key) {
                arsort($stats[$key]);
                $stats[$key] = array_slice($stats[$key], 0, $top, true);
            }
            return $stats;
        }

        public static function queueForget(string $actor, ?string $dir = null): void {
            if (!self::withForgetQueue(self::dir($dir), static fn($handle): bool => fseek($handle, 0, SEEK_END) === 0 && fwrite($handle, $actor . '|' . date('Ymd') . "\n") !== false)) {
                error_log('[PFrame] Events forget queue write failed for ' . $actor);
            }
        }

        /** @param callable(resource): bool $operation */
        private static function withForgetQueue(string $dir, callable $operation): bool {
            if (!is_dir($dir) && !@mkdir($dir, 0775, true) && !is_dir($dir)) {
                return false;
            }
            $handle = @fopen($dir . self::FORGET_FILE, 'c+');
            if ($handle === false) {
                return false;
            }
            try {
                return flock($handle, LOCK_EX) && $operation($handle);
            } finally {
                fflush($handle);
                flock($handle, LOCK_UN);
                fclose($handle);
            }
        }

        public static function maintain(?string $today = null, ?string $dir = null): string {
            if (!self::enabled()) {
                return 'disabled';
            }
            $dir = self::dir($dir);
            $lock = false;
            try {
                if ($dir === '/') {
                    throw new \RuntimeException('Missing events directory');
                }
                if (!is_dir($dir) && !@mkdir($dir, 0775, true) && !is_dir($dir)) {
                    throw new \RuntimeException('Cannot create events directory');
                }
                // Blokada katalogu nie wymaga pliku zapisywalnego przez różne konta CLI i WWW.
                $lock = @fopen($dir, 'r');
                if ($lock === false) {
                    throw new \RuntimeException('Cannot open events maintenance lock');
                }
                if (!@flock($lock, LOCK_EX | LOCK_NB, $busy)) {
                    if ($busy === 1) {
                        return 'skipped=busy';
                    }
                    throw new \RuntimeException('Cannot lock events maintenance');
                }
                return self::maintainLocked($today ?? date('Ymd'), $dir);
            } catch (\Throwable $e) {
                error_log('[PFrame] Events maintenance failed: ' . $e->getMessage());
                return 'failed=' . $e::class;
            } finally {
                if ($lock !== false) {
                    fclose($lock);
                }
            }
        }

        private static function maintainLocked(string $today, string $dir): string {
            $cutoff = date('Ymd', (int) strtotime($today . ' -' . self::retentionDays() . ' days'));
            $deleted = $compressed = $forgotten = 0;
            [$forget, $keep, $entries] = self::pendingForgets($dir, $today);
            // Najpierw dokończ poprzednią partię, zanim zajmiesz nowszy plik z tego dnia.
            foreach (self::dayFiles($dir, self::ARCHIVE_SOURCE) as $pending) {
                $day = substr(basename($pending), 0, 8);
                if ($day >= $today || $day < $cutoff) {
                    continue;
                }
                $path = substr($pending, 0, -strlen(self::ARCHIVE_SOURCE));
                // Proces przerwany między link i unlink zostawił dwie nazwy tej samej partii.
                if (self::sameFile($path, $pending)) {
                    if (!@unlink($pending)) {
                        throw new \RuntimeException('Cannot detach restored events file ' . basename($pending));
                    }
                    continue;
                }
                $compressed += (int) is_file($path . self::ARCHIVE_STAGE);
                $forgotten += self::archiveDay($path, $forget);
            }
            foreach (self::dayFiles($dir) as $path) {
                $day = substr(basename($path), 0, 8);
                if ($day >= $today) {
                    continue;
                }
                if ($day < $cutoff) {
                    if (!@unlink($path) && file_exists($path)) {
                        throw new \RuntimeException('Cannot delete expired events file ' . basename($path));
                    }
                    $deleted++;
                    continue;
                }
                if (str_ends_with($path, '_' . self::FILE)) {
                    $forgotten += self::archiveDay($path, $forget);
                    $compressed++;
                } elseif (str_ends_with($path, '.gz') && $forget !== [] && self::mentions($path, $forget)) {
                    $forgotten += self::rewrite([$path], $path, $forget);
                }
            }
            $done = array_diff($entries, $keep);
            try {
                $stored = $done === [] || self::withForgetQueue($dir, static function ($handle) use ($done): bool {
                    $left = array_values(array_diff(array_filter(explode("\n", (string) stream_get_contents($handle, -1, 0))), $done));
                    $content = $left === [] ? '' : implode("\n", $left) . "\n";
                    return rewind($handle) && fwrite($handle, $content) === strlen($content) && fflush($handle) && ftruncate($handle, strlen($content));
                });
            } catch (\Throwable $e) {
                error_log('[PFrame] Events forget queue update failed: ' . $e->getMessage());
                $stored = false;
            }
            return "deleted={$deleted} compressed={$compressed} forgotten_lines={$forgotten} forget_pending=" . count($keep) . ($stored ? '' : ' forget_queue=not_updated');
        }

        private static function reset(string $source, string $runId): void {
            self::$active = true;
            self::$source = $source;
            self::$runId = $runId;
            self::$runStart = microtime(true);
            self::$emitted = 0;
            self::$writes = [];
            self::$transactions = [];
            self::$savepoints = [];
            self::$pending = [];
            self::$lastConnection = null;
            self::$rollbacks = 0;
        }

        private static function config(string $key, mixed $default): mixed {
            if (self::$configured !== null) {
                return self::$configured[$key] ?? $default;
            }
            return App::currentInstance()?->config('events.' . $key, $default) ?? $default;
        }

        private static function dir(?string $dir = null): string {
            $configured = $dir ?? self::config('dir', null);
            $base = is_string($configured) && $configured !== '' ? $configured : Log::basePath();
            return rtrim((string) $base, '/') . '/';
        }

        private static function retentionDays(): int {
            $days = self::config('retention_days', 90);
            return is_int($days) && $days > 0 ? $days : 90;
        }

        /** @return list<string> */
        private static function aggregateRoutes(): array {
            $routes = self::config('aggregate_routes', []);
            return is_array($routes) ? array_values(array_filter($routes, 'is_string')) : [];
        }

        /** @return list<string> */
        private static function ignoredTables(): array {
            $tables = self::config('ignore_tables', ['sessions']);
            return is_array($tables) ? array_values(array_filter($tables, 'is_string')) : ['sessions'];
        }

        private static function actor(): string {
            if (self::$actorResolver !== null) {
                return (self::$actorResolver)();
            }
            $user = $_SESSION['user'] ?? null;
            $id = is_array($user) ? ($user['id'] ?? null) : null;
            return is_int($id) || (is_string($id) && $id !== '') ? 'user:' . $id : '';
        }

        private static function sessionKey(): string {
            if (self::$sessionResolver !== null) {
                return (self::$sessionResolver)();
            }
            $id = session_id();
            return $id === '' || $id === false ? '' : substr(hash('sha256', 'pframe-events|' . $id), 0, 16);
        }

        private static function outcome(int $status): string {
            return $status >= 500 ? 'failed' : ($status >= 400 ? 'rejected' : 'ok');
        }

        /**
         * @param array<string, mixed> $ctx
         * @return array<string, mixed>
         */
        private static function envelope(string $category, string $action, array $ctx, string $actor, string $sid, ?string $subject, ?string $outcome): array {
            $web = self::$source === 'web';
            return array_filter([
                'v' => self::VERSION,
                'ts' => self::timestamp(microtime(true)),
                'source' => self::$source,
                'request_id' => $web ? App::currentInstance()?->requestId() : null,
                'run_id' => $web ? null : self::$runId,
                'actor' => $actor,
                'sid' => $sid,
                'category' => $category,
                'action' => $action,
                'subject' => $subject,
                'outcome' => $outcome,
                'ctx' => $ctx,
            ], static fn(mixed $value): bool => $value !== null && $value !== '' && $value !== []);
        }

        /**
         * @param array<array-key, mixed> $params
         * @return array<string, string>
         */
        private static function safeParams(array $params): array {
            $maskParams = self::config('mask_params', []);
            $maskParams = is_array($maskParams) ? array_map('strtolower', array_filter($maskParams, 'is_string')) : [];
            $maskAll = in_array('*', $maskParams, true);
            $out = [];
            foreach ($params as $key => $value) {
                $key = (string) $key;
                $name = strtolower($key);
                $isDate = is_string($value) && preg_match(self::DATE, $value) === 1;
                if ($maskAll || self::sensitiveKey($key) || in_array($name, $maskParams, true)
                    || (!$isDate && in_array($name, self::FREE_TEXT_PARAMS, true))) {
                    $out[$key] = '[x]';
                } elseif (is_string($value) && (self::isIdentifier($key, $value) || $isDate)) {
                    $out[$key] = $value;
                } elseif (is_string($value) && preg_match('/^\+?\d[\d -]{7,16}\d$/', $value) === 1) {
                    $out[$key] = '[num]';
                } elseif (is_string($value) && preg_match('/^[\p{L}\d_.,:-]{0,40}$/u', $value) === 1) {
                    $out[$key] = self::safeText($value);
                } else {
                    $out[$key] = is_array($value) ? '[array]' : '[…]';
                }
            }
            return $out;
        }

        private static function isIdentifier(string $key, string $value): bool {
            return preg_match('/(^id|_id|[a-z]Id)$/D', $key) === 1 && preg_match('/^[\w.-]{1,64}$/D', $value) === 1;
        }

        /**
         * @param array<string, array{rows: int, ids?: list<int>}> $into
         * @param array<string, array{rows: int, ids?: list<int>}> $from
         * @return array<string, array{rows: int, ids?: list<int>}>
         */
        private static function merge(array $into, array $from): array {
            foreach ($from as $key => $entry) {
                $merged = $into[$key] ?? ['rows' => 0];
                $merged['rows'] += $entry['rows'];
                $ids = array_slice(array_merge($merged['ids'] ?? [], $entry['ids'] ?? []), 0, self::MAX_IDS);
                if ($ids !== []) {
                    $merged['ids'] = $ids;
                }
                $into[$key] = $merged;
            }
            return $into;
        }

        private static function hasApcu(): bool {
            return function_exists('apcu_enabled') && apcu_enabled();
        }

        private static function countPoll(string $route, string $actor, int $status): bool {
            if (!self::hasApcu()) {
                return false;
            }
            $key = self::POLL_PREFIX . date('YmdHi') . ':' . $route . '|' . $actor . '|' . $status;
            apcu_add($key, 0, 600);
            return apcu_inc($key) !== false;
        }

        private static function flushPolls(): void {
            if (!self::hasApcu()) {
                return;
            }
            $current = date('YmdHi');
            if (!apcu_add(self::POLL_PREFIX . 'scan:' . $current, 1, 600)) {
                return;
            }
            $minutes = [];
            foreach (new \APCUIterator('/^' . preg_quote(self::POLL_PREFIX, '/') . '\d{12}:/') as $item) {
                if (!is_array($item) || !is_string($item['key'] ?? null)) {
                    continue;
                }
                $minute = substr($item['key'], strlen(self::POLL_PREFIX), 12);
                if ($minute >= $current || (!isset($minutes[$minute]) && !apcu_add(self::POLL_PREFIX . 'flushed:' . $minute, 1, 600))) {
                    continue;
                }
                [$route, $actor, $status] = explode('|', substr($item['key'], strlen(self::POLL_PREFIX) + 13)) + ['', '', ''];
                $count = is_int($item['value'] ?? null) ? $item['value'] : 0;
                $minutes[$minute][$route]['actors'][$actor] = ($minutes[$minute][$route]['actors'][$actor] ?? 0) + $count;
                $minutes[$minute][$route]['statuses'][$status] = ($minutes[$minute][$route]['statuses'][$status] ?? 0) + $count;
                apcu_delete($item['key']);
            }
            ksort($minutes);
            foreach ($minutes as $minute => $routes) {
                $time = (int) strtotime(substr((string) $minute, 0, 8) . ' ' . substr((string) $minute, 8, 2) . ':' . substr((string) $minute, 10, 2));
                foreach ($routes as $route => $counts) {
                    self::write(['v' => self::VERSION, 'ts' => date('Y-m-d\TH:i:00.000P', $time), 'source' => 'web', 'category' => 'http', 'action' => 'poll', 'ctx' => ['route' => $route] + $counts]);
                }
            }
        }

        private static function timestamp(float $time): string {
            $seconds = (int) $time;
            return date('Y-m-d\TH:i:s', $seconds) . sprintf('.%03d', (int) (($time - $seconds) * 1000)) . date('P', $seconds);
        }

        /** @param array<string, mixed> $line */
        private static function write(array $line): void {
            $dir = self::dir();
            $encoded = json_encode($line, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
            if ($encoded === false) {
                return;
            }
            if ($dir === '/') {
                if (!self::$warnedNoDir) {
                    self::$warnedNoDir = true;
                    error_log('[PFrame] Events enabled without events.dir or Log::init(); events are not written');
                }
                return;
            }
            try {
                if (!is_dir($dir) && !@mkdir($dir, 0775, true) && !is_dir($dir)) {
                    error_log('[PFrame] Events directory cannot be created: ' . $dir);
                    return;
                }
                self::pruneOnce($dir);
                $path = $dir . date('Ymd') . '_' . self::FILE;
                if (!self::appendLine($path, $encoded . "\n")) {
                    error_log('[PFrame] Events write failed: ' . $dir);
                }
            } catch (\Throwable $e) {
                error_log('[PFrame] Events write failed: ' . $e::class);
            }
        }

        private static function appendLine(string $path, string $line): bool {
            $unverified = null;
            while (true) {
                $handle = @fopen($path, 'ab');
                if ($handle === false) {
                    return false;
                }
                try {
                    // Do pustego pliku roota musi móc dopisać też aplikacja. Numer i-węzła nie wskaże
                    // nowego pliku, bo ext4 po rotacji potrafi użyć go ponownie.
                    if (self::runningAsRoot()) {
                        clearstatcache();
                        $current = @lstat($path); // dowiązanie nie może wskazać cudzego pliku do chmod
                        if ($current !== false && $current['uid'] === 0 && $current['size'] === 0) {
                            @chmod($path, 0666);
                        }
                    }
                    if (!@flock($handle, LOCK_SH)) {
                        return false;
                    }
                    // Między otwarciem a blokadą plik mógł zmienić nazwę.
                    clearstatcache();
                    $stat = fstat($handle);
                    if ($stat === false) {
                        return false;
                    }
                    if (@fileinode($path) === $stat['ino']) {
                        return @fwrite($handle, $line) === strlen($line);
                    }
                    // Przerwij przy trwałym błędzie stat, ale nie po ponownym użyciu
                    // numeru i-węzła dla kolejnej odłączonej partii.
                    if ($unverified === $stat['ino']
                        && @fileinode($path . self::ARCHIVE_SOURCE) !== $stat['ino']
                        && (fstat($handle)['nlink'] ?? null) !== 0) {
                        return false;
                    }
                    $unverified = $stat['ino'];
                } finally {
                    @fclose($handle);
                }
            }
        }

        private static function runningAsRoot(): bool {
            return function_exists('posix_geteuid') && posix_geteuid() === 0;
        }

        private static function pruneOnce(string $dir): void {
            $today = date('Ymd');
            if (self::$prunedDay === $today) {
                return;
            }
            self::$prunedDay = $today;
            $marker = $dir . '.events-last-prune';
            if (@file_get_contents($marker) === $today || @file_put_contents($marker, $today, LOCK_EX) === false) {
                return;
            }
            if (self::runningAsRoot()) {
                @chmod($marker, 0666);
            }
            $cutoff = date('Ymd', (int) strtotime($today . ' -' . self::retentionDays() . ' days'));
            foreach (self::dayFiles($dir) as $path) {
                if (substr(basename($path), 0, 8) < $cutoff) {
                    @unlink($path);
                }
            }
        }

        /** @return list<string> pliki dziennika z prefiksem daty YYYYMMDD */
        private static function dayFiles(string $dir, string $suffix = '*'): array {
            return glob($dir . str_repeat('[0-9]', 8) . '_' . self::FILE . $suffix) ?: [];
        }

        /** @param list<string> $actors */
        private static function mentions(string $path, array $actors): bool {
            foreach (self::lines([$path]) as $line) {
                foreach ($actors as $actor) {
                    if (self::concerns($line, $actor)) {
                        return true;
                    }
                }
            }
            return false;
        }

        private static function sameFile(string $path, string $source): bool {
            $inode = @fileinode($path);
            return $inode !== false && $inode === @fileinode($source);
        }

        private static function waitForWriters(string $source): void {
            $handle = @fopen($source, 'rb');
            if ($handle === false) {
                throw new \RuntimeException('Cannot open events batch ' . basename($source));
            }
            try {
                // Po odłączeniu tylko rozpoczęte już zapisy mogą trafić do tej partii.
                if (!@flock($handle, LOCK_EX)) {
                    throw new \RuntimeException('Cannot lock events batch ' . basename($source));
                }
            } finally {
                fclose($handle);
            }
        }

        /** @param list<string> $actors */
        private static function archiveDay(string $path, array $actors): int {
            $source = $path . self::ARCHIVE_SOURCE;
            $stage = $path . self::ARCHIVE_STAGE;
            $archive = $path . '.gz';
            // Odłącz partię przed odczytem. Późniejsze dopiski dostają własny plik.
            if (!is_file($source)) {
                // Znacznik po przerwanym przebiegu może należeć do innego użytkownika.
                if (!file_exists($stage)) {
                    @touch($stage);
                }
                if (!is_file($stage)) {
                    throw new \RuntimeException('Cannot prepare events archive ' . basename($path));
                }
                if (!@rename($path, $source)) {
                    @unlink($stage);
                    throw new \RuntimeException('Cannot move events file ' . basename($path));
                }
            }
            // Dopóki istnieje $stage, poprzedni przebieg nie opublikował tej partii.
            // Atomowa podmiana usuwa $stage, więc po niej ponawiamy tylko sprzątanie.
            $removed = 0;
            if (is_file($stage)) {
                try {
                    self::waitForWriters($source);
                    $sources = is_file($archive) ? [$archive, $source] : [$source];
                    $removed = self::rewrite($sources, $stage, $actors);
                    if (!@rename($stage, $archive)) {
                        throw new \RuntimeException('Cannot replace events archive ' . basename($path));
                    }
                } catch (\Throwable $e) {
                    // link nigdy nie nadpisze równoległego dopisku pod pierwotną nazwą.
                    if (@link($source, $path) && @unlink($source)) {
                        @unlink($stage);
                    }
                    throw $e;
                }
            } elseif (file_exists($stage) || !is_file($archive)) {
                throw new \RuntimeException('Cannot verify events archive for ' . basename($source));
            }
            if (!@unlink($source) && file_exists($source)) {
                throw new \RuntimeException('Cannot delete compressed events file ' . basename($source));
            }
            return $removed;
        }

        /**
         * @param list<string> $sources
         * @param list<string> $actors
         */
        private static function rewrite(array $sources, string $target, array $actors): int {
            $tmp = $target . '.' . bin2hex(random_bytes(8)) . '.tmp';
            $out = @gzopen($tmp, 'w6');
            if ($out === false) {
                @unlink($tmp);
                throw new \RuntimeException('Cannot rewrite events file ' . basename($target));
            }
            $removed = $written = 0;
            try {
                foreach ($sources as $source) {
                    [$lines, $dropped] = self::copyLines($source, $out, $actors);
                    $written += $lines;
                    $removed += $dropped;
                }
                $closed = gzclose($out);
                $out = null;
                if (!$closed || iterator_count(self::rawLines($tmp)) !== $written) {
                    throw new \RuntimeException('Events archive verification failed for ' . basename($target));
                }
                if (!@rename($tmp, $target)) {
                    throw new \RuntimeException('Cannot replace events file ' . basename($target));
                }
            } catch (\Throwable $e) {
                if ($out !== null) {
                    gzclose($out);
                }
                @unlink($tmp);
                throw $e;
            }
            return $removed;
        }

        /**
         * @param resource $out
         * @param list<string> $actors
         * @return array{int, int} [zapisane linie, linie zmienione albo usunięte]
         */
        private static function copyLines(string $source, $out, array $actors): array {
            $written = $removed = 0;
            foreach (self::rawLines($source) as $raw) {
                $line = $actors === [] ? null : json_decode($raw, true);
                if (is_array($line)) {
                    [$line, $changed] = self::forgetIn(self::stringKeys($line), $actors);
                    if ($changed) {
                        $removed++;
                        if ($line === null) {
                            continue;
                        }
                        $raw = json_encode($line, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . "\n";
                    }
                }
                // Ostatnia linia bez separatora nie może skleić się z następnym źródłem.
                if (!str_ends_with($raw, "\n")) {
                    $raw .= "\n";
                }
                if (gzwrite($out, $raw) !== strlen($raw)) {
                    throw new \RuntimeException('Cannot write events file ' . basename($source));
                }
                $written++;
            }
            return [$written, $removed];
        }

        /** @return \Generator<int, string> */
        private static function rawLines(string $path): \Generator {
            $handle = is_file($path) ? @gzopen($path, 'r') : false;
            if ($handle === false) {
                throw new \RuntimeException('Cannot open events file ' . basename($path));
            }
            try {
                while (($raw = gzgets($handle)) !== false) {
                    yield $raw;
                }
                // gzgets() zwraca false zarówno na końcu pliku, jak i przy błędzie zlib.
                if (gzread($handle, 1) !== '') {
                    throw new \RuntimeException('Cannot read events file ' . basename($path));
                }
            } finally {
                gzclose($handle);
            }
        }

        /**
         * @param array<string, mixed> $line
         * @param list<string> $actors
         * @return array{array<string, mixed>|null, bool}
         */
        private static function forgetIn(array $line, array $actors): array {
            foreach ($actors as $actor) {
                if (self::namesActor($line, $actor)) {
                    return [null, true];
                }
            }
            $ctx = self::ctx($line);
            $shared = $ctx['actors'] ?? null;
            if (!is_array($shared)) {
                return [$line, false];
            }
            $left = array_diff_key($shared, array_flip($actors));
            if ($left === $shared) {
                return [$line, false];
            }
            if ($left === []) {
                return [null, true];
            }
            $ctx['actors'] = $left;
            $line['ctx'] = $ctx;
            return [$line, true];
        }

        /** @return array{list<string>, list<string>, list<string>} */
        private static function pendingForgets(string $dir, string $today): array {
            $entries = [];
            self::withForgetQueue($dir, static function ($handle) use (&$entries): bool {
                $entries = array_values(array_filter(explode("\n", (string) stream_get_contents($handle, -1, 0))));
                return true;
            });
            $actors = [];
            $keep = [];
            foreach ($entries as $entry) {
                [$actor, $day] = explode('|', $entry, 2) + ['', ''];
                if ($actor === '') {
                    continue;
                }
                $actors[] = $actor;
                if ($day >= $today) {
                    $keep[] = $entry;
                }
            }
            return [array_values(array_unique($actors)), $keep, $entries];
        }
    }

    class Validator {
        public static function email(string $value): bool {
            return filter_var($value, FILTER_VALIDATE_EMAIL) !== false;
        }

        public static function phone(string $value): bool {
            $normalized = preg_replace('/[\s\-]/', '', $value);
            return (bool) preg_match('/^(\+48)?[0-9]{9}$/', (string) $normalized);
        }

        public static function postcode(string $value): bool {
            return (bool) preg_match('/^[0-9]{2}-[0-9]{3}$/D', $value);
        }

        public static function length(string $value, int $min, int $max): ?string {
            $len = mb_strlen($value);
            if ($len < $min) {
                return 'Minimum ' . $min . ' znaków';
            }
            if ($len > $max) {
                return 'Maksimum ' . $max . ' znaków';
            }
            return null;
        }

        public static function required(mixed $value): bool {
            return $value !== null && $value !== '' && $value !== [];
        }

        public static function intRange(mixed $value, int $min, int $max): bool {
            if (!is_int($value) && !is_string($value)) {
                return false;
            }

            $int = filter_var($value, FILTER_VALIDATE_INT);
            if (!is_int($int)) {
                return false;
            }
            return $int >= $min && $int <= $max;
        }

        public static function slug(string $value, int $maxLength = 100): ?string {
            if (mb_strlen($value) > $maxLength) {
                return 'Slug max ' . $maxLength . ' znaków';
            }
            if (!preg_match('/^[a-z0-9-]+$/D', $value)) {
                return 'Slug: tylko małe litery, cyfry i myślniki';
            }
            return null;
        }

        /**
         * @param array<string, string|list<string>> $rules
         * @param array<string, mixed> $data
         * @return array<string, string>
         */
        public static function validate(array $rules, array $data): array {
            $errors = [];
            foreach ($rules as $field => $fieldRules) {
                $value = $data[$field] ?? null;
                foreach ((array) $fieldRules as $rule) {
                    $error = match (true) {
                        $rule === 'required' && !self::required($value) => 'Pole wymagane',
                        $rule === 'email' && $value !== null && (!is_string($value) || !self::email($value)) => 'Nieprawidłowy email',
                        $rule === 'phone' && $value !== null && (!is_string($value) || !self::phone($value)) => 'Nieprawidłowy telefon',
                        $rule === 'postcode' && $value !== null && (!is_string($value) || !self::postcode($value)) => 'Format: XX-XXX',
                        default => null,
                    };

                    if ($error !== null) {
                        $errors[$field] = $error;
                        break;
                    }
                }
            }

            return $errors;
        }
    }

    class Cache {
        private readonly bool $hasApcu;
        private readonly string $apcuPrefix;
        private readonly ?string $dir;

        public function __construct(?string $dir = null) {
            $this->hasApcu = function_exists('apcu_enabled') && apcu_enabled();
            if (!$this->hasApcu && $dir === null) {
                throw new \RuntimeException('Cache directory is required when APCu is unavailable.');
            }

            if ($dir !== null && !is_dir($dir)) {
                throw new \RuntimeException('Cache directory does not exist: ' . $dir);
            }

            $this->dir = $dir;
            $this->apcuPrefix = 'pframe:cache:' . md5($dir ?? '__no_dir__') . ':';
        }

        public function get(string $key, mixed $default = null): mixed {
            if ($this->hasApcu) {
                $success = false;
                $value = apcu_fetch($this->apcuKey($key), $success);
                return $success ? $value : $default;
            }

            $path = $this->path($key);
            if (!is_file($path)) {
                return $default;
            }

            $data = $this->readFileEntry($path);
            if ($data === null) {
                return $default;
            }

            if ($this->isExpired($data)) {
                return $default;
            }

            return $data['value'];
        }

        public function set(string $key, mixed $value, int $ttl = 0): void {
            $ttl = max(0, $ttl);
            if ($this->hasApcu) {
                if (!apcu_store($this->apcuKey($key), $value, $ttl)) {
                    throw new \RuntimeException('Failed to persist APCu cache entry.');
                }
                return;
            }

            $this->withFileLock($key, function () use ($key, $value, $ttl): void {
                $this->writeFile($key, $value, $ttl);
            });
        }

        private function writeFile(string $key, mixed $value, int $ttl, ?int $time = null): void {
            $dir = $this->requireDir();
            $tempPath = @tempnam($dir, '.pframe-cache-');
            if ($tempPath === false) {
                throw new \RuntimeException('Failed to create temporary cache file in: ' . $dir);
            }

            try {
                $serialized = serialize(['value' => $value, 'ttl' => $ttl, 'time' => $time ?? time()]);
                $written = @file_put_contents($tempPath, $serialized, LOCK_EX);
                if ($written !== strlen($serialized)) {
                    throw new \RuntimeException('Failed to write complete cache entry: ' . $this->path($key));
                }
                if (!@rename($tempPath, $this->path($key))) {
                    throw new \RuntimeException('Failed to publish cache entry: ' . $this->path($key));
                }
                $tempPath = '';
            } finally {
                if ($tempPath !== '' && is_file($tempPath)) {
                    @unlink($tempPath);
                }
            }
        }

        public function increment(string $key, int $ttl = 0): int {
            $ttl = max(0, $ttl);
            if ($this->hasApcu) {
                return $this->incrementApcu($key, $ttl);
            }

            return $this->withFileLock($key, function () use ($key, $ttl): int {
                $path = $this->path($key);
                $data = is_file($path) ? $this->readFileEntry($path) : null;
                $entryTtl = $ttl;
                $entryTime = null;

                if ($data === null) {
                    if (is_file($path)) {
                        throw new \RuntimeException('Invalid cache entry: ' . $path);
                    }
                    $current = 0;
                } elseif ($this->isExpired($data)) {
                    $current = 0;
                } else {
                    if (!is_int($data['value'])) {
                        throw new \RuntimeException('Cache entry is not an integer: ' . $path);
                    }
                    $current = $data['value'];
                    $entryTtl = $data['ttl'];
                    $entryTime = $data['time'];
                }

                if ($current === PHP_INT_MAX) {
                    throw new \RuntimeException('Cache increment overflow: ' . $this->path($key));
                }

                $next = $current + 1;
                $this->writeFile($key, $next, $entryTtl, $entryTime);
                return $next;
            });
        }

        /**
         * Runs the check under a lock shared by PHP workers. Requires a cache directory.
         * Returns 0 on success, the failure count on failure, or $max + 1 / $max + 2
         * for the first / subsequent blocked attempts.
         *
         * @param callable(): bool $check
         */
        public function checkWithFailureLimit(string $key, int $max, int $ttl, callable $check): int {
            return $this->withFileLock($key, function () use ($key, $max, $ttl, $check): int {
                $count = $this->get($key, 0);
                if (!is_int($count)) {
                    throw new \RuntimeException('Cache entry is not an integer: ' . $key);
                }
                if ($count > $max) {
                    return $max + 2;
                }

                if ($count < $max && $check()) {
                    return 0;
                }

                $count++;
                $this->storeUnlocked($key, $count, $ttl);
                return $count;
            });
        }

        public function delete(string $key): void {
            if ($this->hasApcu) {
                apcu_delete($this->apcuKey($key));
                return;
            }

            $this->withFileLock($key, function () use ($key): void {
                $path = $this->path($key);
                if (is_file($path) && !@unlink($path)) {
                    throw new \RuntimeException('Failed to delete cache entry: ' . $path);
                }
            });
        }

        public function clear(): void {
            if ($this->hasApcu) {
                $pattern = '/^' . preg_quote($this->apcuPrefix, '/') . '/';
                apcu_delete(new \APCUIterator($pattern, \APC_ITER_KEY));
            }

            if ($this->dir === null || !is_dir($this->dir)) {
                return;
            }

            foreach (new \FilesystemIterator($this->dir, \FilesystemIterator::SKIP_DOTS) as $fileInfo) {
                if (!$fileInfo instanceof \SplFileInfo || !$fileInfo->isFile()) {
                    continue;
                }

                $filename = $fileInfo->getFilename();
                if (preg_match('/^([0-9a-f]{32})\.cache$/', $filename, $matches) !== 1) {
                    continue;
                }

                $hash = $matches[1];
                $file = $fileInfo->getPathname();
                $this->withFileHashLock($hash, static function () use ($file): void {
                    if (is_file($file) && !@unlink($file)) {
                        throw new \RuntimeException('Failed to clear cache entry: ' . $file);
                    }
                });
            }
        }

        public function pruneExpired(int $limit = 1000): int {
            if ($limit < 1) {
                throw new \InvalidArgumentException('Cache prune limit must be greater than zero.');
            }
            if ($this->hasApcu || $this->dir === null) {
                return 0;
            }

            $removed = 0;
            foreach (new \FilesystemIterator($this->dir, \FilesystemIterator::SKIP_DOTS) as $file) {
                if (!$file instanceof \SplFileInfo) {
                    continue;
                }
                $filename = $file->getFilename();
                if (!$file->isFile() || preg_match('/^([0-9a-f]{32})\.cache$/', $filename, $matches) !== 1) {
                    continue;
                }

                $path = $file->getPathname();
                $didRemove = $this->withFileHashLock($matches[1], function () use ($path): bool {
                    $data = $this->readFileEntry($path);
                    if ($data === null || !$this->isExpired($data)) {
                        return false;
                    }
                    if (is_file($path) && !@unlink($path)) {
                        throw new \RuntimeException('Failed to prune expired cache entry: ' . $path);
                    }
                    return true;
                });

                if ($didRemove) {
                    $removed++;
                    if ($removed >= $limit) {
                        break;
                    }
                }
            }

            return $removed;
        }

        public function rateCheck(string $scope, string $id, int $max, int $window): ?int {
            $key = 'rl:' . $scope . ':' . $id;
            try {
                return $this->withRateLock($key, function () use ($key, $max, $window): ?int {
                    $data = $this->get($key);
                    if (!is_array($data)) {
                        $this->storeUnlocked($key, ['count' => 1, 'start' => time()], $window);
                        return null;
                    }

                    $start = $data['start'] ?? null;
                    $count = $data['count'] ?? null;
                    if (!is_int($start) || !is_int($count)) {
                        $this->storeUnlocked($key, ['count' => 1, 'start' => time()], $window);
                        return null;
                    }

                    $elapsed = time() - $start;
                    if ($elapsed >= $window) {
                        $this->storeUnlocked($key, ['count' => 1, 'start' => time()], $window);
                        return null;
                    }

                    if ($count >= $max) {
                        return $window - $elapsed;
                    }

                    $data['count'] = $count + 1;
                    $this->storeUnlocked($key, $data, $window);
                    return null;
                });
            } catch (\Throwable $e) {
                error_log('[PFrame] Rate limiter persistence failed: ' . $e->getMessage());
                return 1;
            }
        }

        private function path(string $key): string {
            return $this->requireDir() . '/' . md5($key) . '.cache';
        }

        private function apcuKey(string $key): string {
            return $this->apcuPrefix . md5($key);
        }

        private function storeUnlocked(string $key, mixed $value, int $ttl): void {
            $ttl = max(0, $ttl);
            if ($this->hasApcu) {
                if (!apcu_store($this->apcuKey($key), $value, $ttl)) {
                    throw new \RuntimeException('Failed to persist APCu cache entry.');
                }
                return;
            }

            $this->writeFile($key, $value, $ttl);
        }

        private function incrementApcu(string $key, int $ttl): int {
            $apcuKey = $this->apcuKey($key);
            for ($attempt = 0; $attempt < 2; $attempt++) {
                if (apcu_add($apcuKey, 1, $ttl)) {
                    return 1;
                }

                $success = false;
                $value = apcu_inc($apcuKey, 1, $success);
                if ($success && is_int($value)) {
                    return $value;
                }
            }

            throw new \RuntimeException('Failed to increment APCu cache entry.');
        }

        /** @return array{value: mixed, ttl: int, time: int}|null */
        private function readFileEntry(string $path): ?array {
            $serialized = @file_get_contents($path);
            if ($serialized === false) {
                return null;
            }

            try {
                $data = @unserialize($serialized, ['allowed_classes' => false]);
            } catch (\Throwable) {
                return null;
            }

            if (
                !is_array($data)
                || !array_key_exists('value', $data)
                || !isset($data['ttl'], $data['time'])
                || !is_int($data['ttl'])
                || !is_int($data['time'])
            ) {
                return null;
            }

            return ['value' => $data['value'], 'ttl' => $data['ttl'], 'time' => $data['time']];
        }

        /** @param array{value: mixed, ttl: int, time: int} $data */
        private function isExpired(array $data): bool {
            return $data['ttl'] > 0 && ($data['time'] + $data['ttl']) <= time();
        }

        private function requireDir(): string {
            if ($this->dir === null) {
                throw new \RuntimeException('Cache directory is required for file backend.');
            }
            return $this->dir;
        }

        private function withRateLock(string $key, callable $callback): ?int {
            if ($this->hasApcu) {
                if (!function_exists('apcu_add')) {
                    return 1;
                }

                $lockKey = $this->apcuPrefix . 'lock:' . md5($key);
                if (!apcu_add($lockKey, 1, 1)) {
                    return 1;
                }

                try {
                    return $callback();
                } finally {
                    apcu_delete($lockKey);
                }
            }

            return $this->withFileLock($key, $callback);
        }

        /**
         * @template T
         * @param callable(): T $callback
         * @return T
         */
        private function withFileLock(string $key, callable $callback): mixed {
            return $this->withFileHashLock(md5($key), $callback);
        }

        /**
         * @template T
         * @param callable(): T $callback
         * @return T
         */
        private function withFileHashLock(string $hash, callable $callback): mixed {
            $lockPath = $this->fileLockPath($hash);
            $handle = @fopen($lockPath, 'c');
            if ($handle === false) {
                throw new \RuntimeException('Failed to open cache lock: ' . $lockPath);
            }

            try {
                if (!@flock($handle, LOCK_EX)) {
                    throw new \RuntimeException('Failed to acquire cache lock: ' . $lockPath);
                }

                try {
                    return $callback();
                } finally {
                    @flock($handle, LOCK_UN);
                }
            } finally {
                fclose($handle);
            }
        }

        private function fileLockPath(string $hash): string {
            return $this->requireDir() . '/.pframe-cache-lock-' . substr($hash, 0, 3);
        }
    }

    class TickTask {
        private const MAX_COMMAND_OUTPUT_BYTES = 1_048_576;
        private const OUTPUT_TRUNCATED_MARKER = "\n[output truncated]";

        private int $interval = 60;
        private ?string $windowFrom = null;
        private ?string $windowTo = null;
        private int $maxRetries = 3;
        /** @var ?\Closure */
        private ?\Closure $callback = null;
        private ?string $cmd = null;
        private int $cmdTimeout = 60;

        public function __construct(
            public readonly string $name,
        ) {}

        public function every(int $seconds): self {
            $this->interval = $seconds;
            return $this;
        }

        public function between(string $from, string $to): self {
            $this->windowFrom = $from;
            $this->windowTo = $to;
            return $this;
        }

        public function retries(int $max): self {
            $this->maxRetries = max(0, $max);
            return $this;
        }

        /** @param callable $callback */
        public function run(callable $callback): self {
            $this->callback = $callback(...);
            return $this;
        }

        /**
         * Run a shell command as the task action.
         *
         * WARNING: The command string is passed directly to the shell via proc_open().
         * Never build commands from untrusted input without proper escaping
         * (escapeshellarg()/escapeshellcmd()). The caller is responsible for safety.
         */
        public function command(string $cmd, int $timeout = 60): self {
            $this->cmd = $cmd;
            $this->cmdTimeout = $timeout;
            return $this;
        }

        public function getInterval(): int {
            return $this->interval;
        }

        public function getMaxRetries(): int {
            return $this->maxRetries;
        }

        public function inTimeWindow(?string $now = null): bool {
            if ($this->windowFrom === null || $this->windowTo === null) {
                return true;
            }

            $timeNow = $now ?? date('H:i');
            if ($this->windowFrom <= $this->windowTo) {
                return $timeNow >= $this->windowFrom && $timeNow < $this->windowTo;
            }

            return $timeNow >= $this->windowFrom || $timeNow < $this->windowTo;
        }

        /** @return array{success: bool, error?: string, output?: string} */
        public function execute(): array {
            try {
                if ($this->cmd !== null) {
                    return $this->executeCommand();
                }
                if ($this->callback !== null) {
                    ($this->callback)();
                    return ['success' => true];
                }
                return ['success' => false, 'error' => 'No callback or command configured'];
            } catch (\Throwable $e) {
                Log::error("Tick task '{$this->name}' failed", [
                    'message' => $e->getMessage(),
                    'file' => $e->getFile(),
                    'line' => $e->getLine(),
                ]);
                return ['success' => false, 'error' => $e->getMessage()];
            }
        }

        /** @return array{success: bool, error?: string, output?: string} */
        private function executeCommand(): array {
            $descriptors = [1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
            $command = $this->cmd;
            if ($command === null) {
                return ['success' => false, 'error' => 'No command configured'];
            }

            $processCommand = $this->processCommand($command);
            $runId = Events::runId();
            $process = proc_open($processCommand, $descriptors, $pipes, null, $runId === '' ? null : ['PFRAME_RUN_ID' => $runId] + getenv());
            if (!is_resource($process)) {
                return ['success' => false, 'error' => 'Failed to start process'];
            }

            stream_set_blocking($pipes[1], false);
            stream_set_blocking($pipes[2], false);

            $deadline = hrtime(true) + (max(0, $this->cmdTimeout) * 1_000_000_000);
            $stdout = '';
            $stderr = '';
            $stdoutTruncated = false;
            $stderrTruncated = false;
            $pollMicroseconds = 1_000;

            while (true) {
                $status = proc_get_status($process);
                $this->appendCommandOutput($stdout, stream_get_contents($pipes[1]) ?: '', $stdoutTruncated);
                $this->appendCommandOutput($stderr, stream_get_contents($pipes[2]) ?: '', $stderrTruncated);
                if (!$status['running']) {
                    break;
                }
                if (hrtime(true) >= $deadline) {
                    $this->terminateProcess($process, $status, is_array($processCommand));
                    $this->appendCommandOutput($stdout, stream_get_contents($pipes[1]) ?: '', $stdoutTruncated);
                    $this->appendCommandOutput($stderr, stream_get_contents($pipes[2]) ?: '', $stderrTruncated);
                    fclose($pipes[1]);
                    fclose($pipes[2]);
                    proc_close($process);
                    return ['success' => false, 'error' => "Timeout after {$this->cmdTimeout}s"];
                }
                // Krótkie polecenia kończą się w milisekundach; odstęp rośnie do 50 ms dla długich.
                usleep($pollMicroseconds);
                $pollMicroseconds = min(50_000, $pollMicroseconds * 2);
            }

            $this->appendCommandOutput($stdout, stream_get_contents($pipes[1]) ?: '', $stdoutTruncated);
            $this->appendCommandOutput($stderr, stream_get_contents($pipes[2]) ?: '', $stderrTruncated);
            fclose($pipes[1]);
            fclose($pipes[2]);

            $exitCode = proc_close($process);

            if ($exitCode !== 0) {
                $diagnostic = $stderr !== ''
                    ? $this->formatCommandOutput($stderr, $stderrTruncated)
                    : $this->formatCommandOutput($stdout, $stdoutTruncated);
                return ['success' => false, 'error' => "Exit code {$exitCode}: " . trim($diagnostic)];
            }
            return ['success' => true, 'output' => trim($this->formatCommandOutput($stdout, $stdoutTruncated))];
        }

        /** @return string|list<string> */
        private function processCommand(string $command): array|string {
            if (PHP_OS_FAMILY !== 'Linux') {
                return $command;
            }

            foreach (['/usr/bin/setsid', '/bin/setsid'] as $setsid) {
                if (is_executable($setsid)) {
                    return [$setsid, '--wait', '/bin/sh', '-c', $command];
                }
            }

            return $command;
        }

        /**
         * @param resource $process
         * @param array{pid: int} $status
         */
        private function terminateProcess($process, array $status, bool $isolatedGroup): void {
            $pid = $status['pid'];
            if ($isolatedGroup && function_exists('posix_getpgid') && function_exists('posix_kill')) {
                $groupId = @posix_getpgid($pid);
                $ownGroupId = function_exists('posix_getpgrp') ? posix_getpgrp() : false;
                if (is_int($groupId) && $groupId > 0 && $groupId !== $ownGroupId) {
                    @posix_kill(-$groupId, 9);
                }
            }
            @proc_terminate($process, 9);
        }

        private function appendCommandOutput(string &$buffer, string $chunk, bool &$truncated): void {
            if ($chunk === '') {
                return;
            }

            $remaining = self::MAX_COMMAND_OUTPUT_BYTES - strlen($buffer);
            if ($remaining <= 0) {
                $truncated = true;
                return;
            }
            if (strlen($chunk) > $remaining) {
                $buffer .= substr($chunk, 0, $remaining);
                $truncated = true;
                return;
            }
            $buffer .= $chunk;
        }

        private function formatCommandOutput(string $buffer, bool $truncated): string {
            if (!$truncated) {
                return $buffer;
            }

            $keep = self::MAX_COMMAND_OUTPUT_BYTES - strlen(self::OUTPUT_TRUNCATED_MARKER);
            return substr($buffer, 0, max(0, $keep)) . self::OUTPUT_TRUNCATED_MARKER;
        }
    }

    class Tick {
        /** @var array<string, TickTask> */
        private array $tasks = [];
        private bool $hasApcu;
        private string $tickDir;
        private string $keyPrefix;

        public function __construct(
            string $cacheDir,
            private readonly int $throttleSeconds = 30,
            string $prefix = '',
        ) {
            $this->hasApcu = function_exists('apcu_enabled') && apcu_enabled();
            $this->tickDir = $cacheDir . '/tick';
            $this->keyPrefix = 'tick:' . ($prefix !== '' ? $prefix : md5($cacheDir)) . ':';
            if (!is_dir($this->tickDir)) {
                @mkdir($this->tickDir, 0755, true);
            }
        }

        public function task(string $name): TickTask {
            $task = new TickTask($name);
            $this->tasks[$name] = $task;
            return $task;
        }

        /**
         * Evaluate and run due tasks.
         * @return array<string, array{success: bool, error?: string}>
         */
        public function dispatch(bool $forceRun = false): array {
            if (!$forceRun && !$this->globalThrottlePass()) {
                return [];
            }

            $results = [];
            foreach ($this->tasks as $name => $task) {
                if (!$this->tryLock($name)) {
                    continue;
                }

                try {
                    if (!$this->isDue($task)) {
                        continue;
                    }
                    $previous = Events::startRun('cron:' . $name);
                    try {
                        $results[$name] = $task->execute();
                        Events::finishRun(['task' => $name], $results[$name]['success'] ? 'ok' : 'failed');
                    } finally {
                        Events::resume($previous);
                    }
                    if ($results[$name]['success']) {
                        $this->setLastRun($name, time());
                        $this->resetFailCount($name);
                        continue;
                    }

                    $failures = $this->incrementFailCount($name);
                    if ($failures >= $task->getMaxRetries()) {
                        $this->setLastRun($name, time());
                        $this->resetFailCount($name);
                    }
                } finally {
                    $this->unlock($name);
                }
            }
            return $results;
        }

        private function globalThrottlePass(): bool {
            if ($this->throttleSeconds <= 0) {
                return true;
            }

            $key = $this->keyPrefix . 'global';
            if ($this->hasApcu) {
                return apcu_add($key, 1, $this->throttleSeconds);
            }
            // File fallback: flock + persisted timestamp for atomic throttle.
            $path = $this->tickDir . '/' . md5($key) . '.tick';
            $handle = @fopen($path, 'c+');
            if ($handle === false) {
                $this->logIoError('cannot open scheduler state file: ' . $path);
                return true; // fail-open: run if can't check
            }
            if (!flock($handle, LOCK_EX | LOCK_NB)) {
                fclose($handle);
                return false;
            }
            rewind($handle);
            $content = stream_get_contents($handle);
            $lastThrottle = $content === false || trim($content) === '' ? null : (int)trim($content);
            if ($lastThrottle !== null && (time() - $lastThrottle) < $this->throttleSeconds) {
                flock($handle, LOCK_UN);
                fclose($handle);
                return false;
            }

            // Store current throttle timestamp while holding lock.
            if (ftruncate($handle, 0) === false) {
                $this->logIoError('cannot truncate scheduler state file: ' . $path);
            }
            rewind($handle);
            $written = fwrite($handle, (string)time());
            if ($written === false) {
                $this->logIoError('cannot write scheduler state file: ' . $path);
            }
            if (!fflush($handle)) {
                $this->logIoError('cannot flush scheduler state file: ' . $path);
            }
            flock($handle, LOCK_UN);
            fclose($handle);
            return true;
        }

        private function isDue(TickTask $task): bool {
            if (!$task->inTimeWindow()) {
                return false;
            }
            $lastRun = $this->getLastRun($task->name);
            if ($lastRun === null) {
                return true;
            }
            return (time() - $lastRun) >= $task->getInterval();
        }

        private function getLastRun(string $name): ?int {
            $key = $this->keyPrefix . $name . ':last';
            if ($this->hasApcu) {
                $val = apcu_fetch($key, $success);
                if ($success && is_int($val)) {
                    return $val;
                }
            }

            $path = $this->lastRunPath($key);
            if (!is_file($path)) {
                return null;
            }
            $content = @file_get_contents($path);
            if ($content === false) {
                return null;
            }

            $timestamp = (int)$content;
            if ($this->hasApcu) {
                apcu_store($key, $timestamp, 0);
            }

            return $timestamp;
        }

        private function setLastRun(string $name, int $timestamp): void {
            $key = $this->keyPrefix . $name . ':last';
            if ($this->hasApcu) {
                apcu_store($key, $timestamp, 0);
            }
            // Always write file (persistent across APCu clears/restarts)
            $path = $this->lastRunPath($key);
            $written = @file_put_contents($path, (string)$timestamp, LOCK_EX);
            if ($written === false) {
                $this->logIoError("cannot write last-run for '{$name}': {$path}");
            }
        }

        private function lastRunPath(string $key): string {
            return $this->tickDir . '/' . md5($key) . '.last';
        }

        private function getFailCount(string $name): int {
            $path = $this->tickDir . '/' . md5($this->keyPrefix . $name . ':fail') . '.fail';
            if (!is_file($path)) {
                return 0;
            }
            $content = @file_get_contents($path);
            if ($content === false) {
                return 0;
            }
            return max(0, (int)$content);
        }

        private function incrementFailCount(string $name): int {
            $path = $this->tickDir . '/' . md5($this->keyPrefix . $name . ':fail') . '.fail';
            $handle = @fopen($path, 'c+');
            if ($handle === false) {
                $this->logIoError("cannot open fail count for '{$name}': {$path}");
                $count = $this->getFailCount($name) + 1;
                $written = @file_put_contents($path, (string)$count, LOCK_EX);
                if ($written === false) {
                    $this->logIoError("cannot write fail count for '{$name}': {$path}");
                }
                return $count;
            }

            try {
                if (!flock($handle, LOCK_EX)) {
                    $this->logIoError("cannot lock fail count for '{$name}': {$path}");
                    $count = $this->getFailCount($name) + 1;
                    $written = @file_put_contents($path, (string)$count, LOCK_EX);
                    if ($written === false) {
                        $this->logIoError("cannot write fail count for '{$name}': {$path}");
                    }
                    return $count;
                }

                rewind($handle);
                $content = stream_get_contents($handle);
                $count = max(0, (int)($content ?: '0')) + 1;
                if (ftruncate($handle, 0) === false) {
                    $this->logIoError("cannot truncate fail count for '{$name}': {$path}");
                }
                rewind($handle);
                $written = fwrite($handle, (string)$count);
                if ($written === false) {
                    $this->logIoError("cannot write fail count for '{$name}': {$path}");
                }
                if (!fflush($handle)) {
                    $this->logIoError("cannot flush fail count for '{$name}': {$path}");
                }
                flock($handle, LOCK_UN);
                return $count;
            } finally {
                fclose($handle);
            }
        }

        private function resetFailCount(string $name): void {
            @unlink($this->tickDir . '/' . md5($this->keyPrefix . $name . ':fail') . '.fail');
        }

        /** @var array<string, resource> File lock handles (kept open until unlock) */
        private array $lockHandles = [];

        private function tryLock(string $name): bool {
            // File lock — flock is atomic and race-safe.
            $path = $this->tickDir . '/' . md5($this->keyPrefix . $name . ':lock') . '.lock';
            $handle = @fopen($path, 'c');
            if ($handle === false) {
                $this->logIoError("cannot open lock file for '{$name}': {$path}");
                return false;
            }
            if (!flock($handle, LOCK_EX | LOCK_NB)) {
                fclose($handle);
                return false;
            }
            $this->lockHandles[$name] = $handle;
            return true;
        }

        private function unlock(string $name): void {
            if (isset($this->lockHandles[$name])) {
                flock($this->lockHandles[$name], LOCK_UN);
                fclose($this->lockHandles[$name]);
                unset($this->lockHandles[$name]);
            }
        }

        private function logIoError(string $message): void {
            error_log('[PFrame] Tick: ' . $message);
        }
    }

    class DebugBar {
        public function __construct(
            private App $app,
        ) {}

        /**
         * @template T of array<string, mixed>
         * @param list<T> $rows
         * @param callable(T, int): array{prefix: string, sql: string} $formatter
         * @return string
         */
        private function buildSqlRows(array $rows, callable $formatter): string {
            $sqlRows = '';
            foreach ($rows as $i => $row) {
                $line = $formatter($row, $i);
                $sql = (string) preg_replace('/\s+/', ' ', trim($line['sql']));
                $prefix = $line['prefix'] === '' ? '' : $line['prefix'] . ' ';
                $sqlRows .= '<div class="sql-line">' . $prefix . h($sql) . '</div>';
            }

            return $sqlRows;
        }

        private function renderSqlToggleSection(
            string $id,
            string $suffix,
            string $rows,
            string $style,
        ): string {
            $toggleId = $id . '-' . $suffix . '-toggle';
            return '<div class="sql-toggle-section"><input type="checkbox" class="sql-toggle" id="' . $toggleId . '">'
                . '<label for="' . $toggleId . '" style="cursor:pointer">toggle</label>'
                . '<pre style="' . $style . '" id="' . $id . '-' . $suffix . '-rows">' . $rows . '</pre></div>';
        }

        /**
         * @param array{included_files: list<string>, views: list<array{template: string, ms: float}>} $d
         * @return array{list: string, count: int}
         */
        private function renderFilesList(array $d): array {
            $files = $d['included_files'];
            $viewTimes = [];
            foreach ($d['views'] as $v) {
                $viewTimes[$v['template']] = $v['ms'];
            }

            $viewFiles = [];
            $otherFiles = [];
            foreach ($files as $f) {
                $matched = false;
                foreach ($viewTimes as $tpl => $ms) {
                    if (str_ends_with($f, '/' . ltrim($tpl, '/'))) {
                        $viewFiles[] = ['path' => $f, 'ms' => $ms];
                        $matched = true;
                        break;
                    }
                }
                if (!$matched) {
                    $otherFiles[] = $f;
                }
            }

            usort($viewFiles, static fn(array $a, array $b): int => $b['ms'] <=> $a['ms']);
            $list = '';
            foreach ($viewFiles as $vf) {
                $list .= '<div><b style="color:#986801">(' . $vf['ms'] . 'ms)</b> ' . h($vf['path']) . '</div>';
            }
            foreach ($otherFiles as $f) {
                $list .= '<div>' . h($f) . '</div>';
            }

            return ['list' => $list, 'count' => count($files)];
        }

        /** @param array{php_ms: float, gen_ms: float, cpu_ms: ?float, wait_ms: ?float, db_ms: float, db_execute_ms: float, db_fetch_ms: float, db_count: int, db_rows: int, view_ms: float, views: list<array{template: string, ms: float}>, mem_mb: float, peak_mb: float} $d */
        private function renderSummary(array $d, int $fileCount): string {
            $cpu = $d['cpu_ms'] === null || $d['wait_ms'] === null
                ? ''
                : ' | CPU: <b>' . $d['cpu_ms'] . 'ms</b> | Wait: <b>' . $d['wait_ms'] . 'ms</b>';
            return 'PHP: <b>' . $d['php_ms'] . 'ms</b> | App: <b>' . $d['gen_ms'] . 'ms</b>'
                . $cpu
                . ' | DB: <b>' . $d['db_ms'] . 'ms</b> (' . $d['db_count'] . ', rows: ' . $d['db_rows'] . ')'
                . ' [exec: ' . $d['db_execute_ms'] . 'ms, fetch: ' . $d['db_fetch_ms'] . 'ms]'
                . ' | View: <b>' . $d['view_ms'] . 'ms</b> (' . count($d['views']) . ')'
                . ' | Mem: <b>' . $d['mem_mb'] . 'MB</b> (peak: ' . $d['peak_mb'] . 'MB)'
                . ' | Files: <b>' . $fileCount . '</b>';
        }

        /** @param array{db_count: int, slowest: list<array{sql: string, ms: float}>, duplicates: list<array{pattern: string|null, count: int, total_ms: float}>} $d */
        private function renderInsightsBox(array $d, string $id): string {
            $slowSection = '';
            if ($d['db_count'] >= 10 && $d['slowest'] !== []) {
                $slowRows = $this->buildSqlRows(
                    $d['slowest'],
                    static fn($s, int $_): array => [
                        'prefix' => '<b>' . $s['ms'] . 'ms</b>',
                        'sql' => (string) $s['sql'],
                    ],
                );
                $slowSection = '<div><b>Top slow:</b></div>'
                    . $this->renderSqlToggleSection(
                        $id,
                        'slow',
                        $slowRows,
                        'margin:0;font:inherit;white-space:pre;overflow-x:scroll',
                    );
            }

            $dupsSection = '';
            if ($d['duplicates'] !== []) {
                $dupsRows = $this->buildSqlRows(
                    $d['duplicates'],
                    static fn($dup, int $_): array => [
                        'prefix' => '<b>' . $dup['count'] . '×</b> (' . $dup['total_ms'] . 'ms)',
                        'sql' => (string) ($dup['pattern'] ?? ''),
                    ],
                );
                $dupsSection = '<div style="margin-top:4px"><b>N+1 candidates:</b></div>'
                    . $this->renderSqlToggleSection(
                        $id,
                        'dups',
                        $dupsRows,
                        'margin:0;font:inherit;white-space:pre;overflow-x:scroll',
                    );
            }

            if ($slowSection === '' && $dupsSection === '') {
                return '';
            }

            return '<div style="background:#f5f5f0;border:1px solid #ddd;padding:6px 10px;margin-top:8px;border-radius:3px" id="' . $id . '-insights">'
                . $slowSection
                . $dupsSection
                . '</div>';
        }

        /** @return array{php_ms: float, gen_ms: float, cpu_ms: ?float, wait_ms: ?float, spans: array<string, array{ms: float, count: int}>, db_ms: float, db_execute_ms: float, db_fetch_ms: float, db_count: int, db_rows: int, view_ms: float, views: list<array{template: string, ms: float}>, mem_mb: float, peak_mb: float, included_files: list<string>, queries: list<array{sql: string, ms: float, execute_ms: float, fetch_ms: float, rows: int}>, duplicates: list<array{pattern: string, count: int, total_ms: float}>, slowest: list<array{sql: string, ms: float, execute_ms: float, fetch_ms: float, rows: int}>} */
        public function toArray(): array {
            $db = $this->app->dbIfInitialized();
            $diagnostics = $db?->queryDiagnostics() ?? [
                'count' => 0,
                'logged_count' => 0,
                'total_ms' => 0.0,
                'rows' => 0,
                'queries' => [],
                'duplicates' => [],
                'slowest' => [],
            ];
            $performance = $this->app->performance()->snapshot();
            $spans = $performance['spans'];

            $views = $this->app->lastView()?->renderLog() ?? [];

            return [
                'php_ms' => round($performance['php_ms'], 1),
                'gen_ms' => round($performance['app_ms'], 1),
                'cpu_ms' => $performance['cpu_ms'] === null ? null : round($performance['cpu_ms'], 1),
                'wait_ms' => $performance['wait_ms'] === null ? null : round($performance['wait_ms'], 1),
                'spans' => $spans,
                'db_ms' => round($diagnostics['total_ms'], 1),
                'db_execute_ms' => round($spans['db_execute']['ms'] ?? 0.0, 1),
                'db_fetch_ms' => round($spans['db_fetch']['ms'] ?? 0.0, 1),
                'db_count' => $diagnostics['count'],
                'db_rows' => $diagnostics['rows'],
                'view_ms' => round(array_sum(array_column($views, 'ms')), 1),
                'views' => $views,
                'mem_mb' => round($performance['mem_mb'], 1),
                'peak_mb' => round($performance['peak_mb'], 1),
                'included_files' => get_included_files(),
                'queries' => $diagnostics['queries'],
                'duplicates' => $diagnostics['duplicates'],
                'slowest' => $diagnostics['slowest'],
            ];
        }

        public function toJson(): string {
            return json_encode($this->toArray(), JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        }

        public function render(): string {
            $d = $this->toArray();
            $id = 'pf-dbg-' . mt_rand(1000, 9999);
            $qs = $d['queries'];

            if ($qs === []) {
                $message = $d['db_count'] === 0 ? 'Brak zapytań.' : 'Szczegóły SQL są wyłączone.';
                $queryRows = '<div>' . $message . '</div>';
            } else {
                $queryRows = $this->buildSqlRows(
                    $qs,
                    static fn($q, int $i): array => [
                        'prefix' => ($i + 1) . '. (' . $q['ms'] . 'ms; exec ' . $q['execute_ms']
                            . ' + fetch ' . $q['fetch_ms'] . '; rows ' . $q['rows'] . ')',
                        'sql' => (string) $q['sql'],
                    ],
                );
            }

            $files = $this->renderFilesList($d);
            $summary = $this->renderSummary($d, $files['count']);
            $querySection = $this->renderSqlToggleSection(
                $id,
                'queries',
                $queryRows,
                'margin:0;font:inherit;white-space:pre;overflow-x:scroll',
            );
            $insightsBox = $this->renderInsightsBox($d, $id);
            $sqlStyles = '<style>#' . $id . ' .sql-toggle-section .sql-line{white-space:pre;overflow:hidden;text-overflow:ellipsis}'
                . '#' . $id . ' .sql-toggle-section input.sql-toggle:checked~pre .sql-line{overflow:visible;text-overflow:clip}</style>';

            return <<<HTML
            <div id="{$id}" style="background:#e8e8e8;color:#333;font-family:monospace;font-size:14px;padding:10px 14px;border-top:1px solid #ccc;margin-top:2rem;line-height:1.6">
            {$sqlStyles}{$querySection}{$insightsBox}
            <div style="margin-top:6px">{$summary}</div>
            <details style="margin-top:6px"><summary style="cursor:pointer">toggle files</summary><pre style="margin:0;font:inherit;white-space:pre;overflow-x:auto;margin-top:6px;font-size:12px;color:#555" id="{$id}-files">{$files['list']}</pre></details>
            </div>
            HTML;
        }
    }

    class Base {
        public static function app(): App {
            return App::instance();
        }

        public static function config(string $key, mixed $default = null): mixed {
            return self::app()->config($key, $default);
        }

        public static function db(): Db {
            return self::app()->db();
        }

        /** @param array<string|int, mixed> $params */
        public static function url(string $name, array $params = []): string {
            return self::app()->url($name, $params);
        }

        /** @param array<int|string, mixed>|string|null $params */
        public static function var(string $sql, array|string|null $params = null): mixed {
            return self::db()->var($sql, $params);
        }

        /**
         * @param array<int|string, mixed>|string|null $params
         * @return array<string, mixed>|null
         */
        public static function row(string $sql, array|string|null $params = null): ?array {
            return self::db()->row($sql, $params);
        }

        /**
         * @param array<int|string, mixed>|string|null $params
         * @return list<array<string, mixed>>
         */
        public static function results(string $sql, array|string|null $params = null): array {
            return self::db()->results($sql, $params);
        }

        /**
         * @param array<int|string, mixed>|string|null $params
         * @return list<mixed>
         */
        public static function col(string $sql, array|string|null $params = null): array {
            return self::db()->col($sql, $params);
        }

        /**
         * @param array<int|string, mixed>|string|null $params
         * @return int|list<array<string, mixed>>
         */
        public static function exec(string $sql, array|string|null $params = null): int|array {
            return self::db()->exec($sql, $params);
        }

        /** @param array<int|string, mixed>|string|null $params */
        public static function insertGetId(string $sql, array|string|null $params = null): int {
            return self::db()->insertGetId($sql, $params);
        }

        public static function lastInsertId(?string $name = null): string|false {
            return self::db()->lastInsertId($name);
        }

        /**
         * @param array<int, string> $columns
         * @param array<int, array<int, mixed>> $rows
         */
        public static function batchInsert(string $table, array $columns, array $rows, string $mode = 'INSERT'): void {
            self::db()->batchInsert($table, $columns, $rows, $mode);
        }

        public static function flash(): Flash {
            return new Flash();
        }
    }
}

namespace {
    function h(mixed $value): string {
        if ($value === null || (!is_scalar($value) && !$value instanceof \Stringable)) {
            return '';
        }

        return htmlspecialchars((string) $value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }

    /** @param array<array-key, mixed> $array */
    function ha(array $array, string|int $key, mixed $default = ''): string {
        return h($array[$key] ?? $default);
    }

    /** @param array<array-key, mixed>|null $array */
    function getS(?array $array, string|int $key, mixed $default = null): mixed {
        return $array[$key] ?? $default;
    }

    function strlenS(?string $s): int {
        return mb_strlen($s ?? '');
    }

    function substrS(?string $s, int $start, ?int $length = null): string {
        return mb_substr($s ?? '', $start, $length);
    }

    function trimS(mixed $value, string $characters = " \n\r\t\v\x00"): string {
        if ($value === null) {
            return '';
        }
        if (!is_scalar($value) && !$value instanceof \Stringable) {
            return '';
        }

        return trim((string) $value, $characters);
    }

    function strtotimeS(mixed $date): int|false {
        if ($date === null || $date === '') {
            return false;
        }
        if (!is_scalar($date) && !$date instanceof \Stringable) {
            return false;
        }

        return strtotime((string) $date);
    }

    function strip_tagsS(mixed $s): string {
        if ($s !== null && !is_scalar($s) && !$s instanceof \Stringable) {
            return '';
        }

        return trim(strip_tags((string) ($s ?? '')));
    }

    function countS(mixed $value): int {
        if (is_array($value) || $value instanceof \Countable) {
            return count($value);
        }
        return 0;
    }

    /** @return list<string> */
    function explodeS(string $separator, mixed $string, int $limit = PHP_INT_MAX): array {
        if ($string === null || $string === '' || $string === []) {
            return [];
        }
        if ($separator === '') {
            return [];
        }
        if (!is_scalar($string) && !$string instanceof \Stringable) {
            return [];
        }

        return array_map('trim', explode($separator, (string) $string, $limit));
    }
}
