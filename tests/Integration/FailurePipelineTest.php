<?php
declare(strict_types=1);

namespace PFrame\Tests\Integration;

use PHPUnit\Framework\Attributes\{DataProvider, TestWith};

/** Awarie, których nie widzi `App::handle()`: wyjątek przed `run()` i prawdziwy błąd fatalny PHP. */
final class FailurePipelineTest extends HttpServerTestCase {
    protected const string ROUTER = 'failure-router.php';
    /** Wartości, które PHP ma bez php.ini; APCu włącza agregację zdarzeń z `aggregate_routes`. */
    protected const array INI = ['-d', 'display_errors=1', '-d', 'log_errors=0', '-d', 'apc.enabled=1'];

    /** @return array<string, array{string, ?string, string}> ścieżka, wzorzec trasy, fragment komunikatu w logu */
    public static function fatalPaths(): array {
        return [
            'exception before run()' => ['/bootstrap', null, 'Bootstrap failed'],
            'memory limit in a controller' => ['/memory/7', '/memory/{id}', 'Allowed memory size'],
        ];
    }

    #[DataProvider('fatalPaths')]
    public function testFatalSendsWholeErrorPageAndRecordsLinkedDiagnostics(string $path, ?string $route, string $message): void {
        [$body, $headers] = $this->request($path, 500);

        $this->assertStringStartsWith('<!DOCTYPE html>', $body);
        $this->assertStringEndsWith('</html>', $body);
        $this->assertStringContainsString('Wystąpił błąd serwera.', $body);
        $this->assertStringNotContainsString('fragment', $body);
        $this->assertStringNotContainsString($message, $body);
        $this->assertSame('text/html; charset=UTF-8', $headers['content-type']);
        $this->assertSame('DENY', $headers['x-frame-options']);

        $this->assertStringNotContainsString('PHP Warning', (string) file_get_contents($this->serverLog));

        $log = $this->logContext('Fatal error');
        $this->assertStringContainsString($message, $log['message']);
        $this->assertSame([$headers['x-request-id'], 'GET', $route], [$log['request_id'], $log['method'], $log['route']]);
        $this->assertSame($route === null ? $path : null, $log['path'] ?? null);

        $trace = $this->jsonLine('_perf.jsonl');
        $this->assertSame([$headers['x-request-id'], $path, 500, E_ERROR], [$trace['request_id'], $trace['path'], $trace['status'], $trace['fatal']]);
        $event = $this->jsonLine('_events.jsonl');
        $this->assertSame([$headers['x-request-id'], 'request', 'failed', 500, 'fatal'], [$event['request_id'], $event['action'], $event['outcome'], $event['ctx']['status'], $event['ctx']['exception']]);
    }

    #[TestWith(['/bootstrap'])]
    #[TestWith(['/memory/7'])]
    public function testFatalUsesTheApplicationErrorPage(string $path): void {
        [$body, $headers] = $this->request($path . '?custom=1', 500);

        $this->assertSame(['error' => 500, 'path' => $path, 'cause' => true, 'session' => false], json_decode($body, true));
        $this->assertSame('application/json', $headers['content-type']);
    }

    public function testDebugModeShowsFatalDetails(): void {
        $this->assertStringNotContainsString('Bootstrap failed', $this->request('/bootstrap?debug=2', 500)[0]);
        [$body] = $this->request('/bootstrap?debug=3', 500);

        $this->assertStringContainsString('Uncaught RuntimeException: Bootstrap failed', $body);
        $this->assertStringContainsString('failure-router.php:', $body);
    }

    public function testBrokenActorResolverDoesNotTakeAwayErrorPageAndTrace(): void {
        [$body, $headers] = $this->request('/memory/7?broken_actor=1', 500);

        $this->assertStringStartsWith('<!DOCTYPE html>', $body);
        $this->assertStringContainsString('No actor', $this->logContext('Fatal error')['message']);
        $this->assertSame($headers['x-request-id'], $this->jsonLine('_perf.jsonl')['request_id']);
    }

    public function testOversizedAllocationKeepsFreeMemoryForLargeTrace(): void {
        [$body, $headers] = $this->request('/allocation', 500);

        $this->assertStringEndsWith('</html>', $body);
        $this->assertSame(500, $this->jsonLine('_events.jsonl')['ctx']['status']);
        $trace = $this->fileContent('_perf.jsonl');
        $this->assertSame([true, true], [str_contains($trace, $headers['x-request-id']), str_ends_with($trace, "}\n")]);
    }

    #[TestWith([''])]
    #[TestWith(['&no_events=1'])]
    public function testSessionAndInterruptedSpansAreClosedBeforeErrorPage(string $query): void {
        [$body] = $this->request('/session?custom=1' . $query, 500);

        $this->assertFalse(json_decode($body, true, flags: JSON_THROW_ON_ERROR)['session']);
        $spans = array_column($this->jsonLine('_perf.jsonl')['events'], null, 'name');
        $this->assertNull($spans['session_close']['parent']);
        $this->assertSame(1, $spans['controller']['details']['incomplete']);
        // at_ms i ms są zaokrąglane osobno do 0,001 ms.
        $this->assertLessThanOrEqual($spans['session_close']['at_ms'] + 0.002, $spans['controller']['at_ms'] + $spans['controller']['ms']);
    }

    public function testDisconnectedClientDoesNotInterruptDiagnostics(): void {
        $client = stream_socket_client(str_replace('http://', 'tcp://', $this->url));
        $this->assertIsResource($client);
        fwrite($client, "GET /memory/7 HTTP/1.1\r\nHost: localhost\r\nX-Request-ID: disconnected-1\r\n\r\n");
        fclose($client);
        $this->request('/exit', 200);

        $trace = json_decode((string) strtok($this->fileContent('_perf.jsonl'), "\n"), true, flags: JSON_THROW_ON_ERROR);
        $this->assertSame(['disconnected-1', true, E_ERROR], [$trace['request_id'], $trace['connection_aborted'], $trace['fatal']]);
    }

    public function testTraceTooLargeForMemoryDoesNotTakeAwayErrorPageAndEvent(): void {
        [$body] = $this->request('/memory/7?sql=20000', 500);

        $this->assertStringEndsWith('</html>', $body);
        $this->assertSame(500, $this->jsonLine('_events.jsonl')['ctx']['status']);
    }

    public function testFatalAfterOutputWasSentAppendsNothing(): void {
        [$body] = $this->request('/flushed', 200);

        $this->assertSame('sent', $body);
        $this->assertStringContainsString('Too late', $this->logContext('Fatal error')['message']);
        $this->assertSame(500, $this->jsonLine('_events.jsonl')['ctx']['status']);
    }

    public function testFatalInStreamAppendsNothingAndIsRecordedAsFailure(): void {
        [$body] = $this->request('/stream', 200);

        $this->assertSame('data: 1', $body);
        $trace = $this->jsonLine('_perf.jsonl');
        $this->assertSame([500, E_ERROR], [$trace['status'], $trace['fatal']]);
        $this->assertSame(500, $this->jsonLine('_events.jsonl')['ctx']['status']);
    }

    public function testDatabaseErrorLogPointsToTheApplicationCode(): void {
        [, $headers] = $this->request('/query/5', 500);

        $log = $this->logContext('HTTP 500');
        $fixture = dirname(__DIR__) . '/fixtures/failure-router.php';
        $this->assertSame([\PDOException::class, $headers['x-request-id'], 'GET', '/query/{id}'], [$log['exception'], $log['request_id'], $log['method'], $log['route']]);
        $this->assertStringEndsWith('PFrame.php', $log['file']);
        $this->assertStringStartsWith($fixture . ':', $log['trace'][0]);
        $this->assertNotContains($log['file'] . ':' . $log['line'], $log['trace']);
    }

    public function testWarningInShutdownFunctionAfterExitDoesNotAbortIt(): void {
        $this->assertSame('done', $this->request('/exit', 200)[0]);

        $this->assertFileExists($this->dir . '/shutdown-finished');
        $this->assertStringContainsString('late warning', (string) file_get_contents($this->serverLog));
    }

    #[TestWith(['mask=' . E_ALL])]
    #[TestWith(['mask=' . (E_ALL & ~E_DEPRECATED & ~E_USER_DEPRECATED)])]
    #[TestWith(['handler=after'])]
    public function testDeprecationGoesOnlyToTheWarningsFileOnceADay(string $query): void {
        [$body, $headers] = $this->request('/deprecated/7?' . $query, 200);
        $this->assertSame('works', $body);
        $this->assertSame('works', $this->request('/deprecated/8?' . $query, 200)[0]);

        $lines = explode("\n", trim($this->fileContent('_php_warnings.log')));
        $this->assertCount(1, $lines);
        $this->assertMatchesRegularExpression('/^\[[\d: -]{19}\] DEPRECATED \{/', $lines[0]);
        $entry = json_decode(explode(' DEPRECATED ', $lines[0], 2)[1], true, flags: JSON_THROW_ON_ERROR);
        $this->assertSame(
            [dirname(__DIR__) . '/fixtures/failure-router.php', 'Old call 0', $headers['x-request-id'], 'GET', '/deprecated/{id}'],
            [$entry['file'], $entry['message'], $entry['request_id'], $entry['method'], $entry['route']],
        );
        $this->assertStringNotContainsString('Old call', (string) file_get_contents($this->serverLog));
    }

    public function testWarningBeforeRunIsLoggedButNeverSentToTheClient(): void {
        $this->assertSame('works', $this->request('/early', 200)[0]);

        $lines = explode("\n", trim($this->fileContent('_php_warnings.log')));
        $this->assertCount(2, $lines);
        $this->assertStringContainsString('] WARNING {', $lines[0]);
        $this->assertStringContainsString('"message":"Early warning\\n[forged] entry"', $lines[0]);
        $this->assertStringContainsString('"path":"\/early"', $lines[0]);
        $phpLog = (string) file_get_contents($this->serverLog);
        $this->assertStringContainsString('PHP Warning:  Early warning', $phpLog);
        $this->assertStringNotContainsString('Silenced', $phpLog . implode('', $lines));
    }

    #[TestWith(['before'])]
    #[TestWith(['after'])]
    public function testApplicationHandlerKeepsWarningsRaisedBeforeRun(string $installed): void {
        $this->assertSame('works', $this->request('/early?handler=' . $installed, 200)[0]);

        $appHandler = (string) file_get_contents($this->dir . '/app-handler');
        $this->assertStringContainsString('Early warning', $appHandler);
        $this->assertStringNotContainsString('Old call', $appHandler);
        $this->assertStringNotContainsString('Early warning', $this->fileContent('_php_warnings.log'));
    }

    public function testWarningInControllerIsRecordedAndHiddenBehindTheErrorPage(): void {
        [$body] = $this->request('/warning', 500);

        $this->assertStringNotContainsString('Warning in a controller', $body);
        $this->assertStringContainsString('"message":"Warning in a controller"', $this->fileContent('_php_warnings.log'));
        $this->assertSame('Warning in a controller', $this->logContext('HTTP 500')['message']);
    }

    public function testDisabledWarningsFileLeavesWarningsInThePhpLog(): void {
        $this->assertSame('works', $this->request('/early?warnings_log=0', 200)[0]);

        $this->assertSame([], glob($this->dir . '/*_php_warnings.log'));
        $phpLog = (string) file_get_contents($this->serverLog);
        $this->assertStringContainsString('PHP Warning:  Early warning', $phpLog);
        $this->assertStringContainsString('PHP Deprecated:  Old call 0', $phpLog);
    }

    /** @return array<string, mixed> */
    private function logContext(string $title): array {
        $prefix = 'ERROR ' . $title . ' ';
        $lines = array_values(array_filter(explode("\n", $this->fileContent('_app.log')), static fn(string $line): bool => str_contains($line, $prefix)));
        $this->assertCount(1, $lines);
        $context = json_decode(explode($prefix, $lines[0], 2)[1], true, flags: JSON_THROW_ON_ERROR);
        $this->assertSame('message', array_key_first($context));
        return $context;
    }

    /** @return array<string, mixed> */
    private function jsonLine(string $suffix): array {
        $lines = array_filter(explode("\n", $this->fileContent($suffix)));
        $this->assertCount(1, $lines);
        return json_decode($lines[0], true, flags: JSON_THROW_ON_ERROR);
    }

    private function fileContent(string $suffix): string {
        $files = glob($this->dir . '/*' . $suffix) ?: [];
        $this->assertCount(1, $files, $suffix . "\n" . (string) file_get_contents($this->serverLog));
        return (string) file_get_contents($files[0]);
    }
}
