<?php
declare(strict_types=1);

use PFrame\{App, Base, Controller, Events, HttpException, Log, Request, Response, SseResponse};

require dirname(__DIR__, 2) . '/src/PFrame.php';

final class FailureFixture extends Controller {
    /** @var list<array{string}> */
    private static array $retained = [];

    /** Pamięć zajęta statycznie i duży trace: po OOM zapis diagnostyki nie mieści się w resztce limitu. */
    public function memory(): Response {
        ob_start();
        echo '<h1>fragment</h1>';
        $this->fillTrace((int) ($_GET['sql'] ?? 200));
        ini_set('memory_limit', '16M');
        while (true) {
            self::$retained[] = [str_repeat('x', 200)];
        }
    }

    /** Jedna za duża alokacja: zajęta pamięć jest mała, a wolnej zostaje dużo. */
    public function allocation(): Response {
        $this->fillTrace(7000);
        return Response::html(str_repeat('x', 200_000_000));
    }

    public function session(): Response {
        session_save_path((string) getcwd());
        App::currentInstance()->startSession();
        return Response::html(str_repeat('x', 200_000_000));
    }

    private function fillTrace(int $sqlBytes): void {
        $sql = 'SELECT 1 /* ' . str_repeat('x', $sqlBytes) . ' */';
        for ($i = 0; $i < 5000; $i++) {
            Base::var($sql);
        }
    }

    public function stream(): Response {
        return new SseResponse(function (): void {
            echo 'data: 1';
            $this->memory();
        });
    }

    public function query(): Response {
        return Response::html((string) Base::var('SELECT missing FROM nowhere'));
    }

    public function deprecated(): Response {
        for ($i = 0; $i < 3; $i++) {
            trigger_error("Old call $i", E_USER_DEPRECATED);
        }
        @trigger_error('Silenced call', E_USER_DEPRECATED);
        return Response::html('works');
    }

    public function warning(): Response {
        trigger_error('Warning in a controller', E_USER_WARNING);
        return Response::html('works');
    }

    public function exits(): never {
        register_shutdown_function(static function (): void {
            trigger_error('late warning', E_USER_WARNING);
            file_put_contents('shutdown-finished', '1');
        });
        echo 'done';
        exit;
    }
}

ini_set('memory_limit', '96M');
Log::init(getcwd());
$path = parse_url((string) $_SERVER['REQUEST_URI'], PHP_URL_PATH);
error_reporting((int) ($_GET['mask'] ?? E_ALL));
$appHandler = static function (int $severity, string $message): bool {
    file_put_contents('app-handler', $message . "\n", FILE_APPEND);
    return false;
};
if (($_GET['handler'] ?? '') === 'before') {
    set_error_handler($appHandler);
}
$app = new App();
if (($_GET['handler'] ?? '') === 'after') {
    set_error_handler($appHandler);
}
if (isset($_GET['warnings_log'])) {
    $app->setConfig('warnings_log', $_GET['warnings_log'] === '1');
}
$app->setConfig('events', ['enabled' => !isset($_GET['no_events']), 'dir' => getcwd(), 'aggregate_routes' => ['/memory/{id}']]);
$app->setConfig('performance', ['trace' => true]);
$app->setConfig('db', ['dsn' => 'sqlite::memory:']);
$app->addSecurityHeaders();
if (isset($_GET['custom'])) {
    $app->setErrorPageHandler(static fn(HttpException $e, Request $request): Response => Response::json(
        ['error' => $e->statusCode, 'path' => $request->path, 'cause' => $e->getPrevious() instanceof ErrorException, 'session' => session_status() === PHP_SESSION_ACTIVE],
        $e->statusCode,
    ));
}
if (isset($_GET['debug'])) {
    $app->setConfig('debug', (int) $_GET['debug']);
}
if (isset($_GET['broken_actor'])) {
    Events::setActorResolver(static fn(): string => throw new LogicException('No actor'));
}
if ($path === '/bootstrap') {
    ob_start();
    echo '<h1>fragment</h1>';
    throw new RuntimeException('Bootstrap failed');
}
if ($path === '/early') {
    trigger_error("Early warning\n[forged] entry", E_USER_WARNING);
    @trigger_error('Silenced warning', E_USER_WARNING);
}
if ($path === '/flushed') {
    echo 'sent';
    flush();
    throw new RuntimeException('Too late');
}
$app->get('/memory/{id}', FailureFixture::class, 'memory');
$app->get('/allocation', FailureFixture::class, 'allocation');
$app->get('/session', FailureFixture::class, 'session');
$app->get('/stream', FailureFixture::class, 'stream');
$app->get('/query/{id}', FailureFixture::class, 'query');
$app->get('/early', FailureFixture::class, 'deprecated');
$app->get('/deprecated/{id}', FailureFixture::class, 'deprecated');
$app->get('/warning', FailureFixture::class, 'warning');
$app->get('/exit', FailureFixture::class, 'exits');
$app->run();
