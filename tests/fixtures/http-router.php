<?php
declare(strict_types=1);

use PFrame\{App, Cache, Controller, Csrf, Db, Flash, Middleware, Response, Session, SseResponse};

require dirname(__DIR__, 2) . '/src/PFrame.php';

final class HttpFixture extends Controller {
    public static Session $session;

    public function form(): Response {
        return Response::json(['id' => $this->param('id'), 'token' => Csrf::token()]);
    }

    public function login(): Response {
        self::$session->regenerate();
        $_SESSION['user'] = ['id' => 42];
        (new Flash())->success('Welcome');
        return Response::json(['user' => 42]);
    }

    public function account(): Response {
        $messages = (new Flash())->get();
        return Response::html('<p>' . h(implode(' ', array_column($messages, 'text'))) . '</p>');
    }

    public function revoke(App $app): Response {
        $app->db()->exec('DELETE FROM sessions WHERE session_id = ?', [session_id()]);
        $_SESSION['changed'] = true;
        return Response::redirect('/account');
    }

    public function limited(): Response {
        $retry = (new Cache(getcwd()))->rateCheck('read', $this->request->ip, 1, 60);
        return $retry === null ? Response::html('allowed') : new Response('limited', 429, ['Retry-After' => (string) $retry]);
    }

    public function stream(): Response {
        return new SseResponse(static function (): void {
            echo "data: first\n\n";
            flush();
            // The client releases this lock only after receiving the first event.
            $gate = fopen('stream.lock', 'r');
            flock($gate, LOCK_SH);
            echo "data: last\n\n";
            fclose($gate);
        });
    }
}

$app = new App();
$app->setConfig('events', ['enabled' => true, 'dir' => getcwd()]);
$app->setConfig('max_request_body_bytes', 128);
$app->addSecurityHeaders();
$app->setDb(new Db(['dsn' => 'sqlite:' . getcwd() . '/sessions.sqlite']));
HttpFixture::$session = new Session($app->db(), lockDir: getcwd());
HttpFixture::$session->register(['secure' => false]);
$app->startSession();
$app->addMiddleware(Middleware::csrf());
$app->get('/form/{id}', HttpFixture::class, 'form');
$app->post('/login', HttpFixture::class, 'login');
$app->get('/account', HttpFixture::class, 'account', [Middleware::auth()]);
$app->post('/revoke', HttpFixture::class, 'revoke', [Middleware::auth()]);
$app->get('/limited', HttpFixture::class, 'limited');
$app->get('/stream', HttpFixture::class, 'stream');
$app->run();
