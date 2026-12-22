# PFrame

Single-file PHP 8.4+ micro-framework. Zero runtime package dependencies, copy-paste deployment.

Core znajduje się w `src/PFrame.php`; aplikacja może skopiować go do własnego
`lib/` bez dodatkowego pakietu runtime.

## Quick Start

Minimalny przykład działa bez bazy i bez szablonów. Zapisz poniższy plik jako
`myproject/public/index.php`, kopiując wcześniej `src/PFrame.php` do
`myproject/src/PFrame.php`:

```php
<?php
// myproject/public/index.php
declare(strict_types=1);
require dirname(__DIR__) . '/src/PFrame.php';

final class HealthController extends \PFrame\Controller {
    public function index(): \PFrame\Response {
        return $this->jsonSuccess(['service' => 'demo']);
    }
}

$app = new \PFrame\App();
$app->get('/health', HealthController::class, 'index');

$app->run();
```

Uruchom serwer w pierwszym terminalu. `php -S` blokuje ten terminal:

```bash
dev_port=18082 # wybierz wolny port; nie używaj portu z lokalnego rejestru usług
php -S "127.0.0.1:${dev_port:?Podaj port}" -t myproject/public
```

W drugim terminalu ustaw tę samą wartość i wykonaj żądanie:

```bash
dev_port=18082 # ten sam port co w pierwszym terminalu
curl "http://127.0.0.1:${dev_port:?Podaj port}/health"
# {"success":true,"service":"demo"}
```

To jest klasyczny cykl jednego żądania na proces. Dopiero przy użyciu sesji
utwórz `Session`, wywołaj `register()` przed `startSession()` i przed wyjściem
jakiegokolwiek tekstu. Domyślne ciasteczko `secure` zakłada HTTPS; dla lokalnego
HTTP przekaż jawnie `['secure' => false]`.

```php
<?php
// config/app.php
declare(strict_types=1);
return [
    'debug' => 0,
    'timezone' => 'Europe/Warsaw',
    'view_path' => dirname(__DIR__) . '/templates',
    'db' => [
        'host' => 'localhost',
        'name' => 'mydb',
        'user' => 'root',
        'pass' => '',
    ],
    'max_request_body_bytes' => 8_388_608, // zwykłe body; przekroczenie zwraca 413 przed dispatchem
    // 'max_multipart_body_bytes' => 33_554_432, // opcjonalnie; bez wpisu dziedziczy limit powyżej
    'warnings_log' => true, // domyślnie włączony osobny plik ostrzeżeń PHP (YYYYMMDD_php_warnings.log)
    'performance' => [
        'server_timing' => false, // true lokalnie: metryki w DevTools/HTTP
        'slow_ms' => 70,          // 0 wyłącza log wolnych requestów
        'trace' => false,         // true: pełny ślad każdego żądania w YYYYMMDD_perf.jsonl
    ],
];
```

The application limit complements, but does not replace, the web-server request-body limit and
PHP's `post_max_size` / `upload_max_filesize`. Configure those limits explicitly, especially for
form and multipart uploads that PHP parses before application code runs.

## Controllers

```php
<?php
declare(strict_types=1);

class HomeController extends \PFrame\Controller {
    public function index(): \PFrame\Response {
        $users = P1::results('SELECT * FROM users ORDER BY id DESC');
        $pag = $this->paginate(P1::var('SELECT COUNT(*) FROM users'));

        return $this->render('home.php', [
            'users' => $users,
            'pagination' => $pag,
        ]);
    }

    public function create(): \PFrame\Response {
        $this->validateCsrf();
        $data = $this->postData(['name', 'email']);
        $errors = \PFrame\Validator::validate([
            'name' => 'required',
            'email' => ['required', 'email'],
        ], $data);

        if ($errors) {
            return $this->render('form.php', ['errors' => $errors]);
        }

        P1::exec('INSERT INTO users (name, email) VALUES (?, ?)', [$data['name'], $data['email']]);
        return $this->redirectRoute('user.show', ['id' => 1]);
    }
}
```

## Templates

Plain PHP with explicit escaping via `h()`:

```php
<?php $view->layout('layout.php', ['title' => 'Home']); ?>

<h1>Users</h1>
<?php foreach ($users as $user): ?>
    <a href="<?= h($url('user.show', ['id' => $user['id']])) ?>">
        <?= h($user['name']) ?>
    </a>
<?php endforeach; ?>
```

Layout:
```php
<!DOCTYPE html>
<html>
<head><title><?= h($title) ?></title></head>
<body>
    <?php foreach ($flash as $msg): ?>
        <div class="alert-<?= h($msg['type']) ?>"><?= h($msg['text']) ?></div>
    <?php endforeach; ?>
    <?= $content ?>
</body>
</html>
```

## What's Included

| Class | Purpose |
|-------|---------|
| `App` | Router, config, middleware pipeline, error handling |
| `Request` | HTTP request with proxy support |
| `Response` | HTTP response (html, json, redirect, send-and-exit helper) |
| `SseResponse` | Streaming HTTP response for Server-Sent Events |
| `Performance` | Bounded request profiler with wall, CPU/wait, memory and named spans |
| `Db` | PDO wrapper with prepared statements, tx state and formatted query log |
| `View` | Template engine with layouts and partials |
| `Controller` | Base controller with auth, CSRF, pagination and view data bag helpers |
| `Middleware` | Built-in middleware factories (`auth`, `csrf`) |
| `Session` | Database-backed session handler with advisory locks, lazy-write and intended URL |
| `Csrf` | CSRF token + per-action nonce generation |
| `Flash` | Flash messages |
| `Log` | File logger with level filtering |
| `Events` | Optional event journal with masked context, SQL writes, retention and replay |
| `Validator` | Input validation (email, phone, postcode, length, slug) |
| `Cache` | Single-backend cache: APCu when available, file otherwise. Rate limiting included |
| `TickTask` | Task definition for periodic background work (interval, time window, callback/command) |
| `Tick` | Scheduler that runs registered `TickTask` instances with global throttle and file-lock dedup |
| `DebugBar` | Request/resource timing + SQL execution/fetch debug overlay renderer |
| `Base` | Static facade for app/db/config access |
| `HttpException` | HTTP error responses (401, 403, 404, 405) |
| `SessionLockException` | `HttpException(503)` with `Retry-After` for a session lock timeout |

`Cache` constructor: `new \PFrame\Cache(?string $dir = null)`.  
When APCu is available, `dir` is optional. Without APCu, provide an existing cache directory (constructor fails fast if missing).

## Performance diagnostics

PFrame collects bounded, request-scoped metrics without storing SQL text by default. Built-in spans
cover request parsing, dispatch, route matching, controller execution, response finalization,
database connect/execute/fetch, template rendering, session start and session-lock acquisition.
Database totals include fetching and hydrating results, not only `PDOStatement::execute()`.

```php
$result = $app->measure('forum.prepare_posts', function () use ($posts) {
    return preparePosts($posts);
});

$metrics = $app->performance()->snapshot();
// php_ms, app_ms, cpu_ms, wait_ms, mem_mb, peak_mb, spans
```

Set `performance.server_timing=true` in trusted development environments to expose the metrics in
the standard `Server-Timing` response header. Set `performance.slow_ms` to a positive threshold in
production to write one structured `WARN Slow request` entry with route, status, spans and aggregate
database statistics. Both outputs are disabled by default.

Aggregate query count, total time and fetched rows are always available through
`Db::totalQueryCount()`, `Db::totalQueryTime()` and `Db::totalFetchedRows()`. SQL text, duplicate-query
analysis and slowest-query details remain opt-in through `db.log_queries=true`; this avoids retaining
parameters and growing a per-request SQL log in production.

`Log::init($dir, $minLevel, $filePeriod)` writes framework messages to `<period>_app.log`. The period
is a `date()` format and defaults to `Y` (one file per year); pass `'y.m'` for monthly files, for
example to share one file with an application logger that rotates monthly.

PHP warnings, notices and deprecations go to a separate `YYYYMMDD_php_warnings.log` in the same
directory, not to the client (only the `debug` >= 3 error page shows the cause of a 500). Each place
in the code (level, file and line) is written once a day, with the message and the request that
reached it first, so the file stays small and reads as a to-do list. A mask such as
`E_ALL & ~E_DEPRECATED` does not hide anything from this file; `@` and `error_reporting(0)` do.
Turn it off with `warnings_log=false`. Without `Log::init()` nothing is written there. Outside
`handle()`, CLI scripts keep PHP's own reporting, and the application's own `set_error_handler()`
takes precedence.

Set `performance.trace=true` to append one JSON record per request to `YYYYMMDD_perf.jsonl` in the
directory configured with `Log::init()` (or to PHP's error log if no directory was configured).
Each record contains method, path, status, matched route pattern/name/controller/action, resource
metrics, database totals, and chronological events with start offset and duration in milliseconds.
Events include request parsing, dispatch, routing, middleware, controller, finalization, each rendered
template, each PFrame `Db` query, session start/lock, and custom `App::measure()` spans. SQL events
contain the SQL passed to `Db`, execution and fetch times, and row counts; bound parameter values
are not expanded. `db.log_queries` does not need to be enabled. For `run()` and `runWorkerRequest()`,
the trace also includes response sending (including SSE callbacks), the final status, and session
closing and its SQL. Direct `handle()` calls have no send lifecycle and are logged after response
generation. Early `sendAndExit()` and PHP fatal errors, including failures before `run()`, are logged
at PHP shutdown. Nested event durations overlap, so they
should not be added together. Rotate and
compress the JSONL file according to the application's traffic and retention policy.

`cpu_ms` and derived `wait_ms` are reported only on non-thread-safe PHP builds. On ZTS runtimes such
as FrankenPHP they are `null`, because PHP's `getrusage()` reports process-wide CPU and cannot safely
attribute concurrent worker requests. Wall-clock timings and all named spans remain available.
`peak_mb` comes from PHP's process peak and can include earlier requests in a long-running worker;
it is not an isolated per-request peak.

### Global Helpers

- `h($val)` -- HTML escape
- `ha($array, $key)` -- escape array value by key
- `*S()` functions -- null-safe wrappers: `trimS()`, `strlenS()`, `substrS()`, `countS()`, `explodeS()`, `strtotimeS()`, `strip_tagsS()`, `getS()`

## Database

```php
// Via project facade (class P1 extends \PFrame\Base)
$users = P1::results('SELECT * FROM users WHERE active = ?', [1]);
$count = P1::var('SELECT COUNT(*) FROM users');
$user  = P1::row('SELECT * FROM users WHERE id = ?', [$id]);
$names = P1::col('SELECT name FROM users');
$id    = P1::insertGetId('INSERT INTO users (name) VALUES (?)', [$name]);
P1::exec('UPDATE users SET name = ? WHERE id = ?', [$name, $id]);

// Transactions
P1::db()->begin();
// ...
P1::db()->commit(); // or ->rollback()

// SQLite: acquire the write lock before reading, then commit or roll back
P1::db()->transaction(static function (\PFrame\Db $db) use ($jobId): void {
    $db->exec('UPDATE jobs SET status = ? WHERE id = ?', ['claimed', $jobId]);
}, 'immediate');

// Compatibility helpers used by migration targets
$inTx = P1::db()->trans();  // bool
$count = P1::db()->count(); // last affected/returned row count
$sqlLog = P1::db()->log();  // "(X.XXms) SQL" lines
```

`exec()` returns associative rows when the executed statement has result columns, otherwise the
affected row count. This includes CTEs and `RETURNING`; a PRAGMA without result columns returns a count.
`row()`, `results()` and row-returning `exec()` validate column names without rebuilding the fetched rows.
The array-returning methods still load the entire result; use bounded SQL queries and `col()` or
`var()` when only one column or value is needed. Alias numeric expressions used in associative results.

`Db::resetRequestState()` clears diagnostics while preserving active transactions and savepoints.
Use `rollbackAll()` explicitly when abandoning a transaction; worker requests do this automatically.

`begin('immediate')` and `transaction($callback, 'immediate')` require SQLite and no active transaction.
The default `begin()` remains deferred and supports nested savepoints. A transaction callback receives
the `Db` instance and must leave its own transaction level open for the helper to commit or roll back;
do not call `commit()` or `rollback()` on that level inside the callback. The `DatabaseTransactions`
test trait starts a deferred transaction, so use another test fixture for code requiring immediate mode.
Waiting for an immediate write lock appears in the separate `db.begin` span and does not increment
`db_count` or `db_ms`.

Configure SQLite connection pragmas with `sqlite_pragmas`, for example:

```php
$db = new \PFrame\Db(['dsn' => 'sqlite:' . $path, 'sqlite_pragmas' => [
    'foreign_keys' => 'ON', 'journal_mode' => 'WAL', 'synchronous' => 'FULL',
    'busy_timeout' => 5000, 'trusted_schema' => 'OFF',
]]);
```

`Db` verifies each pragma after setting it. For trusted multi-statement SQLite migration files,
use `$db->execScript($sql)`; regular `exec()` prepares one statement. Both record a `sql` event.
`execScript()` discards result rows, so checks such as `PRAGMA foreign_key_check` must be queried
separately and their rows inspected before committing the migration.

DB sessions require the `sessions` table. Use `db/sessions.sql` for MySQL/MariaDB or
`db/sessions.sqlite.sql` for SQLite.

### Session

Database-backed handler with advisory locks (MySQL), lazy-write optimization, and intended URL support.

```php
$session = new \PFrame\Session($db, advisory: true, lockTimeout: 5);
$session->register();
$app->startSession();
```

- **Lazy-write**: when the data of a session read as live (its row existed and was not expired at `read()`) is unchanged at `write()`, only the timestamp is updated (lightweight `UPDATE` of `stamp` instead of rewriting the whole row), and at most once per 60 seconds (or per 1/10 of `session.gc_maxlifetime` when that is shorter). A request that does not change the session therefore usually writes nothing, and `stamp` can lag the last activity by up to that interval. Unchanged data without a live row at `read()` (a new ID, a row already expired, or `updateTimestamp()` called without `read()`) is written by one statement that checks the row at write time: a missing row is inserted, a row still expired is replaced as a whole, and a row that is live by then (refreshed by another request in the meantime) only gets a new `stamp` and keeps its `data`, `ip` and `agent`
- **Revocation is final**: a session read as live (its row existed and was not expired at `read()`) is only ever updated (`UPDATE ... WHERE session_id = ?`) for the rest of that read-write cycle. If the row has been deleted in the meantime (e.g. `DELETE FROM sessions WHERE ...` for "log out everywhere", a password change or a ban, or `destroy()` in another tab), `write()` and `updateTimestamp()` return `true` without recreating it, so a request still in flight cannot resurrect the revoked session under its old ID. The guarantee covers that ID only: a row already expired at `read()` counts as missing even though it still exists, so only a session without a live row at `read()` (a new ID, an expired row, or the new ID after `session_regenerate_id()`) is inserted or replaced, and a request that regenerates the ID afterwards writes its whole current `$_SESSION` under the new ID. To keep the current session, exclude its ID from the `DELETE` or regenerate the ID with `Session::regenerate()`; to keep only a flash message after "log out everywhere", also remove the authentication data from `$_SESSION` before the session is written under the new ID.
- **Strict IDs**: unknown or expired client-supplied IDs are rejected through `SessionUpdateTimestampHandlerInterface::validateId()` and PHP generates a fresh ID
- **Idle expiry**: `read()` and `validateId()` check `stamp` against `session.gc_maxlifetime` even before garbage collection removes the row. A positive cookie `lifetime` also sets this limit; `lifetime=0` creates a browser-session cookie and preserves the configured GC lifetime.
- **Locking**: with the MySQL driver, advisory locking uses one `GET_LOCK` call; other drivers use `flock` file locks. The optional `lockDir` constructor argument selects the directory for file locks.
- **Fail-closed lock failure**: if the lock cannot be acquired, `write()`, `updateTimestamp()` and `destroy()` return `false`; the caller must handle the failed operation instead of treating it as successful. `read()` returns `false` on a lock error and throws `SessionLockException` on a lock timeout, so `session_start()` aborts without an empty session and without writing the stored row.
- **Lock timeout response**: `App::startSession()` before `handle()` (front controller bootstrap, `runWorkerRequest(startSession: true)`) returns `false` and the next `handle()` responds `503 Service Unavailable` with `Retry-After: 3` before any middleware (so CSRF does not turn it into `403`). Called during `handle()` (e.g. reopening after `releaseSession()`), it throws `SessionLockException`; uncaught, it becomes the same `503`. HTML clients get the default error page with the message, AJAX or `Accept: application/json` clients get `{"success": false, "message": "..."}`, unless a custom error page handler returns its own response.
- **Intended URL**: `Session::pullIntendedUrl(string $default = '/')` retrieves and clears the URL stored by `Middleware::auth()`; it returns `$default` for anything but a local path (`//`, `\` or control characters included)

`Flash` stores identical type/text pairs only once and keeps its serialized message list within
16 KiB, dropping the oldest messages first. A single message exceeding that budget is discarded.

## Security

Built-in:
- CSRF tokens with `hash_equals()` and HMAC nonces (`Csrf::verifyNonce()` never creates the session secret)
- Prepared statements everywhere (no string concatenation in SQL)
- XSS protection via `h()` helper (`htmlspecialchars` with `ENT_QUOTES|ENT_HTML5`)
- Security headers middleware (CSP, HSTS, X-Frame-Options, etc.)
- Session hardening (strict mode, httponly, samesite)
- Path traversal protection in template rendering
- Open redirect prevention (blocks `//`, `\`, malformed URLs, control characters, scheme-without-authority, non-http schemes)
- Trusted proxy resolution from exact IPs or resolvable hostnames (nearest untrusted IP from `X-Forwarded-For`)

```php
$app->addSecurityHeaders(); // CSP, XFO, XCTO, Referrer-Policy, Permissions-Policy, HSTS
```

Default CSP:
- `script-src 'self'`
- `style-src 'self' 'unsafe-inline'` (allows built-in error pages and DebugBar styles)

Built-in middleware:
- `\PFrame\Middleware::auth()` -- guest -> stores intended URL in session (GET/HEAD only), flash warning + redirect to `login` route
- `\PFrame\Middleware::csrf()` -- validates token from `csrf_token` field or `X-Csrf-Token` header

`Request` normalizes HTTP methods at construction, including manually created requests. HEAD
responses retain status and headers without starting an SSE callback or reading a response file.

After login, retrieve the intended URL with `\PFrame\Session::pullIntendedUrl()` (returns stored path or default `/`, clears session key).

The optional `Events` journal masks query and route parameters listed in `events.mask_params`,
including date values. Matching parameter names ignores ASCII letter case. For unmatched local
redirect destinations, it records only the masked first path segment and an ellipsis if there are
more segments. The response retains the original URL.

`Events::recordOnCommit(..., db: $db)` waits for the specified connection's outermost commit.
A rollback discards events queued in the rolled-back transaction or savepoint. When the specified
connection has no active transaction tracked by Events, the event is written immediately.
Omitting `db` retains the last connection that began a tracked transaction in the current run.
`Events::resume($previous)` restores that choice when returning from a nested run.

`Events::maintain()` merges closed-day JSONL files into any existing archives for those dates.
Maintenance locks the local directory with `flock`. An overlapping call returns `skipped=busy`.
The next run resumes an interrupted merge or retries cleanup of an already published batch.
Leave the `.pframe-source.tmp` and `.pframe-merge.tmp` files in place for recovery.
PFrame writers take a shared lock and reopen the daily file if rotation moved it before
the lock was acquired. Maintenance waits for writes already in progress on the rotated file
before compressing it. New appends can proceed in a separate file, even when their contents
match earlier events. This requires a local filesystem with `flock` and cooperating writers.
For consistent reads, refresh the list from `Events::files()` after maintenance if publication
overlapped the read.
Retention applies to journal files with an eight-digit date prefix. When forgetting an actor,
maintenance removes entries that name the actor directly and trims the actor from shared counters.

### Error Handling Pipeline

`App` has a built-in 4-stage error pipeline:
1. `3xx` `HttpException` passthrough (redirect-style responses are returned directly)
2. optional custom error handler
3. AJAX fallback (`text/plain`; `SessionLockException` uses JSON for AJAX or `Accept: application/json`)
4. default inline HTML error page (`text/html; charset=UTF-8`)

Register a custom handler:

```php
$app->setErrorPageHandler(function (
    \PFrame\HttpException $e,
    \PFrame\Request $request,
    \PFrame\App $app
): ?\PFrame\Response {
    // return Response to handle; return null to fallback to framework default
    return null;
});
```

Notes:
- original exception headers (e.g. `Allow` for 405) are preserved in fallbacks
- unhandled `\Throwable` is logged and routed through the same HTTP error pipeline as `HttpException(500)`
- PHP fatal errors (memory limit, time limit, an exception thrown before `run()`, e.g. no database) go
  through stages 2-4 at PHP shutdown: buffered output is discarded, the status is 500, and security
  headers and `X-Request-ID` are added. Nothing is appended if output has already been sent. In CLI
  only a short text is printed
- a warning or notice enabled in `error_reporting` and raised inside `handle()` becomes an
  `\ErrorException` and ends with status 500; a deprecation never does. Outside `handle()` neither
  interrupts the request, and warnings also stay in the PHP error log
- outside CLI `App` turns off `display_errors`, because a message printed by PHP discloses paths and
  goes out with status 200, and turns on `log_errors`, so nothing is lost. During development use
  `debug` >= 3 and the PHP error log
- for a fatal error the custom handler gets `HttpException(500)` whose previous exception is an
  `\ErrorException`. The application may be only partly bootstrapped, `$_SESSION` changes may not be
  saved, and the handler must not call `exit`; if it throws, the default page is sent
- the log entry of a 5xx response or a fatal error contains `message`, `file`, `line`, `request_id` (the
  same as in the response header, trace and event journal), `method` and `route` (`path` when no route
  matched). Exceptions caught by `handle()` also have `exception` (class) and `trace`: up to five
  `file:line` calls outside `PFrame.php`, without arguments, so a failed query points to application code

### Trusted Proxies

`Request::fromGlobalsWithProxies()` trusts forwarded headers only for exact IPs or resolvable
hostnames from `trusted_proxies`.

```php
return [
    'trusted_proxies' => ['127.0.0.1', '172.20.0.5', 'infra_caddy'],
];
```

CIDR ranges are not supported. Hostnames are resolved to their current IPv4 addresses.
With APCu enabled the resolved addresses are cached for 60 seconds. The cached set is used only when
it contains the request's `REMOTE_ADDR`; any other address triggers a fresh DNS lookup, so a proxy that
changes its IP is trusted again from its first request. Without APCu hostnames are resolved on every request.

### Worker Mode (FrankenPHP)

Register the session handler once during worker bootstrap, then use `runWorkerRequest()` for each
request. It resets request-scoped state, rolls back leaked DB transactions, resets DB debug
counters/logs, starts the session per request, and closes it in `finally`. The final diagnostic reset
runs after the session has been saved, so session queries do not remain in the completed request state.

```php
$session = new \PFrame\Session($app->db(), advisory: true, lockTimeout: 5);
$session->register();

$handler = static function () use ($app): void {
    $app->runWorkerRequest(startSession: true);
};

if (function_exists('frankenphp_handle_request')) {
    $maxRequests = max(0, (int) ($_SERVER['MAX_REQUESTS'] ?? 500));
    for ($handled = 0; $maxRequests === 0 || $handled < $maxRequests; $handled++) {
        $keepRunning = frankenphp_handle_request($handler);
        gc_collect_cycles();
        if (!$keepRunning) {
            break;
        }
    }
} else {
    $handler();
}
```

If your worker entrypoint does not use PHP sessions, call `$app->runWorkerRequest()` with
the default `startSession: false`. `MAX_REQUESTS=0` keeps a worker alive without a request limit;
the bounded default periodically recycles the process to contain leaks in application code.

### Rate Limiting Helper

`Cache::increment($key, $ttl)` uses `$ttl` when creating a missing or expired counter. Incrementing
an existing counter preserves its original expiry on both file and APCu backends. Use `set()` to
replace a value and its expiry explicitly.

`Cache::rateCheck($scope, $id, $max, $window)` uses stable, bounded striped locks to keep file-backend
updates atomic between concurrent requests. Internal `.pframe-cache-lock-*` files are deliberately
kept by `clear()`; deleting a lock path while another process holds it would break mutual exclusion.

`Cache::checkWithFailureLimit($key, $max, $ttl, $check)` counts failed checks (for example password
attempts) and runs `$check` under the key's file lock, so concurrent workers cannot exceed `$max`
checks. It requires a cache directory even when APCu stores the counter. It returns `0` when
`$check()` succeeds (the counter is left unchanged), the new failure count (`1`..`$max`) when it fails,
`$max + 1` for the first blocked attempt and `$max + 2` for later blocked attempts; blocked attempts
never call `$check`. A new counter expires after `$ttl` seconds and each failure renews it; put a time
window in `$key` for a fixed window. Keep `$check` short and do not touch the same key inside it.

Expired APCu entries are reclaimed by APCu. For the file backend, schedule bounded maintenance so
expired entries that are no longer read do not accumulate:

```php
$removed = $cache->pruneExpired(1000); // maximum removals in one run
```

### Periodic Tasks (Tick)

Register background tasks that run on a timer, optionally within a time window:

```php
$tick = new \PFrame\Tick('/tmp/tick', throttleSeconds: 15, prefix: 'worker-a');
$tick->task('cleanup')
    ->every(3600)
    ->run(fn () => cleanOldRecords());

$tick->task('report')
    ->every(86400)
    ->between('23:00', '02:00')
    ->retries(5)
    ->command('php /app/bin/daily-report.php');

$tick->dispatch(); // call from a cron or worker loop
```

Tasks are deduplicated via file locks and globally throttled (`throttleSeconds`, default `30`).
Time windows support crossing midnight (for example `23:00` → `02:00`).
Failed tasks are retried on subsequent dispatches until `retries()` is exhausted, then they wait a full interval again.

## Testing Traits

`src/PFrameTesting.php` provides PHPUnit traits for integration testing:

The testing helpers intentionally are not part of Composer runtime autoload because they depend on
PHPUnit. Copy `src/PFrameTesting.php` with the core (or use the file from the installed package) and
require it explicitly after PHPUnit's autoloader in `tests/bootstrap.php`:

```php
require dirname(__DIR__) . '/vendor/autoload.php';
require dirname(__DIR__) . '/lib/PFrameTesting.php';
```

| Trait | Purpose |
|-------|---------|
| `DatabaseTransactions` | Wraps each test in a transaction, rolls back all levels (including savepoints) on teardown |
| `RefreshDatabase` | Runs SQL migrations once per suite, wraps tests in transactions |
| `HttpTesting` | `get()`, `post()`, `postJson()`, `put()`, `patch()`, `delete()` with automatic CSRF injection |
| `ResponseAssertions` | `assertOk()`, `assertNotFound()`, `assertRedirectTo()`, `assertSee()`, `assertJsonContains()`, etc. |
| `DatabaseAssertions` | `assertDatabaseHas()`, `assertDatabaseMissing()`, `assertDatabaseCount()` |
| `FlashAssertions` | `assertFlash()`, `assertNoFlash()` |
| `SessionAssertions` | `assertAuthenticated()`, `assertGuest()`, `assertSessionHas()` |
| `ActingAs` | `actingAs($user)`, `actingAsGuest()` for auth simulation |

JSON requests (`postJson`) send CSRF via `X-Csrf-Token` header (matching production JSON API behavior), form requests via `csrf_token` POST field.

## Migration Compatibility

For F3-to-PFrame migration scenarios, the framework now includes:
- case-insensitive route matching with original parameter values preserved
- `Db::trans()`, `Db::count()`, `Db::log()`
- `Controller` view data bag (`set()` / `get()`) auto-merged in `render()`
- `SseResponse` for SSE endpoints
- `Response::sendAndExit()` for legacy flow compatibility

## Requirements

- PHP 8.4+
- `ext-mbstring`
- `ext-pdo` plus `pdo_mysql` or `pdo_sqlite` for the selected database
- APCu is optional; without it `Cache` uses its file backend

## Tests

```bash
composer install
./bin/test quick
```

Test standard v1 profiles:

```bash
./bin/test quick      # syntax + unit + integration
./bin/test full       # quick + contracts + consumer copies + phpstan
./bin/test ci         # full + coverage report, minimum 85% line coverage
./bin/test coverage   # coverage artifacts, minimum 85% line coverage
./bin/test mutation   # Infection against src/PFrame.php (requires PCOV or Xdebug)
./bin/test contracts  # governance/contracts suite
./bin/test e2e        # unsupported in framework repo (exit 2)
./bin/test ui         # unsupported in framework repo (exit 2)
```

Independent checks run in parallel and report in a fixed order. Unit and Integration
run the file backend and APCu-specific cases in separate PHP processes. The APCu
cases require the extension. Integration includes a loopback HTTP server on an
ephemeral port with a temporary SQLite database.

Composer commands (`test`, `test:quick`, `test:full`, `test:ci`, `test:coverage` wrap the runner;
`test:unit`, `test:integration`, `test:contracts` run the named PHPUnit suite directly):

```bash
composer test
composer test:unit
composer test:integration
composer test:contracts
composer test:quick
composer test:full
composer test:ci
composer test:coverage
composer test:mutation
composer phpstan
```

Coverage artifacts are generated in `build/coverage/` (`clover.xml`, `html/`). The `coverage` and
`ci` profiles fail if no coverage driver (`xdebug`, `pcov`, `phpdbg`) is available or line coverage
falls below 85%.

Mutation testing uses the isolated, pinned Infection 0.35.2 + PHPUnit 13.2.4 toolchain so it does
not add runtime dependencies to the framework package. The isolated PHPUnit binary is intentional:
the project binary preloads `vendor/autoload.php`, whose `autoload.files` entry loads `src/PFrame.php`
before Infection can install its mutant interceptor.

```bash
composer install --working-dir=tools/infection --no-interaction --no-progress --prefer-dist
./bin/test mutation
```

The configured source scope is all production code in `src/`, excluding `src/PFrameTesting.php`
because that file is the PHPUnit-dependent testing harness. Reports are written to the ignored
`build/infection/` directory. The command fails explicitly when Infection or a PCOV/Xdebug coverage
driver is unavailable; it deliberately has no mutation-score gate.

The mutation-only PHPUnit wrapper requires POSIX and gives each test process its own process
group, so a mutated Tick timeout cannot terminate Infection. It preserves PHP coverage options.
The runner defaults to one worker (override with `--threads=2`), a 1 GiB PHP memory limit
and Infection's `--only-covering-test-cases`:
the initial suite still measures all coverage, then each mutant runs its covering test cases.
Reports contain text diffs and summary JSON. Full-source JSON is deliberately disabled: it
duplicates the entire single-file framework per mutant and can exhaust memory while rendering.
`--with-uncovered` includes untested source lines in the report instead of hiding them from MSI.

## License

MIT
