<?php
declare(strict_types=1);

namespace PFrame\Tests\Unit;

use PFrame\Db;
use PFrame\Session;
use PFrame\SessionLockException;
use PHPUnit\Framework\TestCase;

class SessionTest extends TestCase {
    private Db $db;
    private array $serverSnapshot;

    protected function setUp(): void {
        $this->serverSnapshot = $_SERVER;
        $_SERVER = [];
        $this->db = new Db(['dsn' => 'sqlite::memory:']);
        $this->db->exec('CREATE TABLE sessions (
            session_id TEXT PRIMARY KEY,
            data TEXT NOT NULL DEFAULT "",
            ip TEXT NOT NULL DEFAULT "",
            agent TEXT NOT NULL DEFAULT "",
            stamp INTEGER NOT NULL DEFAULT 0
        )');
    }

    protected function tearDown(): void {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }
        session_set_save_handler(new \SessionHandler(), true);
        $_SERVER = $this->serverSnapshot;
    }

    public function testWriteAndRead(): void {
        $session = new Session($this->db, advisory: false);
        $session->write('sid1', 'test_data');
        $this->assertSame('test_data', $session->read('sid1'));
    }

    public function testReadMissing(): void {
        $session = new Session($this->db, advisory: false);
        $this->assertSame('', $session->read('nonexistent'));
    }

    public function testDestroy(): void {
        $session = new Session($this->db, advisory: false);
        $session->write('sid1', 'data');
        $session->destroy('sid1');
        $this->assertSame('', $session->read('sid1'));
    }

    public function testGc(): void {
        $session = new Session($this->db, advisory: false);
        $this->db->exec(
            'INSERT INTO sessions (session_id, data, stamp) VALUES (?, ?, ?)',
            ['old', 'data', time() - 7200],
        );
        $session->write('new', 'data');

        $cleaned = $session->gc(3600);
        $this->assertSame(1, $cleaned);
        $this->assertSame('data', $session->read('new'));
    }

    public function testAdvisoryModeOnSqliteStillWorks(): void {
        $session = new Session($this->db, advisory: true);
        $session->open('', 'PHPSESSID');
        $session->write('sid1', 'x');
        $this->assertSame('x', $session->read('sid1'));
        $this->assertTrue($session->close());
    }

    public function testRegisterAndGcReturnType(): void {
        $session = new Session($this->db, advisory: false);
        $session->register();
        $this->assertTrue(session_get_cookie_params()['secure']);
        $this->assertIsInt($session->gc(0));
    }

    public function testRegisterAllowsOverridingSecureCookieFlag(): void {
        $session = new Session($this->db, advisory: false);
        $session->register(['secure' => false]);
        $this->assertFalse(session_get_cookie_params()['secure']);
    }

    public function testRegisterNormalizesNullableCookiePathAndDomain(): void {
        $session = new Session($this->db, advisory: false);
        $session->register(['secure' => false]);
        $defaultCookieParams = session_get_cookie_params();
        $this->assertSame('/', $defaultCookieParams['path']);
        $this->assertSame('', $defaultCookieParams['domain']);

        $session->register([
            'path' => null,
            'domain' => null,
            'secure' => false,
        ]);

        $cookieParams = session_get_cookie_params();
        $this->assertSame('', $cookieParams['path']);
        $this->assertSame('', $cookieParams['domain']);
    }

    public function testRegisterLifetimeZeroPreservesGcMaxlifetime(): void {
        $previous = ini_get('session.gc_maxlifetime');
        ini_set('session.gc_maxlifetime', '4321');

        try {
            $session = new Session($this->db, advisory: false);
            $session->register(['lifetime' => 0, 'secure' => false]);

            $this->assertSame('4321', ini_get('session.gc_maxlifetime'));
            $this->assertSame(0, session_get_cookie_params()['lifetime']);

            $session->register(['lifetime' => 1234, 'secure' => false]);
            $this->assertSame('1234', ini_get('session.gc_maxlifetime'));
            $this->assertSame(1234, session_get_cookie_params()['lifetime']);
        } finally {
            if (is_string($previous)) {
                ini_set('session.gc_maxlifetime', $previous);
            }
        }
    }

    public function testStrictModeRejectsUnknownSuppliedSessionId(): void {
        $unknownId = str_repeat('A', 64);
        $session = new Session($this->db, advisory: false);
        $session->register(['secure' => false]);
        session_id($unknownId);

        $this->assertTrue(session_start());
        $this->assertNotSame($unknownId, session_id());
    }

    public function testValidateIdAcceptsOnlyPersistedSession(): void {
        $session = new Session($this->db, advisory: false);
        $session->write('known-session', 'payload');

        $this->assertTrue($session->validateId('known-session'));
        $this->assertFalse($session->validateId('unknown-session'));
    }

    public function testReadAndValidateIdRejectExpiredRowsWithoutGc(): void {
        $previous = ini_get('session.gc_maxlifetime');
        ini_set('session.gc_maxlifetime', '60');
        $now = time();
        $this->db->exec(
            'INSERT INTO sessions (session_id, data, stamp) VALUES (?, ?, ?), (?, ?, ?)',
            ['expired-session', 'expired', 1, 'fresh-session', 'fresh', $now],
        );

        try {
            $session = new Session($this->db, advisory: false);

            $this->assertSame('', $session->read('expired-session'));
            $this->assertSame('expired', $this->db->var(
                'SELECT data FROM sessions WHERE session_id = ?',
                ['expired-session'],
            ));
            $this->assertFalse($session->validateId('expired-session'));
            $this->assertSame('fresh', $session->read('fresh-session'));
            $this->assertTrue($session->validateId('fresh-session'));
        } finally {
            if (is_string($previous)) {
                ini_set('session.gc_maxlifetime', $previous);
            }
        }
    }

    public function testWriteUsesMysqlUpsertQueryWhenDriverIsMysql(): void {
        $db = $this->getMockBuilder(Db::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['driver', 'exec'])
            ->getMock();
        $db->method('driver')->willReturn('mysql');
        $db->expects($this->once())
            ->method('exec')
            ->with(
                $this->stringContains('ON DUPLICATE KEY UPDATE'),
                $this->callback(static function (array $params): bool {
                    return $params[0] === 'sid_mysql' && $params[1] === 'payload';
                }),
            )
            ->willReturn(1);

        $session = new Session($db, advisory: false);
        $this->assertTrue($session->write('sid_mysql', 'payload'));
    }

    public function testWriteSkipsFullInsertWhenDataUnchanged(): void {
        $db = new Db(['dsn' => 'sqlite::memory:', 'log_queries' => true]);
        $db->pdo()->exec('CREATE TABLE sessions (session_id TEXT PRIMARY KEY, data TEXT, ip TEXT, agent TEXT, stamp INTEGER)');

        $session = new Session($db, advisory: false);
        $session->open('', '');
        $session->read('test-lazy');
        $session->write('test-lazy', 'data|s:5:"hello";');

        $db->exec('UPDATE sessions SET stamp = ? WHERE session_id = ?', [time() - 600, 'test-lazy']);
        $db->resetRequestState();
        $session->read('test-lazy');
        $session->write('test-lazy', 'data|s:5:"hello";');

        $log = $db->queryLog();
        $lastQuery = end($log);
        $this->assertIsArray($lastQuery);
        $this->assertStringContainsString('UPDATE', $lastQuery['sql'], 'Unchanged data should only UPDATE stamp');
    }

    public function testUnchangedSessionWithFreshStampIssuesNoWrite(): void {
        $db = new Db(['dsn' => 'sqlite::memory:', 'log_queries' => true]);
        $db->pdo()->exec('CREATE TABLE sessions (session_id TEXT PRIMARY KEY, data TEXT, ip TEXT, agent TEXT, stamp INTEGER)');
        $session = new Session($db, advisory: false);
        $session->open('', '');
        $session->read('fresh');
        $session->write('fresh', 'payload');
        $db->exec('UPDATE sessions SET stamp = ? WHERE session_id = ?', [time() - 5, 'fresh']);
        $stamp = $db->var('SELECT stamp FROM sessions WHERE session_id = ?', ['fresh']);

        foreach (['write', 'updateTimestamp'] as $method) {
            $session->open('', '');
            $db->resetRequestState();
            $this->assertSame('payload', $session->read('fresh'));
            $this->assertTrue($session->{$method}('fresh', 'payload'));
            $this->assertSame(
                ['SELECT data, stamp FROM sessions WHERE session_id = ? AND stamp >= ?'],
                array_map(
                    static fn(array $entry): string => (string) preg_replace('/\'[^\']*\'|\d+$/', '?', $entry['sql']),
                    $db->queryLog(),
                ),
                $method,
            );
        }
        $this->assertSame($stamp, $db->var('SELECT stamp FROM sessions WHERE session_id = ?', ['fresh']));
    }

    public function testStampRefreshIntervalShrinksWithShortLifetime(): void {
        $previous = ini_get('session.gc_maxlifetime');
        ini_set('session.gc_maxlifetime', '100');
        try {
            $session = new Session($this->db, advisory: false);
            $session->write('short', 'payload');
            $this->db->exec('UPDATE sessions SET stamp = ? WHERE session_id = ?', [time() - 10, 'short']);
            $session->open('', '');
            $session->read('short');
            $this->assertTrue($session->write('short', 'payload'));

            $this->assertGreaterThanOrEqual(
                time() - 1,
                (int) $this->db->var('SELECT stamp FROM sessions WHERE session_id = ?', ['short']),
            );
        } finally {
            if (is_string($previous)) {
                ini_set('session.gc_maxlifetime', $previous);
            }
        }
    }

    public function testFreshStampOfOneSessionDoesNotSkipWriteOfAnother(): void {
        $session = new Session($this->db, advisory: false);
        $session->write('first', 'payload');
        $session->open('', '');
        $this->assertSame('payload', $session->read('first'));

        $this->assertTrue($session->write('second', 'payload'));
        $this->assertSame('payload', $this->db->var('SELECT data FROM sessions WHERE session_id = ?', ['second']));
    }

    public function testWriteRefreshesStampWhenDataUnchanged(): void {
        $db = new Db(['dsn' => 'sqlite::memory:', 'log_queries' => true]);
        $db->pdo()->exec('CREATE TABLE sessions (session_id TEXT PRIMARY KEY, data TEXT, ip TEXT, agent TEXT, stamp INTEGER)');

        $session = new Session($db, advisory: false);
        $session->open('', '');
        $session->read('test-stamp');
        $session->write('test-stamp', 'data|s:5:"hello";');

        $db->exec('UPDATE sessions SET stamp = ? WHERE session_id = ?', [1000, 'test-stamp']);

        $db->resetRequestState();
        $session->read('test-stamp');
        $session->write('test-stamp', 'data|s:5:"hello";');

        $row = $db->row('SELECT stamp FROM sessions WHERE session_id = ?', ['test-stamp']);
        $this->assertNotNull($row);
        $this->assertGreaterThan(1000, (int) $row['stamp'], 'Stamp should be refreshed even when data unchanged');
    }

    public function testMysqlZeroUpdateDoesNotPersistWhenSessionRowExists(): void {
        $db = $this->getMockBuilder(Db::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['driver', 'exec', 'var', 'row'])
            ->getMock();
        $db->method('driver')->willReturn('mysql');
        $db->expects($this->once())
            ->method('exec')
            ->with(
                'UPDATE sessions SET stamp = ? WHERE session_id = ?',
                $this->callback(static fn(array $params): bool => $params[1] === 'same-second'),
            )
            ->willReturn(0);
        $db->expects($this->once())
            ->method('row')
            ->with('SELECT data, stamp FROM sessions WHERE session_id = ? AND stamp >= ?', $this->anything())
            ->willReturn(['data' => 'payload', 'stamp' => time() - 600]);
        $db->method('var')->willReturnCallback(
            static fn(string $sql): mixed => $sql === 'SELECT 1 FROM sessions WHERE session_id = ?' ? 1 : null,
        );

        $session = new Session($db, advisory: false);
        $session->open('', '');
        $this->assertSame('payload', $session->read('same-second'));
        $this->assertTrue($session->write('same-second', 'payload'));
    }

    public function testChangedWriteDoesNotRestoreRowRevokedAfterRead(): void {
        $session = new Session($this->db, advisory: false);
        $session->write('revoked', 'user_id|i:42;');
        $session->open('', '');
        $this->assertSame('user_id|i:42;', $session->read('revoked'));
        $this->db->exec('DELETE FROM sessions WHERE session_id = ?', ['revoked']);

        $this->assertTrue($session->write('revoked', 'user_id|i:42;seen|b:1;'));
        $this->assertTrue($session->write('revoked', 'user_id|i:42;seen|b:2;'));
        $this->assertNull($this->db->var('SELECT 1 FROM sessions WHERE session_id = ?', ['revoked']));
    }

    public function testUnchangedWriteAndUpdateTimestampDoNotRestoreRowRevokedAfterRead(): void {
        foreach (['write', 'updateTimestamp'] as $method) {
            $session = new Session($this->db, advisory: false);
            $session->write('revoked', 'payload');
            // Stary stamp (w granicach czasu życia) omija próg odświeżania, więc zapis sięga do bazy.
            $this->db->exec('UPDATE sessions SET stamp = ? WHERE session_id = ?', [time() - 600, 'revoked']);
            $session->open('', '');
            $this->assertSame('payload', $session->read('revoked'), $method);
            $this->db->exec('DELETE FROM sessions WHERE session_id = ?', ['revoked']);

            $this->assertTrue($session->{$method}('revoked', 'payload'), $method);
            $this->assertTrue($session->{$method}('revoked', 'payload'), $method);
            $this->assertNull($this->db->var('SELECT 1 FROM sessions WHERE session_id = ?', ['revoked']), $method);
        }
    }

    public function testNewSessionRowIsCreatedEvenWithEmptyOrUnchangedData(): void {
        $previous = ini_get('session.gc_maxlifetime');
        ini_set('session.gc_maxlifetime', '60');
        $this->db->exec('INSERT INTO sessions (session_id, data, stamp) VALUES (?, ?, ?)', ['expired', 'old', 1]);

        try {
            foreach (['write', 'updateTimestamp'] as $method) {
                $session = new Session($this->db, advisory: false);
                $session->open('', '');
                $this->assertSame('', $session->read('new-' . $method));
                $this->assertTrue($session->{$method}('new-' . $method, ''));
                $this->assertSame('', $this->db->var('SELECT data FROM sessions WHERE session_id = ?', ['new-' . $method]));
            }

            $session = new Session($this->db, advisory: false);
            $session->open('', '');
            $this->assertSame('', $session->read('expired'));
            $this->assertTrue($session->write('expired', ''));
            $this->assertSame(
                ['data' => '', 'fresh' => 1],
                $this->db->row('SELECT data, stamp >= ? AS fresh FROM sessions WHERE session_id = ?', [time() - 1, 'expired']),
            );
        } finally {
            if (is_string($previous)) {
                ini_set('session.gc_maxlifetime', $previous);
            }
        }
    }

    public function testStampRefreshWithoutReadHitKeepsActiveRowDataAndMetadata(): void {
        $_SERVER['REMOTE_ADDR'] = '203.0.113.9';
        $_SERVER['HTTP_USER_AGENT'] = 'other-agent';
        // [metoda, czy read() widzi wiersz jeszcze przeterminowany, dane przekazane do zapisu]
        $cases = [
            'updateTimestamp bez read()' => ['updateTimestamp', false, 'other'],
            'write po read() przeterminowanego wiersza' => ['write', true, ''],
            'updateTimestamp po read() przeterminowanego wiersza' => ['updateTimestamp', true, ''],
        ];

        foreach ($cases as $case => [$method, $readExpired, $data]) {
            $this->db->exec(
                'INSERT OR REPLACE INTO sessions (session_id, data, ip, agent, stamp) VALUES (?, ?, ?, ?, ?)',
                ['live', 'user_id|i:42;', '10.0.0.1', 'agent', $readExpired ? 1 : time() - 600],
            );
            $session = new Session($this->db, advisory: false);
            $session->open('', '');
            if ($readExpired) {
                $this->assertSame('', $session->read('live'), $case);
                // Inne żądanie odświeża wiersz między read() a zapisem; bez blokad nic go nie wstrzymuje.
                $this->db->exec('UPDATE sessions SET stamp = ? WHERE session_id = ?', [time() - 600, 'live']);
            }

            $this->assertTrue($session->{$method}('live', $data), $case);
            $this->assertSame(
                ['data' => 'user_id|i:42;', 'ip' => '10.0.0.1', 'agent' => 'agent', 'fresh' => 1],
                $this->db->row('SELECT data, ip, agent, stamp >= ? AS fresh FROM sessions WHERE session_id = ?', [time() - 1, 'live']),
                $case,
            );
        }
    }

    public function testStampRefreshWithoutReadReplacesExpiredRowAndCreatesNewOne(): void {
        $_SERVER['REMOTE_ADDR'] = '203.0.113.9';
        $_SERVER['HTTP_USER_AGENT'] = 'other-agent';
        $this->db->exec(
            'INSERT INTO sessions (session_id, data, ip, agent, stamp) VALUES (?, ?, ?, ?, ?)',
            ['expired', 'user_id|i:42;', '10.0.0.1', 'agent', 1],
        );

        foreach (['expired', 'brand-new'] as $id) {
            $session = new Session($this->db, advisory: false);
            $session->open('', '');
            $this->assertTrue($session->updateTimestamp($id, 'other'), $id);
            $this->assertSame(
                ['data' => 'other', 'ip' => '203.0.113.9', 'agent' => 'other-agent', 'fresh' => 1],
                $this->db->row('SELECT data, ip, agent, stamp >= ? AS fresh FROM sessions WHERE session_id = ?', [time() - 1, $id]),
                $id,
            );
        }
    }

    public function testMysqlStampRefreshWithoutReadHitChecksRowFreshnessInTheUpsert(): void {
        $db = $this->getMockBuilder(Db::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['driver', 'exec'])
            ->getMock();
        $db->method('driver')->willReturn('mysql');
        $cutoff = time() - (int) ini_get('session.gc_maxlifetime');
        $db->expects($this->once())
            ->method('exec')
            ->with(
                // stamp na końcu: MySQL przypisuje od lewej, a warunki pozostałych kolumn czytają stary stamp.
                'INSERT INTO sessions (session_id, data, ip, agent, stamp) VALUES (?, ?, ?, ?, ?) '
                . 'ON DUPLICATE KEY UPDATE data = IF(stamp < ?, VALUES(data), data), ip = IF(stamp < ?, VALUES(ip), ip), '
                . 'agent = IF(stamp < ?, VALUES(agent), agent), stamp = VALUES(stamp)',
                $this->callback(static fn(array $params): bool => array_slice($params, 0, 2) === ['sid', 'payload']
                    && count($params) === 8
                    && abs($params[5] - $cutoff) <= 1
                    && $params[5] === $params[6]
                    && $params[6] === $params[7]),
            )
            ->willReturn(0);

        $session = new Session($db, advisory: false);
        $session->open('', '');
        $this->assertTrue($session->updateTimestamp('sid', 'payload'));
    }

    public function testDestroyThenReadOfNewIdCreatesNewRow(): void {
        $session = new Session($this->db, advisory: false);
        $session->write('old-id', 'user_id|i:42;');
        $session->open('', '');
        $this->assertSame('user_id|i:42;', $session->read('old-id'));

        $this->assertTrue($session->destroy('old-id'));
        $this->assertSame('', $session->read('new-id'));
        $this->assertTrue($session->write('new-id', 'user_id|i:42;'));

        $this->assertSame(
            ['new-id' => 'user_id|i:42;'],
            array_column($this->db->results('SELECT session_id, data FROM sessions'), 'data', 'session_id'),
        );
    }

    public function testChangedWriteOfExistingSessionUpdatesRow(): void {
        $db = new Db(['dsn' => 'sqlite::memory:', 'log_queries' => true]);
        $db->pdo()->exec('CREATE TABLE sessions (session_id TEXT PRIMARY KEY, data TEXT, ip TEXT, agent TEXT, stamp INTEGER)');

        $session = new Session($db, advisory: false);
        $session->open('', '');
        $session->read('test-change');
        $session->write('test-change', 'data|s:5:"hello";');

        $db->resetRequestState();
        $session->read('test-change');
        $session->write('test-change', 'data|s:7:"changed";');

        $log = $db->queryLog();
        $lastQuery = end($log);
        $this->assertIsArray($lastQuery);
        $this->assertStringStartsWith('UPDATE sessions SET data = ', $lastQuery['sql'], 'Changed data of an existing session should UPDATE the row');
        $this->assertSame('data|s:7:"changed";', $db->var('SELECT data FROM sessions WHERE session_id = ?', ['test-change']));
    }

    public function testMysqlZeroRowChangedWriteNeverInserts(): void {
        foreach (['present' => 1, 'revoked' => null] as $label => $exists) {
            $db = $this->getMockBuilder(Db::class)
                ->disableOriginalConstructor()
                ->onlyMethods(['driver', 'exec', 'var', 'row'])
                ->getMock();
            $db->method('driver')->willReturn('mysql');
            $db->expects($this->once())
                ->method('exec')
                ->with(
                    'UPDATE sessions SET data = ?, ip = ?, agent = ?, stamp = ? WHERE session_id = ?',
                    $this->callback(static fn(array $params): bool => $params[0] === 'changed' && $params[4] === 'sid'),
                )
                ->willReturn(0);
            $db->method('row')->willReturn(['data' => 'orig', 'stamp' => time()]);
            $db->method('var')->willReturnCallback(
                static fn(string $sql): mixed => $sql === 'SELECT 1 FROM sessions WHERE session_id = ?' ? $exists : null,
            );

            $session = new Session($db, advisory: false);
            $session->open('', '');
            $this->assertSame('orig', $session->read('sid'), $label);
            $this->assertTrue($session->write('sid', 'changed'), $label);
        }
    }

    public function testAdvisoryMysqlLockUsesDefaultAndConfiguredTimeout(): void {
        $pdo = new \PDO('sqlite::memory:');
        $queries = [];
        $db = $this->createStub(Db::class);
        $db->method('driver')->willReturn('mysql');
        $db->method('pdo')->willReturn($pdo);
        $db->method('var')->willReturnCallback(
            static function (string $sql, mixed $params = null) use (&$queries): mixed {
                $queries[] = [$sql, $params];

                if (str_starts_with($sql, 'SELECT GET_LOCK')) {
                    return 1;
                }
                if (str_starts_with($sql, 'SELECT RELEASE_LOCK')) {
                    return 1;
                }

                return null;
            }
        );
        $db->method('row')->willReturn(['data' => 'payload', 'stamp' => time()]);

        $sessions = [
            5 => new Session($db, advisory: true),
            7 => new Session($db, advisory: true, lockTimeout: 7),
        ];
        foreach ($sessions as $timeout => $session) {
            $queries = [];
            $session->open('', '');
            $this->assertSame('payload', $session->read('sid-lock'));
            $this->assertTrue($session->close());

            $this->assertSame(['SELECT GET_LOCK(?, ?)', ['sess_' . substr(hash('sha256', 'sid-lock'), 0, 32), $timeout]], $queries[0] ?? null);
        }
    }

    public function testAdvisoryMysqlLockTimeoutFailsClosed(): void {
        $pdo = new \PDO('sqlite::memory:');
        $calls = [];
        $db = $this->getMockBuilder(Db::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['driver', 'pdo', 'var', 'row', 'exec'])
            ->getMock();
        $db->method('driver')->willReturn('mysql');
        $db->method('pdo')->willReturn($pdo);
        $db->method('var')->willReturnCallback(
            static function (string $sql, mixed $params = null) use (&$calls): mixed {
                $calls[] = $sql;
                if (str_starts_with($sql, 'SELECT GET_LOCK')) {
                    return 0; // timeout
                }
                return null;
            }
        );
        $db->method('row')->willReturn(['data' => 'existing-data', 'stamp' => time()]);
        $db->expects($this->never())->method('exec');

        $session = new Session($db, advisory: true, lockTimeout: 1);
        $session->open('', '');

        try {
            $session->read('sid-timeout');
            $this->fail('Lock timeout must throw SessionLockException');
        } catch (SessionLockException $e) {
            $this->assertSame(503, $e->statusCode);
            $this->assertSame(['Retry-After' => '3'], $e->headers);
        }
        $this->assertFalse($session->write('sid-timeout', 'new-data'));

        // close completes cleanly
        $this->assertTrue($session->close());

        // RELEASE_LOCK never called (lock was never acquired)
        $releaseCalls = array_filter($calls, fn(string $s) => str_starts_with($s, 'SELECT RELEASE_LOCK'));
        $this->assertEmpty($releaseCalls, 'RELEASE_LOCK must not be called when lock was never acquired');
    }

    public function testAdvisoryLockDoesNotRollbackActiveTransaction(): void {
        $pdo = new \PDO('sqlite::memory:');
        $this->assertTrue($pdo->beginTransaction());

        $db = $this->createStub(Db::class);
        $db->method('driver')->willReturn('mysql');
        $db->method('pdo')->willReturn($pdo);
        $db->method('var')->willReturnCallback(
            static function (string $sql): mixed {
                if (str_starts_with($sql, 'SELECT GET_LOCK')) {
                    return 1;
                }
                if (str_starts_with($sql, 'SELECT RELEASE_LOCK')) {
                    return 1;
                }

                return null;
            }
        );
        $db->method('row')->willReturn(['data' => 'payload', 'stamp' => time()]);

        $session = new Session($db, advisory: true, lockTimeout: 5);
        $session->open('', '');
        $this->assertSame('payload', $session->read('sid-active-tx'));
        $this->assertTrue($pdo->inTransaction(), 'Session lock acquisition must not rollback an active transaction');
        $this->assertTrue($session->close());
        $this->assertTrue($pdo->rollBack());
    }

    public function testRegenerateReturnsBoolean(): void {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }

        $session = new Session($this->db, advisory: false);
        $session->register(['secure' => false]);
        session_id(bin2hex(random_bytes(8)));
        session_start();

        $this->assertIsBool($session->regenerate(false));

        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }
    }

    public function testPullIntendedUrlReturnsStoredUrlAndClearsIt(): void {
        $_SESSION[Session::INTENDED_URL_KEY] = '/admin/dashboard?page=2';

        $url = Session::pullIntendedUrl('/');

        $this->assertSame('/admin/dashboard?page=2', $url);
        $this->assertArrayNotHasKey(Session::INTENDED_URL_KEY, $_SESSION);
    }

    public function testPullIntendedUrlReturnsDefaultWhenNoStoredUrl(): void {
        $url = Session::pullIntendedUrl('/home');

        $this->assertSame('/home', $url);
    }

    public function testPullIntendedUrlReturnsSlashByDefault(): void {
        $url = Session::pullIntendedUrl();

        $this->assertSame('/', $url);
    }

    public function testPullIntendedUrlRejectsExternalUrl(): void {
        $_SESSION[Session::INTENDED_URL_KEY] = 'https://evil.com/steal';

        $url = Session::pullIntendedUrl('/safe');

        $this->assertSame('/safe', $url);
        $this->assertArrayNotHasKey(Session::INTENDED_URL_KEY, $_SESSION);
    }

    public function testPullIntendedUrlRejectsProtocolRelativeUrl(): void {
        $_SESSION[Session::INTENDED_URL_KEY] = '//evil.com/steal';

        $url = Session::pullIntendedUrl('/safe');

        $this->assertSame('/safe', $url);
        $this->assertArrayNotHasKey(Session::INTENDED_URL_KEY, $_SESSION);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function unsafeIntendedUrlProvider(): array {
        return [
            'backslash host' => ['/\\evil.com'],
            'backslash in path' => ['/foo\\bar'],
            'crlf header injection' => ["/ok\r\nX-Bad: 1"],
            'nul byte' => ["/ok\0"],
            'delete char' => ["/ok\x7F"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('unsafeIntendedUrlProvider')]
    public function testPullIntendedUrlRejectsBackslashAndControlCharacters(string $stored): void {
        $_SESSION[Session::INTENDED_URL_KEY] = $stored;

        $url = Session::pullIntendedUrl('/safe');

        $this->assertSame('/safe', $url);
        $this->assertArrayNotHasKey(Session::INTENDED_URL_KEY, $_SESSION);
        $this->assertSame('/safe', \PFrame\Response::redirect($url)->headers['Location']);
    }

    public function testAdvisoryLockDbErrorFailsClosed(): void {
        $pdo = new \PDO('sqlite::memory:');
        $db = $this->getMockBuilder(Db::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['driver', 'pdo', 'var', 'row', 'exec'])
            ->getMock();
        $db->method('driver')->willReturn('mysql');
        $db->method('pdo')->willReturn($pdo);
        $db->method('var')->willReturnCallback(
            static function (string $sql): mixed {
                if (str_starts_with($sql, 'SELECT GET_LOCK')) {
                    throw new \PDOException('MySQL gone away');
                }
                return null;
            }
        );
        $db->method('row')->willReturn(['data' => 'data-after-error', 'stamp' => time()]);
        $db->expects($this->never())->method('exec');

        $session = new Session($db, advisory: true, lockTimeout: 1);
        $session->open('', '');
        $this->assertFalse($session->read('sid-error'));
        $this->assertFalse($session->write('sid-error', 'new'));
        $this->assertTrue($session->close());
    }

    public function testAdvisoryMysqlNormalFlowWritesAndReleasesLock(): void {
        $pdo = new \PDO('sqlite::memory:');
        $calls = [];
        $db = $this->getMockBuilder(Db::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['driver', 'pdo', 'var', 'row', 'exec'])
            ->getMock();
        $db->method('driver')->willReturn('mysql');
        $db->method('pdo')->willReturn($pdo);
        $db->method('var')->willReturnCallback(
            static function (string $sql, mixed $params = null) use (&$calls): mixed {
                $calls[] = $sql;
                if (str_starts_with($sql, 'SELECT GET_LOCK')) {
                    return 1;
                }
                if (str_starts_with($sql, 'SELECT RELEASE_LOCK')) {
                    return 1;
                }
                return null;
            }
        );
        $db->method('row')->willReturn(['data' => 'orig', 'stamp' => time()]);
        $db->expects($this->once())
            ->method('exec')
            ->with(
                'UPDATE sessions SET data = ?, ip = ?, agent = ?, stamp = ? WHERE session_id = ?',
                $this->anything(),
            )
            ->willReturn(1);

        $session = new Session($db, advisory: true, lockTimeout: 5);
        $session->open('', '');
        $this->assertSame('orig', $session->read('sid-ok'));
        $this->assertTrue($session->write('sid-ok', 'updated'));

        // close() calls releaseLock() again — must be safe (no-op since lockName already null)
        $this->assertTrue($session->close());

        $releaseCalls = array_filter($calls, fn(string $s) => str_starts_with($s, 'SELECT RELEASE_LOCK'));
        $this->assertCount(1, $releaseCalls, 'RELEASE_LOCK must be called exactly once (by write, not again by close)');
    }

    public function testDestroyFailsWhenAdvisoryLockCannotBeAcquired(): void {
        $pdo = new \PDO('sqlite::memory:');
        $db = $this->getMockBuilder(Db::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['driver', 'pdo', 'var', 'row', 'exec'])
            ->getMock();
        $db->method('driver')->willReturn('mysql');
        $db->method('pdo')->willReturn($pdo);
        $db->method('var')->willReturnCallback(
            static function (string $sql): mixed {
                if (str_starts_with($sql, 'SELECT GET_LOCK')) {
                    return 0; // timeout
                }
                return null;
            }
        );
        $db->method('row')->willReturn(['data' => 'active-session', 'stamp' => time()]);
        $db->expects($this->never())->method('exec');

        $session = new Session($db, advisory: true, lockTimeout: 1);
        $session->open('', '');
        try {
            $session->read('sid-destroy');
            $this->fail('Lock timeout must throw SessionLockException');
        } catch (SessionLockException) {
        }
        $this->assertFalse($session->destroy('sid-destroy'));
    }

    public function testSqliteAdvisoryModePreventsLostUpdateAcrossProcesses(): void {
        $dir = sys_get_temp_dir() . '/pframe_session_process_' . bin2hex(random_bytes(8));
        $lockDir = $dir . '/locks';
        mkdir($lockDir, 0700, true);
        $dbPath = $dir . '/sessions.sqlite';
        $db = new Db(['dsn' => 'sqlite:' . $dbPath]);
        $db->exec('CREATE TABLE sessions (
            session_id TEXT PRIMARY KEY,
            data TEXT NOT NULL DEFAULT "",
            ip TEXT NOT NULL DEFAULT "",
            agent TEXT NOT NULL DEFAULT "",
            stamp INTEGER NOT NULL DEFAULT 0
        )');

        $workerPath = $dir . '/worker.php';
        file_put_contents($workerPath, $this->sqliteSessionWorkerScript());
        $processes = [];

        try {
            $processes[] = $first = $this->startSessionWorker($workerPath, 'a', $dbPath, $lockDir, $dir);
            $this->waitForMarker($dir . '/a-read');

            $processes[] = $second = $this->startSessionWorker($workerPath, 'b', $dbPath, $lockDir, $dir);
            $outcome = $this->waitForEitherMarker($dir . '/b-blocked', $dir . '/b-read');
            touch($dir . '/allow-a');

            $this->waitForMarker($dir . '/a-done');
            $this->waitForMarker($dir . '/b-done');
            $this->assertSame(0, $this->finishSessionWorker($first));
            $this->assertSame(0, $this->finishSessionWorker($second));
            $processes = [];

            $this->assertSame('blocked', $outcome, 'Second process must not read stale session data while the first holds the lock');
            $this->assertSame('AB', $db->var('SELECT data FROM sessions WHERE session_id = ?', ['shared-sid']));
        } finally {
            foreach ($processes as $process) {
                foreach ($process['pipes'] as $pipe) {
                    if (is_resource($pipe)) {
                        fclose($pipe);
                    }
                }
                if (is_resource($process['process'])) {
                    proc_terminate($process['process'], 9);
                    proc_close($process['process']);
                }
            }
            foreach (glob($lockDir . '/*.lock') ?: [] as $file) {
                unlink($file);
            }
            foreach (glob($dir . '/*') ?: [] as $file) {
                if (is_file($file)) {
                    unlink($file);
                }
            }
            if (is_dir($lockDir)) {
                rmdir($lockDir);
            }
            if (is_dir($dir)) {
                rmdir($dir);
            }
        }
    }

    public function testSqliteFileLocksUseBoundedStriping(): void {
        $lockDir = sys_get_temp_dir() . '/pframe_session_stripes_' . bin2hex(random_bytes(8));
        $session = new Session($this->db, advisory: true, lockDir: $lockDir);
        $pathMethod = new \ReflectionMethod($session, 'fileLockPath');
        $paths = [];

        try {
            for ($i = 0; $i < 8192; $i++) {
                $path = (string) $pathMethod->invoke($session, 'sid-' . $i);
                $paths[basename($path)] = true;
            }

            $this->assertLessThanOrEqual(4096, count($paths));
            $invalid = array_filter(
                array_keys($paths),
                static fn(string $filename): bool => preg_match('/^[0-9a-f]{3}\.lock$/', $filename) !== 1,
            );
            $this->assertSame([], array_values($invalid));
        } finally {
            rmdir($lockDir);
        }
    }

    /** @return array{process: resource, pipes: array<int, resource>} */
    private function startSessionWorker(
        string $workerPath,
        string $role,
        string $dbPath,
        string $lockDir,
        string $stateDir,
    ): array {
        $pipes = [];
        $process = proc_open(
            [PHP_BINARY, $workerPath, $role, $dbPath, $lockDir, $stateDir],
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
        );
        $this->assertIsResource($process);

        return ['process' => $process, 'pipes' => $pipes];
    }

    /** @param array{process: resource, pipes: array<int, resource>} $worker */
    private function finishSessionWorker(array $worker): int {
        $output = stream_get_contents($worker['pipes'][1]) ?: '';
        $errors = stream_get_contents($worker['pipes'][2]) ?: '';
        fclose($worker['pipes'][1]);
        fclose($worker['pipes'][2]);
        $exitCode = proc_close($worker['process']);
        $this->assertSame('', $errors, $errors . $output);

        return $exitCode;
    }

    private function waitForMarker(string $path): void {
        $deadline = microtime(true) + 5;
        while (!is_file($path) && microtime(true) < $deadline) {
            usleep(10_000);
        }
        $this->assertFileExists($path, 'Timed out waiting for marker: ' . basename($path));
    }

    private function waitForEitherMarker(string $blockedPath, string $readPath): string {
        $deadline = microtime(true) + 5;
        while (!is_file($blockedPath) && !is_file($readPath) && microtime(true) < $deadline) {
            usleep(10_000);
        }
        $this->assertTrue(
            is_file($blockedPath) || is_file($readPath),
            'Timed out waiting for the second session worker',
        );

        return is_file($blockedPath) ? 'blocked' : 'read';
    }

    private function sqliteSessionWorkerScript(): string {
        $source = var_export(dirname(__DIR__, 2) . '/src/PFrame.php', true);

        return <<<PHP
<?php
declare(strict_types=1);

require {$source};

use PFrame\\Db;
use PFrame\\Session;
use PFrame\\SessionLockException;

[, \$role, \$dbPath, \$lockDir, \$stateDir] = \$argv;
ini_set('log_errors', '1');
ini_set('error_log', \$stateDir . '/worker-' . \$role . '.log');
\$db = new Db(['dsn' => 'sqlite:' . \$dbPath]);
\$session = new Session(\$db, advisory: true, lockTimeout: 0, lockDir: \$lockDir);

if (\$role === 'a') {
    \$data = \$session->read('shared-sid');
    if (!is_string(\$data)) {
        throw new RuntimeException('First worker could not read the session');
    }
    touch(\$stateDir . '/a-read');
    while (!is_file(\$stateDir . '/allow-a')) {
        usleep(10_000);
    }
    if (!\$session->write('shared-sid', \$data . 'A')) {
        throw new RuntimeException('First worker could not write the session');
    }
    touch(\$stateDir . '/a-done');
    exit(0);
}

try {
    \$data = \$session->read('shared-sid');
} catch (SessionLockException) {
    \$data = false;
}
if (\$data === false) {
    touch(\$stateDir . '/b-blocked');
    while (!is_file(\$stateDir . '/a-done')) {
        usleep(10_000);
    }
    \$data = \$session->read('shared-sid');
    if (!is_string(\$data)) {
        throw new RuntimeException('Second worker could not retry the session read');
    }
} else {
    touch(\$stateDir . '/b-read');
    while (!is_file(\$stateDir . '/a-done')) {
        usleep(10_000);
    }
}
if (!\$session->write('shared-sid', \$data . 'B')) {
    throw new RuntimeException('Second worker could not write the session');
}
touch(\$stateDir . '/b-done');
PHP;
    }
}
