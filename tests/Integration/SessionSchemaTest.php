<?php
declare(strict_types=1);

namespace PFrame\Tests\Integration;

use PFrame\Db;
use PFrame\Session;
use PHPUnit\Framework\TestCase;

class SessionSchemaTest extends TestCase {
    public function testDistributedSqliteSchemaSupportsSessionLifecycle(): void {
        $pdo = new \PDO('sqlite::memory:');
        $pdo->setAttribute(\PDO::ATTR_ERRMODE, \PDO::ERRMODE_EXCEPTION);
        $pdo->exec($this->schema('sessions.sqlite.sql'));

        $columns = $pdo->query("PRAGMA table_info('sessions')")->fetchAll(\PDO::FETCH_COLUMN, 1);
        $indexes = $pdo->query("PRAGMA index_list('sessions')")->fetchAll(\PDO::FETCH_COLUMN, 1);
        $this->assertSame(['session_id', 'data', 'ip', 'agent', 'stamp'], $columns);
        $this->assertContains('idx_sessions_stamp', $indexes);

        $db = new Db(['dsn' => 'sqlite::memory:']);
        $db->pdo()->exec($this->schema('sessions.sqlite.sql'));
        $this->assertSessionLifecycle($db, advisory: true);
    }

    public function testDistributedMysqlSchemaSupportsAdvisorySessionLifecycle(): void {
        $dsn = getenv('PFRAME_MYSQL_DSN');
        if (!is_string($dsn) || $dsn === '') {
            if (getenv('PFRAME_REQUIRE_MYSQL') === '1') {
                $this->fail('PFRAME_MYSQL_DSN is required by this test environment.');
            }
            $this->markTestSkipped('MySQL contract requires PFRAME_MYSQL_DSN.');
        }
        if (getenv('PFRAME_REQUIRE_MYSQL') !== '1') {
            $this->markTestSkipped(
                'This contract drops and recreates the sessions table; set PFRAME_REQUIRE_MYSQL=1 only for a disposable test database.',
            );
        }

        $config = [
            'dsn' => $dsn,
            'user' => getenv('PFRAME_MYSQL_USER') ?: null,
            'pass' => getenv('PFRAME_MYSQL_PASS') ?: null,
            'log_queries' => true,
        ];
        $db = new Db($config);
        $pdo = $db->pdo();
        $pdo->exec('DROP TABLE IF EXISTS sessions');

        try {
            $pdo->exec($this->schema('sessions.sql'));
            $columns = $pdo->query('SHOW COLUMNS FROM sessions')->fetchAll(\PDO::FETCH_COLUMN);
            $indexes = $pdo->query('SHOW INDEX FROM sessions')->fetchAll(\PDO::FETCH_ASSOC);

            $this->assertSame(['session_id', 'data', 'ip', 'agent', 'stamp'], $columns);
            $this->assertContains('idx_stamp', array_column($indexes, 'Key_name'));
            $this->assertSessionLifecycle($db, advisory: true);
            $this->assertMysqlUnchangedFreshSessionDoesNotWrite($db);
        } finally {
            $pdo->exec('DROP TABLE IF EXISTS sessions');
        }
    }

    private function assertSessionLifecycle(Db $db, bool $advisory): void {
        $id = 'schema-contract-' . bin2hex(random_bytes(8));
        $writer = new Session($db, advisory: $advisory, lockTimeout: 1);
        $writer->open('', '');
        $this->assertSame('', $writer->read($id));
        $this->assertTrue($writer->write($id, 'payload'));

        $reader = new Session($db, advisory: $advisory, lockTimeout: 1);
        $reader->open('', '');
        $this->assertSame('payload', $reader->read($id));
        $this->assertTrue($reader->close());

        $db->exec('UPDATE sessions SET stamp = 1 WHERE session_id = ?', [$id]);
        $collector = new Session($db, advisory: false);
        $this->assertSame(1, $collector->gc(0));
        $this->assertNull($db->var('SELECT data FROM sessions WHERE session_id = ?', [$id]));

        $this->assertRevokedSessionIsNotRestored($db, $advisory);
        $this->assertStampRefreshWithoutReadHitKeepsActiveRow($db, $advisory);
    }

    private function assertStampRefreshWithoutReadHitKeepsActiveRow(Db $db, bool $advisory): void {
        $server = $_SERVER;
        $_SERVER['REMOTE_ADDR'] = '203.0.113.9';
        $_SERVER['HTTP_USER_AGENT'] = 'other-agent';
        $kept = ['data' => 'user_id|i:42;', 'ip' => '10.0.0.1', 'agent' => 'agent', 'fresh' => 1];
        $written = ['data' => 'other', 'ip' => '203.0.113.9', 'agent' => 'other-agent', 'fresh' => 1];
        // [stamp wiersza albo null (brak wiersza), czy inne żądanie odświeża wiersz po read(), oczekiwany wiersz]
        $cases = [
            'aktywny wiersz bez read()' => [time() - 600, false, $kept],
            'wiersz odświeżony po read() przeterminowanego' => [1, true, $kept],
            'wiersz nadal przeterminowany' => [1, false, $written],
            'nowe ID' => [null, false, $written],
        ];

        try {
            foreach ($cases as $case => [$stamp, $refreshedAfterRead, $expected]) {
                $id = 'schema-refresh-' . bin2hex(random_bytes(8));
                if ($stamp !== null) {
                    $db->exec(
                        'INSERT INTO sessions (session_id, data, ip, agent, stamp) VALUES (?, ?, ?, ?, ?)',
                        [$id, 'user_id|i:42;', '10.0.0.1', 'agent', $stamp],
                    );
                }
                $session = new Session($db, advisory: $advisory, lockTimeout: 1);
                $session->open('', '');
                if ($refreshedAfterRead) {
                    $this->assertSame('', $session->read($id), $case);
                    $db->exec('UPDATE sessions SET stamp = ? WHERE session_id = ?', [time() - 600, $id]);
                }

                $this->assertTrue($session->updateTimestamp($id, 'other'), $case);
                $this->assertTrue($session->close());
                $this->assertSame(
                    $expected,
                    $db->row('SELECT data, ip, agent, stamp >= ? AS fresh FROM sessions WHERE session_id = ?', [time() - 1, $id]),
                    $case,
                );
            }
        } finally {
            $_SERVER = $server;
        }
    }

    private function assertRevokedSessionIsNotRestored(Db $db, bool $advisory): void {
        foreach (['write' => 'changed', 'updateTimestamp' => 'payload'] as $method => $data) {
            $id = 'schema-revoked-' . bin2hex(random_bytes(8));
            $session = new Session($db, advisory: $advisory, lockTimeout: 1);
            $session->open('', '');
            $this->assertSame('', $session->read($id));
            $this->assertTrue($session->write($id, 'payload'));
            $db->exec('UPDATE sessions SET stamp = ? WHERE session_id = ?', [time() - 600, $id]);

            $session->open('', '');
            $this->assertSame('payload', $session->read($id));
            $db->exec('DELETE FROM sessions WHERE session_id = ?', [$id]);
            $this->assertTrue($session->{$method}($id, $data), $method);
            $this->assertTrue($session->close());
            $this->assertNull($db->var('SELECT 1 FROM sessions WHERE session_id = ?', [$id]), $method);
        }
    }

    private function assertMysqlUnchangedFreshSessionDoesNotWrite(Db $db): void {
        $id = 'schema-lazy-' . bin2hex(random_bytes(8));
        $session = new Session($db, advisory: true, lockTimeout: 1);
        $session->open('', '');
        $this->assertSame('', $session->read($id));
        $this->assertTrue($session->write($id, 'payload'));

        $db->exec('UPDATE sessions SET stamp = ? WHERE session_id = ?', [time(), $id]);
        $db->resetRequestState();

        $this->assertSame('payload', $session->read($id));
        $this->assertTrue($session->write($id, 'payload'));

        $writes = array_filter(
            $db->queryLog(),
            static fn(array $entry): bool => preg_match('/^(INSERT|UPDATE|DELETE|REPLACE)\b/', $entry['sql']) === 1,
        );
        $this->assertSame([], array_values($writes));

        $db->exec('UPDATE sessions SET stamp = ? WHERE session_id = ?', [time() - 600, $id]);
        $this->assertSame('payload', $session->read($id));
        $this->assertTrue($session->write($id, 'payload'));
        $this->assertGreaterThanOrEqual(time() - 1, (int) $db->var('SELECT stamp FROM sessions WHERE session_id = ?', [$id]));
    }

    private function schema(string $filename): string {
        $path = dirname(__DIR__, 2) . '/db/' . $filename;
        $schema = file_get_contents($path);
        $this->assertNotFalse($schema, 'Cannot read distributed schema: ' . $path);
        return (string) $schema;
    }
}
