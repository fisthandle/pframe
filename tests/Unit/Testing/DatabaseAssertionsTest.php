<?php
declare(strict_types=1);

namespace PFrame\Tests\Unit\Testing;

use PFrame\App;
use PFrame\Db;
use PFrame\Testing\DatabaseAssertions;
use PHPUnit\Framework\AssertionFailedError;
use PHPUnit\Framework\TestCase;

class DatabaseAssertionsTest extends TestCase {
    use DatabaseAssertions;

    protected function setUp(): void {
        parent::setUp();
        $app = new App();
        $db = new Db(['dsn' => 'sqlite::memory:']);
        $db->exec('CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT)');
        $db->exec('INSERT INTO users (name, email) VALUES (?, ?)', ['Joe', 'joe@x.com']);
        $db->exec('INSERT INTO users (name, email) VALUES (?, ?)', ['Ann', null]);
        $db->exec('CREATE TABLE `order` (`id` INTEGER PRIMARY KEY, `select` TEXT, `group` TEXT)');
        $db->exec('INSERT INTO `order` (`select`, `group`) VALUES (?, ?)', ['created', 'staff']);
        $app->setDb($db);
    }

    public function testAssertDatabaseHas(): void {
        $this->assertDatabaseHas('users', ['name' => 'Joe', 'email' => 'joe@x.com']);
    }

    public function testAssertDatabaseHasFails(): void {
        $this->expectException(AssertionFailedError::class);
        $this->assertDatabaseHas('users', ['name' => 'Nobody']);
    }

    public function testAssertDatabaseMissing(): void {
        $this->assertDatabaseMissing('users', ['name' => 'Nobody']);
    }

    public function testAssertDatabaseMissingFails(): void {
        $this->expectException(AssertionFailedError::class);
        $this->assertDatabaseMissing('users', ['name' => 'Joe']);
    }

    public function testAssertDatabaseCount(): void {
        $this->assertDatabaseCount('users', 2);
    }

    public function testAssertDatabaseCountFails(): void {
        $this->expectException(AssertionFailedError::class);
        $this->assertDatabaseCount('users', 99);
    }

    public function testAssertDatabaseCountWithConditions(): void {
        $this->assertDatabaseCount('users', 1, ['name' => 'Joe']);
    }

    public function testAssertDatabaseCountWithNullConditions(): void {
        $this->assertDatabaseCount('users', 1, ['email' => null]);
    }

    public function testAssertDatabaseCountWithConditionsFails(): void {
        $this->expectException(AssertionFailedError::class);
        $this->assertDatabaseCount('users', 2, ['email' => null]);
    }

    public function testAssertDatabaseHasWithNull(): void {
        $this->assertDatabaseHas('users', ['name' => 'Ann', 'email' => null]);
    }

    public function testAssertDatabaseMissingWithNull(): void {
        $this->assertDatabaseMissing('users', ['name' => 'Joe', 'email' => null]);
    }

    public function testAssertDatabaseHasWithEmptyConditions(): void {
        $this->assertDatabaseHas('users', []);
    }

    public function testAssertDatabaseHasSupportsReservedIdentifiers(): void {
        $this->assertDatabaseHas('order', ['select' => 'created', 'group' => 'staff']);
    }

    public function testAssertDatabaseCountSupportsReservedIdentifiers(): void {
        $this->assertDatabaseCount('order', 1, ['group' => 'staff']);
    }

    public function testInvalidTableIdentifierThrows(): void {
        $this->expectException(\InvalidArgumentException::class);
        $this->assertDatabaseHas('users; DROP TABLE users', ['name' => 'Joe']);
    }

    public function testInvalidColumnIdentifierThrows(): void {
        $this->expectException(\InvalidArgumentException::class);
        $this->assertDatabaseHas('users', ['name = ? OR 1=1' => 'Joe']);
    }

    public function testIdentifierWithTrailingNewlineThrows(): void {
        $this->expectException(\InvalidArgumentException::class);
        $this->assertDatabaseHas("users\n", ['name' => 'Joe']);
    }
}
