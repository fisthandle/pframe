<?php
declare(strict_types=1);

namespace PFrame\Tests\Contracts;

use PFrame\Events;
use PFrame\Performance;
use PHPUnit\Framework\TestCase;

/**
 * Sections of AGENTS.md that consumer repositories cite as the contract for
 * Events JSONL and perf traces (infra/scripts/perf-report.py) must match the code.
 */
class AgentsContractTest extends TestCase {
    private const ROOT = __DIR__ . '/../..';
    private const FIX = ' Update the AGENTS.md sentence together with the code; consumer repositories read it as the contract.';

    public function testEventsEnvelopeKeysMatchTheCode(): void {
        $line = $this->bullet('Dziennik zdarzeń', 'Koperta v');
        $this->assertSame(1, preg_match('/^Koperta v(\d+):/', $line, $version));
        $this->assertSame(Events::VERSION, (int) $version[1], 'Events::VERSION changed.' . self::FIX);

        $events = $this->classSource('Events');
        preg_match('/function envelope\(.*?\n        \}\n/s', $events, $envelope);
        preg_match_all("/'(\\w+)' =>/", $envelope[0] ?? '', $literal);
        preg_match_all("/\\\$line\\['(\\w+)'\\] =/", $events, $added);
        $code = array_values(array_unique(array_merge($literal[1], $added[1])));
        $documented = self::codeSpans(self::withoutParentheses($line));

        $this->assertSame([], array_values(array_diff($code, $documented)), 'Events writes envelope keys missing from "Koperta v1".' . self::FIX);
        $this->assertSame([], array_values(array_diff($documented, $code)), '"Koperta v1" lists keys Events no longer writes.' . self::FIX);
    }

    public function testEventsConfigKeysAndDefaultsMatchTheCode(): void {
        $line = $this->bullet('Dziennik zdarzeń', 'Klucze:');
        preg_match_all("/self::config\\('(\\w+)', ([^)]*\\)?)\\)/", $this->classSource('Events'), $calls, PREG_SET_ORDER);
        $defaults = [];
        foreach ($calls as [, $key, $default]) {
            $defaults[$key] = $default;
        }
        $documented = self::codeSpans(self::withoutParentheses($line));

        $this->assertSame([], array_values(array_diff(array_keys($defaults), $documented)), 'Events reads config keys missing from "Klucze".' . self::FIX);
        $this->assertSame([], array_values(array_diff($documented, array_keys($defaults))), '"Klucze" lists config keys Events no longer reads.' . self::FIX);
        preg_match_all('/`(\w+)` \(`?(\d+|\[[^\]]*\])`?\)/', $line, $pairs, PREG_SET_ORDER);
        $this->assertNotSame([], $pairs);
        foreach ($pairs as [, $key, $default]) {
            $this->assertSame($default, $defaults[$key] ?? null, "Default of events.{$key} changed." . self::FIX);
        }
    }

    public function testEventsCliUsageMatchesBinEvents(): void {
        $line = $this->bullet('Dziennik zdarzeń', 'Analiza');
        $usage = (string) file_get_contents(self::ROOT . '/bin/events');
        preg_match_all('/`bin\/events (\w+) DIR ([^`]*)`/', $line, $commands, PREG_SET_ORDER);
        $this->assertCount(2, $commands);
        foreach ($commands as [, $command, $options]) {
            $this->assertTrue(str_contains($usage, "bin/events {$command} DIR"), "bin/events has no {$command} command." . self::FIX);
            preg_match_all('/--\w+/', $options, $flags);
            foreach ($flags[0] as $flag) {
                $this->assertTrue(str_contains($usage, $flag), "bin/events {$command} has no {$flag} option." . self::FIX);
            }
        }
    }

    public function testPerfTraceFormatMatchesTheCode(): void {
        $line = $this->bullet('Wydajność', 'format v');
        $this->assertSame(1, preg_match('/^format v(\d+) .*`v=(\d+)`.*najwyżej (\d+) zdarzeń/', $line, $facts));
        $this->assertSame([Performance::TRACE_VERSION, Performance::TRACE_VERSION], [(int) $facts[1], (int) $facts[2]], 'Performance::TRACE_VERSION changed.' . self::FIX);
        $this->assertSame((new \ReflectionClass(Performance::class))->getConstant('MAX_TRACE_EVENTS'), (int) $facts[3], 'Performance::MAX_TRACE_EVENTS changed.' . self::FIX);
        $source = (string) file_get_contents(self::ROOT . '/src/PFrame.php');
        foreach (self::codeSpans(self::withoutParentheses($line)) as $field) {
            $this->assertTrue(str_contains($source, "'" . preg_replace('/^\w+\./', '', $field) . "' =>"), "Trace field {$field} is no longer written." . self::FIX);
        }
    }

    public function testMeasuredSpanFieldsMatchTheCode(): void {
        foreach (['measureHttp' => 'http.request', 'measureProcess' => 'process.exec'] as $method => $span) {
            $line = $this->bullet('Wydajność', "`{$method}(");
            $this->assertSame(1, preg_match('/`' . preg_quote($span, '/') . '` \(((?:[^()]|\([^()]*\))*)\)/', $line, $fields), "The {$method}() bullet no longer names the {$span} span and its fields." . self::FIX);
            $this->assertSame(1, preg_match('/function ' . $method . '\(.*?\n        \}\n/s', $this->classSource('Performance'), $body));
            $this->assertStringContainsString("'{$span}'", $body[0], "{$method}() no longer writes the {$span} span." . self::FIX);
            foreach (array_diff(self::codeSpans($fields[1]), ['int', 'null']) as $field) {
                $this->assertTrue(str_contains($body[0], "'{$field}' =>"), "{$method}() no longer writes {$field}." . self::FIX);
            }
        }
    }

    private function bullet(string $heading, string $prefix): string {
        $agents = (string) file_get_contents(self::ROOT . '/AGENTS.md');
        $this->assertSame(1, preg_match('/^## ' . preg_quote($heading, '/') . '\b.*?\n(.*?)(?=^## |\z)/msu', $agents, $section), "AGENTS.md lost the section \"{$heading}\"; other repositories link to it by this name.");
        $this->assertSame(1, preg_match('/^- (' . preg_quote($prefix, '/') . '.*)$/mu', $section[1], $bullet), "Section \"{$heading}\" lost the bullet \"{$prefix}...\".");

        return $bullet[1];
    }

    private static function withoutParentheses(string $text): string {
        do {
            $text = (string) preg_replace('/\([^()]*\)/', '', $text, -1, $count);
        } while ($count > 0);

        return $text;
    }

    /** @return list<string> */
    private static function codeSpans(string $text): array {
        preg_match_all('/`([\w.]+)`/', $text, $spans);

        return array_values(array_unique($spans[1]));
    }

    private function classSource(string $class): string {
        $source = (string) file_get_contents(self::ROOT . '/src/PFrame.php');
        $this->assertSame(1, preg_match('/\n    (?:final )?class ' . $class . '\b.*?\n    \}\n/s', $source, $match));

        return $match[0];
    }
}
