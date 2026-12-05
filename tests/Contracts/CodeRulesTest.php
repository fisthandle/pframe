<?php
declare(strict_types=1);

namespace PFrame\Tests\Contracts;

use PHPUnit\Framework\TestCase;

/**
 * Executable versions of rules that used to live only as prose in AGENTS.md.
 */
class CodeRulesTest extends TestCase {
    private const ROOT = __DIR__ . '/../..';
    /** View templates are included by View and do not need strict_types. */
    private const TEMPLATES = 'tests/fixtures/templates/';
    private const AGENT_TEXTS = ['AGENTS.md', 'README.md', 'docs/*.md'];
    /** Historical plans are a record, not instructions, and may name removed code. */
    private const HISTORICAL = 'docs/plans/';
    private const PATH_PREFIXES = 'src|bin|tests|docs|db|tools|build|\.github';
    /** Consumers define their own facade (`class P1 extends \PFrame\Base`); README uses it in examples. */
    private const CONSUMER_FACADES = ['P1' => \PFrame\Base::class];
    /** Functions from optional extensions or runtimes, absent from a plain PHP build. */
    private const OPTIONAL_FUNCTIONS = ['curl_exec'];
    private const LANGUAGE_CONSTRUCTS = ['require', 'require_once', 'include', 'include_once', 'isset', 'empty', 'unset', 'list', 'array', 'echo', 'print', 'exit', 'die', 'eval', 'fn', 'function', 'match', 'new'];

    /** @var array<string, array<int, \PhpToken>>|null */
    private static ?array $tokens = null;

    public static function tearDownAfterClass(): void {
        self::$tokens = null;
    }

    public function testPhpFilesDeclareStrictTypes(): void {
        $missing = [];
        foreach ($this->phpTokens() as $path => $tokens) {
            if (!str_starts_with($path, self::TEMPLATES) && !str_contains(implode('', array_map(static fn(\PhpToken $token): string => $token->text, $tokens)), 'declare(strict_types=1)')) {
                $missing[] = $path;
            }
        }

        $this->assertSame([], $missing, 'Add declare(strict_types=1); right after <?php.');
    }

    public function testNoLooseComparisons(): void {
        $found = $this->countPerFile(static fn(array $tokens): int => count(array_filter($tokens, static fn(\PhpToken $token): bool => $token->is([T_IS_EQUAL, T_IS_NOT_EQUAL]))));

        $this->assertSame([], $found, 'Use ===/!== instead of ==/!=.');
    }

    public function testBracesOpenOnTheSameLine(): void {
        $found = $this->countPerFile(self::bracesOnOwnLine(...));

        $this->assertSame([], $found, 'Put { on the same line as the class, function or control statement (1TBS/K&R).');
    }

    public function testGlobalHelpersAreNullSafeWrappersWithSSuffix(): void {
        $offending = [];
        foreach (get_defined_functions()['user'] as $name) {
            $function = new \ReflectionFunction($name);
            if ($function->getFileName() === realpath(self::ROOT . '/src/PFrame.php') && !in_array($function->getName(), ['h', 'ha'], true) && !str_ends_with($function->getName(), 'S')) {
                $offending[] = $function->getName();
            }
        }

        $this->assertSame([], $offending, 'Global helpers in src/PFrame.php are h()/ha() or null-safe wrappers named <phpFunction>S (trimS, countS). Rename to that convention or move the code into a PFrame class.');
    }

    public function testAgentTextsReferenceExistingCode(): void {
        $paths = [];
        $broken = [];
        foreach ($this->trackedFiles(self::AGENT_TEXTS) as $text) {
            if (str_starts_with($text, self::HISTORICAL)) {
                continue;
            }
            $source = (string) file_get_contents(self::ROOT . '/' . $text);
            preg_match_all('#(?<![\w./~$@-])(?:\./)?((?:' . self::PATH_PREFIXES . ')/(?:[\w./*{}<>@-])*[\w*}>/])#', $source, $matches);
            foreach ($matches[1] as $path) {
                $paths[$path][] = $text;
            }
            preg_match_all('/\]\((?!https?:|mailto:|#)([^)\s#]+)/', $source, $links);
            foreach ($links[1] as $link) {
                if (!file_exists(dirname(self::ROOT . '/' . $text) . '/' . $link)) {
                    $broken[] = "{$text}: link {$link}";
                }
            }
            preg_match_all('/\bclass\s+(\w+)/', $source, $examples);
            preg_match_all('/\b([A-Z]\w*(?:\\\\\w+)*)::(\$?[A-Za-z_]\w*)/', $source, $symbols, PREG_SET_ORDER);
            foreach ($symbols as [$symbol, $class, $member]) {
                if (!in_array($class, $examples[1], true) && !self::symbolExists($class, $member)) {
                    $broken[] = "{$text}: {$symbol}";
                }
            }
            preg_match_all('/`([^`\n]+)`/', $source, $spans);
            foreach ($spans[1] as $span) {
                preg_match_all('/(?<![\w.$\/\\\\*-])(?:->|::)?([A-Za-z_]\w*)\(/', $span, $calls);
                foreach ($calls[1] as $function) {
                    if (!in_array($function, self::LANGUAGE_CONSTRUCTS, true) && !in_array($function, self::OPTIONAL_FUNCTIONS, true) && !function_exists($function) && !isset($this->definedFunctions()[$function]) && self::resolveClass($function) === null) {
                        $broken[] = "{$text}: {$function}()";
                    }
                }
            }
            preg_match_all('/\bfunction\s+(\w+)/', $source, $ownFunctions);
            preg_match_all('/->(\w+)\(/', $source, $methods);
            foreach (array_unique($methods[1]) as $method) {
                if (!in_array($method, $ownFunctions[1], true) && !isset($this->definedFunctions()[$method])) {
                    $broken[] = "{$text}: ->{$method}()";
                }
            }
        }
        $ignored = $this->ignoredPaths(array_keys($paths));
        foreach ($paths as $path => $sources) {
            if (!isset($ignored[$path]) && !self::pathExists($path)) {
                $broken[] = implode(', ', array_unique($sources)) . ": {$path}";
            }
        }

        $this->assertSame([], $broken, 'AGENTS.md, README.md or docs name a path, class member or function that no longer exists. Fix or delete the stale sentence; do not recreate the name for the text.');
    }

    /** @param array<int, \PhpToken> $tokens */
    private static function bracesOnOwnLine(array $tokens): int {
        $openers = [')', T_STRING, T_NAME_QUALIFIED, T_NAME_FULLY_QUALIFIED, T_ARRAY, T_STATIC, T_CALLABLE, T_ELSE, T_TRY, T_FINALLY, T_DO, T_CLASS];
        $count = 0;
        foreach ($tokens as $index => $token) {
            if ($token->text !== '{' || $index === 0 || !$tokens[$index - 1]->is(T_WHITESPACE) || !str_contains($tokens[$index - 1]->text, "\n")) {
                continue;
            }
            for ($previous = $index - 1; $previous > 0 && $tokens[$previous]->isIgnorable(); $previous--);
            if ($tokens[$previous]->is($openers)) {
                $count++;
            }
        }

        return $count;
    }

    private static function pathExists(string $path): bool {
        if (preg_match('/[*{}<>]|YYYY/', $path) === 1) {
            return str_contains($path, 'YYYY') || glob(self::ROOT . '/' . preg_replace('/\{[^}]*\}|<[^>]*>/', '*', $path)) !== [];
        }

        return file_exists(self::ROOT . '/' . $path);
    }

    private static function symbolExists(string $class, string $member): bool {
        $resolved = self::resolveClass($class);
        if ($resolved === null) {
            return false;
        }
        $reflection = new \ReflectionClass($resolved);
        if (str_starts_with($member, '$')) {
            return $reflection->hasProperty(substr($member, 1));
        }

        return $member === 'class' || $reflection->hasMethod($member) || $reflection->hasConstant($member);
    }

    /** @return class-string|null */
    private static function resolveClass(string $class): ?string {
        $candidates = isset(self::CONSUMER_FACADES[$class]) ? [self::CONSUMER_FACADES[$class]] : [$class, "PFrame\\{$class}", "PFrame\\Testing\\{$class}"];
        foreach ($candidates as $candidate) {
            if (class_exists($candidate) || interface_exists($candidate) || trait_exists($candidate) || enum_exists($candidate)) {
                return $candidate;
            }
        }

        return null;
    }

    /** @return array<string, true> */
    private function definedFunctions(): array {
        static $defined = null;
        if ($defined === null) {
            $defined = [];
            foreach (array_keys($this->phpTokens()) as $path) {
                preg_match_all('/\bfunction\s+&?(\w+)/', (string) file_get_contents(self::ROOT . '/' . $path), $matches);
                $defined += array_fill_keys($matches[1], true);
            }
        }

        return $defined;
    }

    /**
     * @param list<string> $paths
     * @return array<string, true>
     */
    private function ignoredPaths(array $paths): array {
        $output = $this->git(['check-ignore', '--no-index', '--stdin'], implode("\n", $paths) . "\n", [0, 1]);

        return array_fill_keys(array_filter(explode("\n", $output)), true);
    }

    /**
     * @param callable(array<int, \PhpToken>): int $counter
     * @return array<string, int>
     */
    private function countPerFile(callable $counter): array {
        $counts = [];
        foreach ($this->phpTokens() as $path => $tokens) {
            $count = $counter($tokens);
            if ($count > 0) {
                $counts[$path] = $count;
            }
        }

        return $counts;
    }

    /** @return array<string, array<int, \PhpToken>> */
    private function phpTokens(): array {
        if (self::$tokens === null) {
            self::$tokens = [];
            foreach ($this->trackedFiles(['*.php', 'bin/events']) as $path) {
                self::$tokens[$path] = \PhpToken::tokenize((string) file_get_contents(self::ROOT . '/' . $path));
            }
        }

        return self::$tokens;
    }

    /**
     * @param list<string> $patterns
     * @return list<string>
     */
    private function trackedFiles(array $patterns): array {
        $output = $this->git(array_merge(['ls-files', '-z', '--cached', '--others', '--exclude-standard', '--'], $patterns), '', [0]);
        $files = array_values(array_unique(array_filter(explode("\0", $output), static fn(string $path): bool => $path !== '' && is_file(self::ROOT . '/' . $path))));
        sort($files);

        return $files;
    }

    /**
     * @param list<string> $arguments
     * @param list<int> $allowedExitCodes
     */
    private function git(array $arguments, string $input, array $allowedExitCodes): string {
        $process = proc_open(array_merge(['git'], $arguments), [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes, self::ROOT);
        $this->assertIsResource($process);
        fwrite($pipes[0], $input);
        fclose($pipes[0]);
        $output = (string) stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $this->assertContains(proc_close($process), $allowedExitCodes, 'git ' . $arguments[0] . ' failed');

        return $output;
    }
}
