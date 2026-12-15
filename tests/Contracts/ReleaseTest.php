<?php
declare(strict_types=1);

namespace PFrame\Tests\Contracts;

use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\TestCase;

#[Group('release')]
class ReleaseTest extends TestCase {
    private string $devDir;
    private static ?string $template = null;

    protected function setUp(): void {
        $this->devDir = sys_get_temp_dir() . '/pframe_release_contract_' . bin2hex(random_bytes(6));
        if (!isset(self::$template)) {
            $candidate = $this->devDir . '-template';
            $this->createTemplate($candidate);
            self::$template = $candidate;
        }
        $copy = $this->sh("cp -R '" . self::$template . "' '{$this->devDir}'");
        $this->assertSame(0, $copy['exit'], $copy['output']);
    }

    public static function tearDownAfterClass(): void {
        if (isset(self::$template)) {
            exec('rm -rf ' . escapeshellarg(self::$template));
            self::$template = null;
        }
    }

    private function createTemplate(string $template): void {
        $root = dirname(__DIR__, 2);
        $result = $this->sh(<<<SH
            set -e
            dev='{$template}'
            mkdir -p "\$dev/pframe/bin" "\$dev/pframe/src"
            cp '{$root}/bin/release' '{$root}/bin/consumers.sh' "\$dev/pframe/bin/"
            printf '#!/bin/sh\\nexit 0\\n' > "\$dev/pframe/bin/test"; chmod +x "\$dev/pframe/bin/test"
            echo '{"scripts":{"phpstan":"true"}}' > "\$dev/pframe/composer.json"
            echo '<?php // v2' > "\$dev/pframe/src/PFrame.php"
            echo '<?php // testing v2' > "\$dev/pframe/src/PFrameTesting.php"
            git init --quiet -b main "\$dev/pframe"
            git -C "\$dev/pframe" add -A && git -C "\$dev/pframe" commit --quiet -m 'Release subject'
            git init --quiet --bare "\$dev/origin.git"
            git -C "\$dev/pframe" remote add origin ../origin.git
            git -C "\$dev/pframe" push --quiet origin main
            for consumer in good broken dirty; do
                mkdir -p "\$dev/\$consumer/lib"
                echo '<?php // v1' > "\$dev/\$consumer/lib/PFrame.php"
                result=true; [ "\$consumer" = broken ] && result=false
                echo "{\\"scripts\\":{\\"test\\":\\"\$result\\"}}" > "\$dev/\$consumer/composer.json"
                git init --quiet "\$dev/\$consumer"
                git -C "\$dev/\$consumer" add -A && git -C "\$dev/\$consumer" commit --quiet -m init
            done
            touch "\$dev/dirty/wip.txt"
            SH);
        $this->assertSame(0, $result['exit'], $result['output']);
    }

    protected function tearDown(): void {
        $this->sh("rm -rf '{$this->devDir}'");
    }

    public function testReleasesPassingConsumersAndLeavesFailingOrDirtyOnesUntouched(): void {
        $result = $this->sh("'{$this->devDir}/pframe/bin/release'");

        $this->assertSame(1, $result['exit'], $result['output']);
        $this->assertStringContainsString('Niewydane: broken dirty', $result['output']);

        $sha = trim($this->sh("git -C '{$this->devDir}/pframe' rev-parse --short HEAD")['output']);
        $this->assertStringEqualsFile($this->devDir . '/good/lib/PFrame.php', "<?php // v2\n");
        $this->assertSame("Update PFrame to {$sha}\n", $this->sh("git -C '{$this->devDir}/good' log -1 --format=%s")['output']);
        $fullSha = $this->sh("git -C '{$this->devDir}/pframe' rev-parse HEAD")['output'];
        $this->assertStringEqualsFile($this->devDir . '/good/lib/PFRAME_VERSION', $fullSha);
        $this->assertSame(
            "lib/PFRAME_VERSION\nlib/PFrame.php\n",
            $this->sh("git -C '{$this->devDir}/good' show --format= --name-only HEAD")['output'],
        );
        $this->assertSame('', $this->sh("git -C '{$this->devDir}/good' status --porcelain")['output']);

        foreach (['broken', 'dirty'] as $consumer) {
            $this->assertStringEqualsFile($this->devDir . "/{$consumer}/lib/PFrame.php", "<?php // v1\n");
            $this->assertSame("init\n", $this->sh("git -C '{$this->devDir}/{$consumer}' log -1 --format=%s")['output']);
            $this->assertFileDoesNotExist($this->devDir . "/{$consumer}/lib/PFRAME_VERSION");
        }
        $this->assertSame('', $this->sh("git -C '{$this->devDir}/broken' status --porcelain")['output']);
    }

    public function testSelectedCurrentConsumerIsANoOpAndUnknownConsumerFails(): void {
        $this->sh("'{$this->devDir}/pframe/bin/release' good");

        $current = $this->sh("'{$this->devDir}/pframe/bin/release' good");
        $this->assertSame(0, $current['exit'], $current['output']);
        $this->assertStringContainsString('good: aktualny', $current['output']);

        $currentPush = $this->sh("'{$this->devDir}/pframe/bin/release' --push good");
        $this->assertSame(1, $currentPush['exit'], $currentPush['output']);
        $this->assertStringContainsString('bez upstreamu', $currentPush['output']);

        $unknown = $this->sh("'{$this->devDir}/pframe/bin/release' broken missing");
        $this->assertSame(1, $unknown['exit'], $unknown['output']);
        $this->assertStringContainsString('Nie znaleziono konsumenta: missing', $unknown['output']);
        $this->assertStringNotContainsString('== broken', $unknown['output']);
    }

    public function testReleasesNestedConsumerInMonorepo(): void {
        $this->sh(<<<SH
            set -e
            repo='{$this->devDir}/mono'
            mkdir -p "\$repo/apps/publisher/lib"
            echo '<?php // v1' > "\$repo/apps/publisher/lib/PFrame.php"
            echo '{"scripts":{"test":"true"}}' > "\$repo/composer.json"
            git init --quiet "\$repo" && git -C "\$repo" add -A && git -C "\$repo" commit --quiet -m init
            SH);

        $result = $this->sh("'{$this->devDir}/pframe/bin/release' mono/apps/publisher");

        $this->assertSame(0, $result['exit'], $result['output']);
        $this->assertStringEqualsFile($this->devDir . '/mono/apps/publisher/lib/PFrame.php', "<?php // v2\n");
        $this->assertSame('', $this->sh("git -C '{$this->devDir}/mono' status --porcelain")['output']);
    }

    #[Group('release-failures')]
    public function testConsumerGateScriptReplacesComposerTestAndItsFailureRollsBack(): void {
        $this->sh(<<<SH
            set -e
            cd '{$this->devDir}/good'
            echo '{"scripts":{"test":"true","test:pframe":"false"}}' > composer.json
            echo stale > lib/PFRAME_VERSION
            git add -A && git commit --quiet -m gate
            SH);

        $result = $this->sh("'{$this->devDir}/pframe/bin/release' good");

        $this->assertSame(1, $result['exit'], $result['output']);
        $this->assertStringContainsString('BŁĄD testów (test:pframe)', $result['output']);
        $this->assertStringEqualsFile($this->devDir . '/good/lib/PFrame.php', "<?php // v1\n");
        $this->assertStringEqualsFile($this->devDir . '/good/lib/PFRAME_VERSION', "stale\n");
        $this->assertSame('', $this->sh("git -C '{$this->devDir}/good' status --porcelain")['output']);
    }

    #[Group('release-failures')]
    public function testRejectedCommitHookRollsBackCopy(): void {
        $this->sh("printf '#!/bin/sh\\nexit 1\\n' > '{$this->devDir}/good/.git/hooks/pre-commit' && chmod +x '{$this->devDir}/good/.git/hooks/pre-commit'");

        $result = $this->sh("'{$this->devDir}/pframe/bin/release' good");

        $this->assertSame(1, $result['exit'], $result['output']);
        $this->assertStringContainsString('BŁĄD commita', $result['output']);
        $this->assertStringEqualsFile($this->devDir . '/good/lib/PFrame.php', "<?php // v1\n");
        $this->assertFileDoesNotExist($this->devDir . '/good/lib/PFRAME_VERSION');
        $this->assertSame('', $this->sh("git -C '{$this->devDir}/good' status --porcelain")['output']);
    }

    #[Group('release-failures')]
    public function testPushWithoutUpstreamSkipsBeforeCopying(): void {
        $result = $this->sh("'{$this->devDir}/pframe/bin/release' --push good");

        $this->assertSame(1, $result['exit'], $result['output']);
        $this->assertStringContainsString('bez upstreamu', $result['output']);
        $this->assertStringEqualsFile($this->devDir . '/good/lib/PFrame.php', "<?php // v1\n");
    }

    #[Group('release-failures')]
    public function testRepeatedPushAfterRejectedReleaseDoesNotReportSuccessOrPushAnything(): void {
        $this->sh(<<<SH
            set -e
            git init --quiet --bare '{$this->devDir}/good-origin.git'
            git -C '{$this->devDir}/good' remote add origin '{$this->devDir}/good-origin.git'
            git -C '{$this->devDir}/good' push --quiet --set-upstream origin HEAD
            printf '#!/bin/sh\\nexit 1\\n' > '{$this->devDir}/good-origin.git/hooks/pre-receive'
            chmod +x '{$this->devDir}/good-origin.git/hooks/pre-receive'
            SH);

        $failedPush = $this->sh("'{$this->devDir}/pframe/bin/release' --push good");
        $this->assertSame(1, $failedPush['exit'], $failedPush['output']);
        $this->assertStringContainsString('BŁĄD push', $failedPush['output']);

        $releaseHead = trim($this->sh("git -C '{$this->devDir}/good' rev-parse HEAD")['output']);
        $publishedHead = trim($this->sh("git -C '{$this->devDir}/good' rev-parse '@{u}'")['output']);
        $this->assertNotSame($publishedHead, $releaseHead);
        $this->sh("rm '{$this->devDir}/good-origin.git/hooks/pre-receive'");

        $repeat = $this->sh("'{$this->devDir}/pframe/bin/release' --push good");

        $this->assertSame(1, $repeat['exit'], $repeat['output']);
        $this->assertStringContainsString('lokalny HEAD nie jest opublikowany', $repeat['output']);
        $this->assertSame('1', trim($this->sh("git -C '{$this->devDir}/good' rev-list --count '@{u}..HEAD'")['output']));
        $this->assertSame($publishedHead, trim($this->sh("git -C '{$this->devDir}/good' rev-parse '@{u}'")['output']));
    }

    #[Group('release-failures')]
    public function testRefusesUnpushedPframeCommit(): void {
        $this->sh("cd '{$this->devDir}/pframe' && echo '<?php // v3' > src/PFrame.php && git commit --quiet -am local");

        $result = $this->sh("'{$this->devDir}/pframe/bin/release'");

        $this->assertSame(1, $result['exit'], $result['output']);
        $this->assertStringContainsString('najpierw wypchnij commit', $result['output']);
        $this->assertStringEqualsFile($this->devDir . '/good/lib/PFrame.php', "<?php // v1\n");
    }

    /** @return array{exit: int, output: string} */
    private function sh(string $script): array {
        $env = array_merge(getenv() ?: [], [
            'GIT_AUTHOR_NAME' => 'PFrame Test', 'GIT_AUTHOR_EMAIL' => 'test@example.invalid',
            'GIT_COMMITTER_NAME' => 'PFrame Test', 'GIT_COMMITTER_EMAIL' => 'test@example.invalid',
            'GIT_CONFIG_GLOBAL' => '/dev/null', 'GIT_CONFIG_NOSYSTEM' => '1',
        ]);
        $pipes = [];
        $process = proc_open(['bash', '-c', $script], [1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes, null, $env);
        $this->assertIsResource($process);
        $output = (string) stream_get_contents($pipes[1]);
        fclose($pipes[1]);

        return ['exit' => proc_close($process), 'output' => $output];
    }
}
