<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests\RuntimeInventory;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpRuntimeAudit\RuntimeInventory\DiscoveredPhpCommand;
use voku\PhpRuntimeAudit\RuntimeInventory\NetworkIsolation;
use voku\PhpRuntimeAudit\RuntimeInventory\ProcessCommand;
use voku\PhpRuntimeAudit\RuntimeInventory\ProcessCommandSpec;
use voku\PhpRuntimeAudit\RuntimeInventory\ProcessResult;
use voku\PhpRuntimeAudit\RuntimeInventory\SystemProcessRunner;

final class SystemProcessRunnerTest extends TestCase
{
    public function test_custom_command_spec_cannot_bypass_the_runner_allowlist(): void
    {
        $command = new class implements ProcessCommandSpec {
            public function id(): string
            {
                return 'custom-command';
            }

            public function argv(): array
            {
                return ['/usr/bin/true'];
            }

            public function timeoutSeconds(): float
            {
                return 1.0;
            }

            public function outputLimitBytes(): int
            {
                return 1024;
            }

            public function executablePath(): string
            {
                return '/usr/bin/true';
            }

            public function isPhpCli(): bool
            {
                return false;
            }

            public function isFpm(): bool
            {
                return false;
            }
        };

        $result = (new SystemProcessRunner())->run($command);

        self::assertNull($result->exitCode);
        self::assertSame('process request is outside the bounded execution policy', $result->error);
    }

    public function test_a_refused_sandbox_withholds_every_command_and_is_tested_once(): void
    {
        self::requireTheSandboxPath();
        $selfTests = 0;
        $runner = new SystemProcessRunner(static function () use (&$selfTests): bool {
            ++$selfTests;

            return false;
        });

        foreach ([ProcessCommand::DpkgPackages, ProcessCommand::DpkgPackages] as $command) {
            $result = $runner->run($command);

            self::assertNull($result->exitCode, 'the command was not executed');
            self::assertSame('', $result->stdout);
            self::assertSame(SystemProcessRunner::ERROR_SANDBOX_REFUSED, $result->error);
        }
        self::assertSame(1, $selfTests);
    }

    public function test_a_working_sandbox_still_runs_the_command_inside_it(): void
    {
        self::requireTheSandboxPath();
        $runner = new SystemProcessRunner(static fn(): bool => true);

        $result = $runner->run(ProcessCommand::DpkgPackages);

        self::assertNotSame(SystemProcessRunner::ERROR_SANDBOX_REFUSED, $result->error);
    }

    public function test_the_real_self_test_agrees_with_running_a_command_in_the_sandbox(): void
    {
        self::requireTheSandboxPath();
        $execute = new \ReflectionMethod(SystemProcessRunner::class, 'execute');
        $boundary = $execute->invoke(new SystemProcessRunner(), SystemProcessRunner::sandboxedArgv(['/usr/bin/setpriv', '--dump']), 3.0, 4096);
        self::assertInstanceOf(ProcessResult::class, $boundary);

        $result = (new SystemProcessRunner())->run(ProcessCommand::DpkgPackages);

        if (SystemProcessRunner::isCleanRefusal($boundary)) {
            self::assertSame(SystemProcessRunner::ERROR_SANDBOX_REFUSED, $result->error);
            self::assertNull($result->exitCode);
        } else {
            self::assertNotSame(SystemProcessRunner::ERROR_SANDBOX_REFUSED, $result->error);
        }
    }

    public function test_the_sandbox_wraps_the_whole_command_after_its_fixed_prefix(): void
    {
        self::assertSame(
            [SystemProcessRunner::setprivPath(), '--no-new-privs', '/usr/bin/unshare', '--user', '--map-root-user', '--net', '--', '/usr/bin/dpkg-query', '-W', '--', '--flag-looking-argument'],
            SystemProcessRunner::sandboxedArgv(['/usr/bin/dpkg-query', '-W', '--', '--flag-looking-argument']),
            'no new privileges, then a new user and network namespace, and "--" before the target so its arguments are never options',
        );
    }

    public function test_setpriv_is_the_first_path_that_can_run(): void
    {
        $folder = sys_get_temp_dir() . '/pra-setpriv-' . bin2hex(random_bytes(6));
        mkdir($folder);
        $paths = [$folder . '/usr-bin', $folder . '/bin'];
        try {
            self::assertSame($paths[0], SystemProcessRunner::setprivPath($paths), 'none');
            file_put_contents($paths[1], 'fixture');
            self::assertSame($paths[0], SystemProcessRunner::setprivPath($paths), 'the second one is not executable');
            chmod($paths[1], 0755);
            self::assertSame($paths[1], SystemProcessRunner::setprivPath($paths), 'only the second one, as on Alpine');
            file_put_contents($paths[0], 'fixture');
            chmod($paths[0], 0755);
            self::assertSame($paths[0], SystemProcessRunner::setprivPath($paths), 'both');
        } finally {
            foreach (array_filter($paths, is_file(...)) as $path) {
                unlink($path);
            }
            rmdir($folder);
        }
        self::assertContains(SystemProcessRunner::setprivPath(), ['/usr/bin/setpriv', '/bin/setpriv']);
    }

    public function test_missing_sandbox_tools_have_their_own_error_and_withhold_the_command(): void
    {
        if (NetworkIsolation::currentNamespaceIsIsolated()) {
            self::markTestSkipped('an already isolated process runs commands without the sandbox tools');
        }
        if (!is_executable('/usr/bin/dpkg-query') || is_link('/usr/bin/dpkg-query')) {
            self::markTestSkipped('/usr/bin/dpkg-query is unavailable on this platform.');
        }
        if (is_executable(SystemProcessRunner::setprivPath()) && is_executable('/usr/bin/unshare')) {
            self::markTestSkipped('setpriv and unshare are installed on this platform.');
        }

        $result = (new SystemProcessRunner(static fn(): bool => true))->run(ProcessCommand::DpkgPackages);

        self::assertNull($result->exitCode);
        self::assertSame(SystemProcessRunner::ERROR_SANDBOX_TOOLS_MISSING, $result->error);
    }

    /** @return iterable<string, array{ProcessResult, bool}> */
    public static function selfTestOutcomes(): iterable
    {
        yield 'the namespace was refused' => [new ProcessResult(1, '', "unshare: unshare failed: Operation not permitted\n"), true];
        yield 'the boundary was established' => [new ProcessResult(0, "uid: 0\neuid: 0\n"), false];
        yield 'the self-test timed out' => [new ProcessResult(null, '', '', true), false];
        yield 'the self-test output was truncated' => [new ProcessResult(1, '', '', false, true), false];
        yield 'the self-test could not be started' => [new ProcessResult(null, '', error: 'allowlisted command could not be started'), false];
    }

    /** An inconclusive self-test must not withhold commands: each still runs in its own sandbox and fails closed. */
    #[DataProvider('selfTestOutcomes')]
    public function test_only_a_clean_refusal_withholds_commands(ProcessResult $selfTest, bool $withheld): void
    {
        self::assertSame($withheld, SystemProcessRunner::isCleanRefusal($selfTest));
    }

    /** @return iterable<string, array{ProcessCommandSpec, ProcessResult, bool}> */
    public static function sandboxedResults(): iterable
    {
        $noMatch = "dpkg-query: no packages found matching *php*\n";

        yield 'success' => [ProcessCommand::DpkgPackages, new ProcessResult(0, "php8.2-cli\t8.2.37-1\tinstall ok installed\tamd64\n"), true];
        yield 'dpkg-query found no PHP package' => [ProcessCommand::DpkgPackages, new ProcessResult(1, '', $noMatch), true];
        yield 'the same answer with output' => [ProcessCommand::DpkgPackages, new ProcessResult(1, "partial\n", $noMatch), false];
        yield 'the same answer with exit code 2' => [ProcessCommand::DpkgPackages, new ProcessResult(2, '', $noMatch), false];
        yield 'the same answer without an exit code' => [ProcessCommand::DpkgPackages, new ProcessResult(null, '', $noMatch), false];
        yield 'the same answer after a timeout' => [ProcessCommand::DpkgPackages, new ProcessResult(1, '', $noMatch, timedOut: true), false];
        yield 'the same answer truncated' => [ProcessCommand::DpkgPackages, new ProcessResult(1, '', $noMatch, truncated: true), false];
        yield 'the same answer with a runner error' => [ProcessCommand::DpkgPackages, new ProcessResult(1, '', $noMatch, error: 'allowlisted command could not be started'), false];
        yield 'the same answer and another message' => [ProcessCommand::DpkgPackages, new ProcessResult(1, '', $noMatch . "dpkg-query: warning: something else\n"), false];
        yield 'the boundary was refused' => [ProcessCommand::DpkgPackages, new ProcessResult(1, '', "unshare: unshare failed: Operation not permitted\n"), false];
        yield 'another package manager with that message' => [ProcessCommand::RpmPackages, new ProcessResult(1, '', $noMatch), false];
        yield 'a PHP probe with that message' => [ProcessCommand::PhpUsrBin, new ProcessResult(1, '', $noMatch), false];
        yield 'a discovered PHP probe with that message' => [DiscoveredPhpCommand::fromPath('/usr/bin/php8.6', 'cli'), new ProcessResult(1, '', $noMatch), false];
        yield 'a failed PHP probe with output' => [ProcessCommand::PhpUsrBin, new ProcessResult(255, "partial\n", "error\n"), false];
    }

    #[DataProvider('sandboxedResults')]
    public function test_the_sandbox_passes_on_only_success_and_a_complete_empty_package_match(ProcessCommandSpec $command, ProcessResult $result, bool $passedOn): void
    {
        $returned = SystemProcessRunner::resultFromSandbox($command, $result);

        if ($passedOn) {
            self::assertSame($result, $returned);

            return;
        }
        self::assertSame('', $returned->stdout, 'no partial facts');
        self::assertSame('network isolation or isolated command failed; facts are unavailable', $returned->error);
        self::assertSame(
            [$result->exitCode, $result->stderr, $result->timedOut, $result->truncated],
            [$returned->exitCode, $returned->stderr, $returned->timedOut, $returned->truncated],
        );
    }

    private static function requireTheSandboxPath(): void
    {
        if (NetworkIsolation::currentNamespaceIsIsolated()) {
            self::markTestSkipped('This process is already network-isolated, so the runner never creates a sandbox.');
        }
        foreach (['/usr/bin/dpkg-query', '/usr/bin/setpriv', '/usr/bin/unshare'] as $executable) {
            if (!is_executable($executable) || is_link($executable)) {
                self::markTestSkipped($executable . ' is unavailable on this platform.');
            }
        }
    }

    public function test_discovered_php_target_must_resolve_to_a_php_executable(): void
    {
        self::assertNull(DiscoveredPhpCommand::resolveAllowedExecutableTarget('/bin/sh', 'cli'));
        self::assertNull(DiscoveredPhpCommand::resolveAllowedExecutableTarget('/bin/sh', 'fpm'));
    }

    public function test_apk_package_query_allows_only_its_canonical_usr_merged_target(): void
    {
        $root = sys_get_temp_dir() . '/pra-apk-usr-merged-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/sbin', 0777, true);
        file_put_contents($root . '/usr/sbin/apk', 'fixture apk executable');
        chmod($root . '/usr/sbin/apk', 0755);
        self::assertTrue(symlink('usr/sbin', $root . '/sbin'));

        try {
            $allowedPathsMethod = new \ReflectionMethod(SystemProcessRunner::class, 'allowedCanonicalExecutablePaths');
            $allowedPaths = $allowedPathsMethod->invoke(null, ProcessCommand::ApkPackages);
            self::assertSame(['/sbin/apk', '/usr/sbin/apk'], $allowedPaths);

            $resolveMethod = new \ReflectionMethod(SystemProcessRunner::class, 'resolveAllowlistedExecutable');
            $fixtureAllowedPaths = [$root . '/sbin/apk', $root . '/usr/sbin/apk'];
            self::assertSame(
                $root . '/usr/sbin/apk',
                $resolveMethod->invoke(null, $root . '/sbin/apk', $fixtureAllowedPaths),
            );

            mkdir($root . '/usr/bin', 0777, true);
            file_put_contents($root . '/usr/bin/apk', 'unapproved apk target');
            chmod($root . '/usr/bin/apk', 0755);
            self::assertTrue(symlink('usr/bin', $root . '/unapproved-sbin'));
            self::assertNull($resolveMethod->invoke(null, $root . '/unapproved-sbin/apk', $fixtureAllowedPaths));
        } finally {
            foreach ([$root . '/sbin', $root . '/unapproved-sbin'] as $link) {
                if (is_link($link)) {
                    unlink($link);
                }
            }
            foreach ([$root . '/usr/sbin/apk', $root . '/usr/bin/apk'] as $path) {
                if (is_file($path)) {
                    unlink($path);
                }
            }
            foreach ([$root . '/usr/sbin', $root . '/usr/bin', $root . '/usr', $root] as $directory) {
                if (is_dir($directory)) {
                    rmdir($directory);
                }
            }
        }
    }
}
