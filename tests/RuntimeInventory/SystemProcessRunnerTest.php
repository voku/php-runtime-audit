<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests\RuntimeInventory;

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
            self::assertSame('network isolation is unavailable; command was not executed', $result->error);
        }
        self::assertSame(1, $selfTests);
    }

    public function test_a_working_sandbox_still_runs_the_command_inside_it(): void
    {
        self::requireTheSandboxPath();
        $runner = new SystemProcessRunner(static fn(): bool => true);

        $result = $runner->run(ProcessCommand::DpkgPackages);

        self::assertNotSame('network isolation is unavailable; command was not executed', $result->error);
    }

    public function test_the_real_self_test_agrees_with_running_a_command_in_the_sandbox(): void
    {
        self::requireTheSandboxPath();
        $execute = new \ReflectionMethod(SystemProcessRunner::class, 'execute');
        $boundary = $execute->invoke(new SystemProcessRunner(), ['/usr/bin/setpriv', '--no-new-privs', '/usr/bin/unshare', '--user', '--map-root-user', '--net', '--', '/usr/bin/setpriv', '--version'], 3.0, 4096);
        self::assertInstanceOf(ProcessResult::class, $boundary);

        $result = (new SystemProcessRunner())->run(ProcessCommand::DpkgPackages);

        if ($boundary->succeeded()) {
            self::assertNotSame('network isolation is unavailable; command was not executed', $result->error);
        } else {
            self::assertSame('network isolation is unavailable; command was not executed', $result->error);
            self::assertNull($result->exitCode);
        }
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
