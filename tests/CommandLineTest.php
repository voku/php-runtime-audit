<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class CommandLineTest extends TestCase
{
    /** @return iterable<string, array{string, list<string>, string|null, non-empty-string}> */
    public static function helpProvider(): iterable
    {
        yield 'inventory' => ['php-runtime-audit-inventory', ['--help'], null, 'Usage: php bin/php-runtime-audit-inventory [--fixture '];
        yield 'report' => ['php-runtime-audit-report', ['--help'], null, 'Usage: php bin/php-runtime-audit-inventory | php bin/php-runtime-audit-report [--report '];
        yield 'evidence' => ['php-runtime-audit-evidence', ['--help'], null, 'Usage: php bin/php-runtime-audit-evidence validate '];
        yield 'profile' => ['php-runtime-audit', ['--help'], null, 'Usage: php bin/php-runtime-audit < '];
        yield 'packaged inventory' => ['php-runtime-audit-inventory', ['--help'], './audit', 'Usage: ./audit inventory [--fixture '];
        yield 'packaged report' => ['php-runtime-audit-report', ['--help'], './audit', 'Usage: ./audit inventory | ./audit report [--report '];
        yield 'packaged evidence' => ['php-runtime-audit-evidence', ['--help'], './audit', 'Usage: ./audit evidence validate '];
        yield 'packaged profile' => ['php-runtime-audit', ['--help'], './audit', 'Usage: ./audit profile < '];
        yield 'inventory option value' => ['php-runtime-audit-inventory', ['--fixture', '--help'], null, 'Usage: php bin/php-runtime-audit-inventory '];
        yield 'report option value' => ['php-runtime-audit-report', ['--report', '--help'], null, 'Usage: php bin/php-runtime-audit-inventory | '];
        yield 'evidence file' => ['php-runtime-audit-evidence', ['validate', '--help'], null, 'Usage: php bin/php-runtime-audit-evidence '];
        yield 'before another argument' => ['php-runtime-audit-report', ['--help', '--unknown'], null, 'Usage: php bin/php-runtime-audit-inventory | '];
        yield 'short inventory' => ['php-runtime-audit-inventory', ['-h'], null, 'Usage: php bin/php-runtime-audit-inventory '];
        yield 'short report' => ['php-runtime-audit-report', ['--report', '-h'], null, 'Usage: php bin/php-runtime-audit-inventory | '];
        yield 'short evidence' => ['php-runtime-audit-evidence', ['-h', 'validate'], null, 'Usage: php bin/php-runtime-audit-evidence '];
        yield 'short profile' => ['php-runtime-audit', ['--unknown', '-h'], null, 'Usage: php bin/php-runtime-audit '];
        yield 'after an unknown argument' => ['php-runtime-audit', ['--unknown', '--help'], null, 'Usage: php bin/php-runtime-audit '];
    }

    /**
     * @param list<string> $arguments
     * @param non-empty-string $usage
     */
    #[DataProvider('helpProvider')]
    public function test_help_shows_the_command_to_type_without_reading_stdin(string $script, array $arguments, ?string $program, string $usage): void
    {
        $result = $this->runCommand($script, $arguments, $program);

        self::assertSame('', $result['stderr']);
        self::assertSame(0, $result['exit']);
        self::assertStringStartsWith($usage, $result['stdout']);
        self::assertFileDoesNotExist(dirname(__DIR__) . '/--help');
        self::assertFileDoesNotExist(dirname(__DIR__) . '/-h');
    }

    /** @return iterable<string, array{string, string|null, non-empty-string}> */
    public static function unknownArgumentProvider(): iterable
    {
        yield 'inventory' => ['php-runtime-audit-inventory', null, 'php bin/php-runtime-audit-inventory: '];
        yield 'report' => ['php-runtime-audit-report', null, 'php bin/php-runtime-audit-report: '];
        yield 'profile' => ['php-runtime-audit', null, 'php bin/php-runtime-audit: '];
        yield 'packaged inventory' => ['php-runtime-audit-inventory', './audit', './audit inventory: '];
        yield 'packaged report' => ['php-runtime-audit-report', './audit', './audit report: '];
        yield 'packaged profile' => ['php-runtime-audit', './audit', './audit profile: '];
    }

    /** @param non-empty-string $prefix */
    #[DataProvider('unknownArgumentProvider')]
    public function test_unknown_arguments_are_rejected_without_reading_stdin(string $script, ?string $program, string $prefix): void
    {
        // PHP 8.5 reports register_argc_argv as off, which stops inventory before it checks its arguments.
        $result = $this->runCommand($script, ['--unknown'], $program, ['-d', 'register_argc_argv=1']);

        self::assertSame(2, $result['exit']);
        self::assertSame('', $result['stdout']);
        self::assertStringStartsWith($prefix . 'Unsupported ', $result['stderr']);
    }

    /**
     * @param list<string> $arguments
     * @param list<string> $phpOptions
     * @return array{stdout: string, stderr: string, exit: int}
     */
    private function runCommand(string $script, array $arguments, ?string $program, array $phpOptions = []): array
    {
        $prepend = tempnam(sys_get_temp_dir(), 'command-line-test-');
        self::assertIsString($prepend);
        try {
            file_put_contents($prepend, $program === null ? '' : "<?php define('PHP_RUNTIME_AUDIT_PROGRAM', '$program');");

            return $this->runWithOpenStdin([...$phpOptions, '-d', 'auto_prepend_file=' . $prepend, 'bin/' . $script, ...$arguments]);
        } finally {
            unlink($prepend);
        }
    }

    /**
     * stdin stays open and empty, so a command that reads it does not finish.
     *
     * @param list<string> $arguments
     * @return array{stdout: string, stderr: string, exit: int}
     */
    private function runWithOpenStdin(array $arguments): array
    {
        $process = proc_open([PHP_BINARY, ...$arguments], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, dirname(__DIR__));
        self::assertIsResource($process);

        $deadline = microtime(true) + 10;
        do {
            $status = proc_get_status($process);
            if (!$status['running']) {
                break;
            }
            usleep(10_000);
        } while (microtime(true) < $deadline);
        if ($status['running']) {
            proc_terminate($process, 9);
        }
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        array_map(fclose(...), $pipes);
        proc_close($process);

        self::assertFalse($status['running'], 'The command waits for stdin.');

        return ['stdout' => (string) $stdout, 'stderr' => (string) $stderr, 'exit' => $status['exitcode']];
    }
}
