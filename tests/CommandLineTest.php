<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class CommandLineTest extends TestCase
{
    /** @return iterable<string, array{string, string|null, non-empty-string}> */
    public static function helpProvider(): iterable
    {
        yield 'inventory' => ['php-runtime-audit-inventory', null, 'Usage: php bin/php-runtime-audit-inventory [--fixture '];
        yield 'report' => ['php-runtime-audit-report', null, 'Usage: php bin/php-runtime-audit-inventory | php bin/php-runtime-audit-report [--report '];
        yield 'evidence' => ['php-runtime-audit-evidence', null, 'Usage: php bin/php-runtime-audit-evidence validate '];
        yield 'profile' => ['php-runtime-audit', null, 'Usage: php bin/php-runtime-audit < '];
        yield 'packaged inventory' => ['php-runtime-audit-inventory', './audit', 'Usage: ./audit inventory [--fixture '];
        yield 'packaged report' => ['php-runtime-audit-report', './audit', 'Usage: ./audit inventory | ./audit report [--report '];
        yield 'packaged evidence' => ['php-runtime-audit-evidence', './audit', 'Usage: ./audit evidence validate '];
        yield 'packaged profile' => ['php-runtime-audit', './audit', 'Usage: ./audit profile < '];
    }

    /** @param non-empty-string $usage */
    #[DataProvider('helpProvider')]
    public function test_help_shows_the_command_to_type_without_reading_stdin(string $script, ?string $program, string $usage): void
    {
        $prepend = tempnam(sys_get_temp_dir(), 'command-line-test-');
        self::assertIsString($prepend);
        try {
            file_put_contents($prepend, $program === null ? '' : "<?php define('PHP_RUNTIME_AUDIT_PROGRAM', '$program');");
            $process = proc_open(
                [PHP_BINARY, '-d', 'register_argc_argv=1', '-d', 'auto_prepend_file=' . $prepend, 'bin/' . $script, '--help'],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes,
                dirname(__DIR__),
            );
            self::assertIsResource($process);

            // stdin stays open and empty, so a command that reads it does not finish.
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
            self::assertSame('', $stderr);
            self::assertSame(0, $status['exitcode']);
            self::assertStringStartsWith($usage, (string) $stdout);
        } finally {
            unlink($prepend);
        }
    }
}
