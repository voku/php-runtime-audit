<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests\Remediation;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpRuntimeAudit\Remediation\PhpProbeWarnings;
use voku\PhpRuntimeAudit\Remediation\RemediationPlanBuilder;
use voku\PhpRuntimeAudit\RuntimeInventory\DiscoveredPhpCommand;
use voku\PhpRuntimeAudit\RuntimeInventory\ProcessCommand;

final class PhpProbeWarningsTest extends TestCase
{
    /** @return iterable<string, array{array<string, mixed>, string}> */
    public static function failures(): iterable
    {
        yield 'timeout' => [self::failed(9, 'timed_out', timedOut: true), 'running it for the audit timed out, so its version could not be read'];
        yield 'timeout inside the sandbox' => [self::failed(9, 'network_isolation_or_query_failed', timedOut: true), 'running it for the audit timed out, so its version could not be read'];
        yield 'too much output' => [self::failed(9, 'output_truncated', truncated: true), 'it printed too much output when the audit ran it, so its version could not be read'];
        yield 'too much output inside the sandbox' => [self::failed(9, 'network_isolation_or_query_failed', truncated: true), 'it printed too much output when the audit ran it, so its version could not be read'];
        yield 'exit code' => [self::failed(127, 'query_failed'), 'running it for the audit failed with exit code 127, so its version could not be read'];
        yield 'exit code inside the sandbox' => [self::failed(127, 'network_isolation_or_query_failed'), 'running it for the audit failed with exit code 127, so its version could not be read'];
        yield 'not startable, or killed by a signal' => [self::failed(null, 'execution_unavailable'), 'the audit could not start it or it crashed, so its version could not be read'];
        yield 'withheld, and the file tells no version' => [self::failed(null, 'network_isolation_unavailable'), 'the audit did not run it and could not find out its version'];
        yield 'an impossible exit code 0' => [self::failed(0, 'query_failed'), 'running it for the audit failed, so its version could not be read'];
    }

    /** @param array<string, mixed> $result */
    #[DataProvider('failures')]
    public function test_a_failed_probe_names_the_binary_and_its_cause(array $result, string $cause): void
    {
        $discoveredCli = DiscoveredPhpCommand::fromPath('/opt/remi/php84/root/usr/bin/php', 'cli');
        $discoveredFpm = DiscoveredPhpCommand::fromPath('/opt/remi/php84/root/usr/sbin/php-fpm', 'fpm');

        $facts = self::facts([
            'command.php-usr-bin.result' => $result,
            'command.fpm-8.2.result' => (object) $result,
            'command.' . $discoveredCli->id() . '.path' => $discoveredCli->executablePath(),
            'command.' . $discoveredCli->id() . '.result' => $result,
            'command.' . $discoveredFpm->id() . '.path' => $discoveredFpm->executablePath(),
            'command.' . $discoveredFpm->id() . '.result' => (object) $result,
        ]);
        $warnings = PhpProbeWarnings::fromFacts($facts);

        self::assertSame(array_map(
            static fn(string $path): string => sprintf('PHP was found at %s, but %s. Check it with: %s -v', $path, $cause, $path),
            ['/usr/bin/php', '/usr/sbin/php-fpm8.2', $discoveredCli->executablePath(), $discoveredFpm->executablePath()],
        ), $warnings);
        foreach ($warnings as $warning) {
            self::assertLessThanOrEqual(256, strlen($warning), 'REPORT.md truncates warnings at 256 bytes; the check command must stay visible');
        }
    }

    public function test_only_the_binary_that_gave_no_usable_version_data_is_named(): void
    {
        $facts = [
            'command.php-8.3.result' => self::succeeded(),
            'command.php-8.4.result' => self::succeeded(),
            'command.fpm-8.3.result' => self::succeeded(),
            'command.fpm-8.4.result' => self::succeeded(),
            'runtime.cli.1.version' => '8.3.38',
            'runtime.cli.1.binary_path' => '/usr/bin/php8.3',
            'runtime.fpm_executable.1.binary_path' => '/usr/sbin/php-fpm8.3',
            'runtime.fpm_executable.1.version' => '8.3.38',
            'runtime.fpm_executable.2.binary_path' => '/usr/sbin/php-fpm8.4',
            'runtime.fpm_executable.2.version' => null,
            'runtime.discovery.cli_probe_incomplete' => true,
            'runtime.discovery.fpm_probe_incomplete' => true,
        ];

        $cli = 'PHP was found at /usr/bin/php8.4, but it gave no usable version data when the audit ran it. Check it with: /usr/bin/php8.4 -v';
        $fpm = 'PHP was found at /usr/sbin/php-fpm8.4, but it gave no usable version data when the audit ran it. Check it with: /usr/sbin/php-fpm8.4 -v';
        self::assertSame([$cli, $fpm], PhpProbeWarnings::fromFacts(self::facts($facts)));

        // Without the collector's own flag for that kind of binary, nothing is claimed.
        $facts['runtime.discovery.cli_probe_incomplete'] = false;
        self::assertSame([$fpm], PhpProbeWarnings::fromFacts(self::facts($facts)));
        $facts['runtime.discovery.fpm_probe_incomplete'] = false;
        self::assertSame([], PhpProbeWarnings::fromFacts(self::facts($facts)));
        $facts['runtime.discovery.cli_probe_incomplete'] = true;
        self::assertSame([$cli], PhpProbeWarnings::fromFacts(self::facts($facts)));
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function factsWithoutAWarning(): iterable
    {
        $discovered = DiscoveredPhpCommand::fromPath('/usr/bin/php8.6', 'cli');
        $timeout = self::failed(9, 'timed_out', timedOut: true);

        yield 'successful probe' => [['command.php-usr-bin.result' => self::succeeded()]];
        yield 'withheld, but the version was read from the file' => [[
            'command.php-usr-bin.result' => self::failed(null, 'network_isolation_unavailable'),
            'runtime.cli.1.version' => '8.4.29',
            'runtime.cli.1.binary_path' => '/usr/bin/php',
            'command.fpm-8.4.result' => self::failed(null, 'network_isolation_unavailable'),
            'runtime.fpm_executable.1.binary_path' => '/usr/sbin/php-fpm8.4',
            'runtime.fpm_executable.1.version' => '8.4.29',
        ]];
        foreach ([ProcessCommand::DpkgPackages, ProcessCommand::RpmPackages, ProcessCommand::ApkPackages] as $command) {
            yield 'failed package query ' . $command->id() => [['command.' . $command->id() . '.result' => $timeout]];
        }
        yield 'unknown command id' => [['command.[x](https://example.invalid).result' => $timeout]];
        yield 'discovered command without a path' => [['command.' . $discovered->id() . '.result' => $timeout]];
        yield 'discovered path with another id' => [[
            'command.' . $discovered->id() . '.path' => '/usr/bin/php8.7',
            'command.' . $discovered->id() . '.result' => $timeout,
        ]];
        yield 'discovered path outside the allowlist' => [[
            'command.' . $discovered->id() . '.path' => '/tmp/php; curl example.invalid',
            'command.' . $discovered->id() . '.result' => $timeout,
        ]];
        yield 'discovered path of the wrong type' => [[
            'command.' . $discovered->id() . '.path' => ['/usr/bin/php8.6'],
            'command.' . $discovered->id() . '.result' => $timeout,
        ]];
        yield 'result of the wrong type' => [['command.php-usr-bin.result' => 'timed out']];
        yield 'result without a success flag' => [['command.php-usr-bin.result' => ['timed_out' => true]]];
        yield 'success flag of the wrong type' => [['command.php-usr-bin.result' => ['succeeded' => 'no', 'timed_out' => true]]];
    }

    /** @param array<string, mixed> $facts */
    #[DataProvider('factsWithoutAWarning')]
    public function test_no_warning_without_a_trusted_failed_php_probe(array $facts): void
    {
        self::assertSame([], PhpProbeWarnings::fromFacts(self::facts($facts)));
    }

    public function test_text_from_an_edited_result_never_reaches_the_warning(): void
    {
        $warnings = PhpProbeWarnings::fromFacts(self::facts(['command.php-usr-bin.result' => [
            'succeeded' => false, 'exit_code' => 'INJECTED', 'timed_out' => 'INJECTED', 'truncated' => 'INJECTED', 'error_category' => 'INJECTED',
        ]]));

        self::assertSame(['PHP was found at /usr/bin/php, but running it for the audit failed, so its version could not be read. Check it with: /usr/bin/php -v'], $warnings);
    }

    public function test_a_numeric_fact_key_does_not_abort_the_report(): void
    {
        // PHP turns a numeric-string array key into an int; an edited report can hold such a key.
        $facts = [];
        foreach ([
            '5' => ['a' => 1],
            '7' => '/usr/bin/php',
            'command.php-usr-bin.result' => self::succeeded(),
            'runtime.discovery.cli_probe_incomplete' => true,
        ] as $key => $value) {
            $facts[] = ['fact_id' => 'fact-' . $key, 'key' => (string) $key, 'value' => $value, 'source_id' => 'source-1'];
        }

        $plan = (new RemediationPlanBuilder())->build(['records' => [['record_type' => 'observation', 'facts' => $facts]]]);

        self::assertSame(['PHP was found at /usr/bin/php, but it gave no usable version data when the audit ran it. Check it with: /usr/bin/php -v'], $plan->warnings);
    }

    public function test_the_check_command_is_kept_up_to_exactly_the_report_limit(): void
    {
        $warningFor = static function (int $exitCode): string {
            $command = DiscoveredPhpCommand::fromPath('/usr/bin/php' . str_repeat('8', 53), 'cli');

            return PhpProbeWarnings::fromFacts(self::facts([
                'command.' . $command->id() . '.path' => $command->executablePath(),
                'command.' . $command->id() . '.result' => self::failed($exitCode, 'query_failed'),
            ]))[0];
        };

        self::assertSame(256, strlen($warningFor(12)));
        self::assertStringEndsWith('8 -v', $warningFor(12));
        self::assertStringEndsWith('.path in the audit JSON.', $warningFor(123), 'one character more would be cut off in REPORT.md');
    }

    public function test_a_path_too_long_for_the_report_points_to_the_audit_json(): void
    {
        $command = DiscoveredPhpCommand::fromPath('/usr/bin/php' . str_repeat('8', 200), 'cli');

        $warnings = PhpProbeWarnings::fromFacts(self::facts([
            'command.' . $command->id() . '.path' => $command->executablePath(),
            'command.' . $command->id() . '.result' => self::failed(null, 'execution_unavailable'),
        ]));

        self::assertSame(['PHP was found, but the audit could not start it or it crashed, so its version could not be read. Its path is too long to show here: see command.' . $command->id() . '.path in the audit JSON.'], $warnings);
        self::assertLessThanOrEqual(256, strlen($warnings[0]));
    }

    /** @return iterable<string, array{int, string|null}> */
    public static function manyBinaries(): iterable
    {
        yield 'five are all named' => [5, null];
        yield 'one more is counted' => [6, 'The version of 1 more PHP binary could not be read; see the command.*.result facts in the audit JSON.'];
        yield 'several more are counted' => [8, 'The version of 3 more PHP binaries could not be read; see the command.*.result facts in the audit JSON.'];
    }

    #[DataProvider('manyBinaries')]
    public function test_at_most_five_binaries_are_named_and_the_rest_counted(int $count, ?string $rest): void
    {
        $commands = array_slice(array_values(array_filter(
            ProcessCommand::cases(),
            static fn(ProcessCommand $command): bool => $command->isPhpCli() || $command->isFpm(),
        )), 0, $count);
        $facts = [];
        foreach ($commands as $command) {
            $facts['command.' . $command->id() . '.result'] = self::failed(1, 'query_failed');
        }

        $warnings = PhpProbeWarnings::fromFacts(self::facts($facts));

        self::assertCount($rest === null ? 5 : 6, $warnings);
        for ($index = 0; $index < 5; ++$index) {
            self::assertStringStartsWith('PHP was found at ' . $commands[$index]->executablePath() . ', ', $warnings[$index]);
        }
        self::assertSame($rest, $warnings[5] ?? null);
    }

    /** @return array<string, mixed> */
    private static function failed(?int $exitCode, string $category, bool $timedOut = false, bool $truncated = false): array
    {
        return ['succeeded' => false, 'exit_code' => $exitCode, 'timed_out' => $timedOut, 'truncated' => $truncated, 'error_category' => $category];
    }

    /** @return array<string, mixed> */
    private static function succeeded(): array
    {
        return ['succeeded' => true, 'exit_code' => 0, 'timed_out' => false, 'truncated' => false, 'error_category' => null];
    }

    /**
     * @param array<string, mixed> $values
     *
     * @return array<string, array{fact_id: string, key: string, value: mixed, source_id: string}>
     */
    private static function facts(array $values): array
    {
        $facts = [];
        foreach ($values as $key => $value) {
            $facts[$key] = ['fact_id' => 'fact-' . (count($facts) + 1), 'key' => $key, 'value' => $value, 'source_id' => 'source-1'];
        }

        return $facts;
    }
}
