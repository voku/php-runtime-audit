<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests\Remediation;

use PHPUnit\Framework\TestCase;
use voku\PhpRuntimeAudit\Advisories\AdvisoryCatalog;
use voku\PhpRuntimeAudit\Advisories\RuntimeAuditReportBuilder;

final class RemediationReportCliTest extends TestCase
{
    public function test_full_pipeline_from_inventory_fixture_to_remediation_plan_and_report_md(): void
    {
        $root = dirname(__DIR__, 2);
        $reportPath = sys_get_temp_dir() . '/pra5-report-' . bin2hex(random_bytes(8)) . '.md';

        $inventoryJson = $this->runCli([PHP_BINARY, '-d', 'register_argc_argv=1', $root . '/bin/php-runtime-audit-inventory', '--fixture', $root . '/tests/fixtures/runtime/debian-fpm-vulnerable'], '');
        self::assertNotSame('', $inventoryJson['stdout'], $inventoryJson['stderr']);

        try {
            $result = $this->runCli([PHP_BINARY, $root . '/bin/php-runtime-audit-report', '--report', $reportPath], $inventoryJson['stdout']);

            self::assertSame(0, $result['exit'], $result['stderr']);
            $plan = $this->decodeJsonObject($result['stdout']);
            self::assertSame('remediation_plan', $plan['record_type']);
            self::assertFalse($plan['automatic_apply']);
            $asOf = AdvisoryCatalog::load()->asOf;
            self::assertSame($asOf, $plan['advisories_as_of']);
            $actions = $plan['actions'];
            if (!is_array($actions)) {
                self::fail('Expected the plan to have an actions array.');
            }
            self::assertNotEmpty($actions);
            foreach ($actions as $action) {
                if (!is_array($action)) {
                    self::fail('Expected each action to be an object.');
                }
                self::assertTrue($action['requires_human_approval']);
            }

            self::assertFileExists($reportPath);
            $markdown = (string) file_get_contents($reportPath);
            self::assertStringStartsWith("# Runtime Audit for PHP: remediation report\n", $markdown);
            self::assertStringContainsString(
                "\n\n**Advisory list:** as of $asOf. Newer advisories, and any others that are not on this list, were not checked. For newer ones, run the inventory again with the latest release: https://github.com/voku/php-runtime-audit/releases/latest\n\n",
                $markdown,
            );
            self::assertStringContainsString('- **Why:**', $markdown);
            self::assertStringContainsString('- **Rollback:** ', $markdown);
            self::assertSame(AdvisoryCatalog::load()->advisories !== [], $plan['mitigations'] !== []);
        } finally {
            @unlink($reportPath);
        }
    }

    public function test_oversized_stdin_is_rejected(): void
    {
        $root = dirname(__DIR__, 2);
        $inputPath = tempnam(sys_get_temp_dir(), 'pra5-oversized-input-');
        if ($inputPath === false) {
            self::fail('Unable to create temporary input file.');
        }
        $input = fopen($inputPath, 'wb');
        if (!is_resource($input)) {
            @unlink($inputPath);
            self::fail('Unable to open temporary input file.');
        }
        self::assertTrue(ftruncate($input, RuntimeAuditReportBuilder::MAX_REPORT_BYTES + 1));
        fclose($input);

        try {
            $result = $this->runCliWithInputFile([PHP_BINARY, $root . '/bin/php-runtime-audit-report'], $inputPath);

            self::assertSame(2, $result['exit']);
            self::assertStringContainsString('must be a non-empty runtime audit report', $result['stderr']);
            self::assertStringContainsString((string) RuntimeAuditReportBuilder::MAX_REPORT_BYTES, $result['stderr']);
        } finally {
            @unlink($inputPath);
        }
    }

    public function test_maximum_size_report_with_producer_terminal_newline_is_accepted(): void
    {
        $root = dirname(__DIR__, 2);
        $inputPath = tempnam(sys_get_temp_dir(), 'pra5-maximum-input-');
        if ($inputPath === false) {
            self::fail('Unable to create temporary input file.');
        }
        $input = fopen($inputPath, 'wb');
        if (!is_resource($input)) {
            @unlink($inputPath);
            self::fail('Unable to open temporary input file.');
        }

        try {
            $json = '{"records":[]}';
            self::assertSame(strlen($json), fwrite($input, $json));
            $remainingBytes = RuntimeAuditReportBuilder::MAX_REPORT_BYTES - strlen($json);
            $padding = str_repeat(' ', 64 * 1024);
            while ($remainingBytes > 0) {
                $paddingChunk = substr($padding, 0, min($remainingBytes, strlen($padding)));
                $written = fwrite($input, $paddingChunk);
                if ($written === false || $written === 0) {
                    self::fail('Unable to write maximum-size JSON input.');
                }
                $remainingBytes -= $written;
            }
            self::assertSame(1, fwrite($input, "\n"));
        } finally {
            if (is_resource($input)) {
                fclose($input);
            }
        }

        try {
            self::assertSame(RuntimeAuditReportBuilder::MAX_REPORT_BYTES + 1, filesize($inputPath));
            $result = $this->runCliWithInputFile([PHP_BINARY, $root . '/bin/php-runtime-audit-report'], $inputPath);

            self::assertSame(0, $result['exit'], $result['stderr']);
            $plan = $this->decodeJsonObject($result['stdout']);
            self::assertSame('remediation_plan', $plan['record_type']);
            self::assertSame([], $plan['actions']);
        } finally {
            @unlink($inputPath);
        }
    }

    public function test_duplicate_json_keys_are_rejected(): void
    {
        $root = dirname(__DIR__, 2);
        $result = $this->runCli([PHP_BINARY, $root . '/bin/php-runtime-audit-report'], '{"records": [], "records": []}');

        self::assertSame(2, $result['exit']);
        self::assertStringContainsString('duplicate', $result['stderr']);
    }

    public function test_non_object_json_is_rejected(): void
    {
        $root = dirname(__DIR__, 2);
        $result = $this->runCli([PHP_BINARY, $root . '/bin/php-runtime-audit-report'], '"just a string"');

        self::assertSame(2, $result['exit']);
    }

    public function test_report_flag_refuses_a_symlinked_destination(): void
    {
        $root = dirname(__DIR__, 2);
        $target = sys_get_temp_dir() . '/pra5-symlink-target-' . bin2hex(random_bytes(8));
        $link = sys_get_temp_dir() . '/pra5-symlink-' . bin2hex(random_bytes(8)) . '.md';
        file_put_contents($target, 'pre-existing');
        self::assertTrue(symlink($target, $link));

        try {
            $result = $this->runCli([PHP_BINARY, $root . '/bin/php-runtime-audit-report', '--report', $link], '{"records": []}');

            self::assertSame(2, $result['exit']);
            self::assertStringContainsString('symlink', $result['stderr']);
            self::assertSame('pre-existing', (string) file_get_contents($target), 'A symlinked destination must never be written through.');
        } finally {
            @unlink($link);
            @unlink($target);
        }
    }

    public function test_help_flag_prints_usage_without_reading_stdin(): void
    {
        $root = dirname(__DIR__, 2);
        $result = $this->runCli([PHP_BINARY, $root . '/bin/php-runtime-audit-report', '--help'], '');

        self::assertSame(0, $result['exit']);
        self::assertStringContainsString('Usage:', $result['stdout']);
    }

    public function test_report_with_no_usable_records_produces_an_empty_plan_not_a_crash(): void
    {
        $root = dirname(__DIR__, 2);
        $result = $this->runCli([PHP_BINARY, $root . '/bin/php-runtime-audit-report'], '{"summary": {}}');

        self::assertSame(0, $result['exit'], $result['stderr']);
        $plan = $this->decodeJsonObject($result['stdout']);
        self::assertSame([], $plan['actions']);
        self::assertIsArray($plan['warnings']);
        self::assertNotEmpty($plan['warnings']);
    }

    /** @return array<string, mixed> */
    private function decodeJsonObject(string $json): array
    {
        $decoded = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($decoded) || array_is_list($decoded)) {
            self::fail('Expected the CLI to print a JSON object.');
        }
        /** @var array<string, mixed> $decoded */
        return $decoded;
    }

    /**
     * @param list<string> $command
     * @return array{stdout: string, stderr: string, exit: int}
     */
    private function runCli(array $command, string $stdin): array
    {
        $process = proc_open($command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, dirname(__DIR__, 2));
        self::assertIsResource($process);
        fwrite($pipes[0], $stdin);
        fclose($pipes[0]);
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exit = proc_close($process);

        self::assertIsString($stdout);
        self::assertIsString($stderr);

        return ['stdout' => $stdout, 'stderr' => $stderr, 'exit' => $exit];
    }

    /**
     * @param list<string> $command
     * @return array{stdout: string, stderr: string, exit: int}
     */
    private function runCliWithInputFile(array $command, string $inputPath): array
    {
        $process = proc_open(
            $command,
            [0 => ['file', $inputPath, 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
            dirname(__DIR__, 2),
        );
        self::assertIsResource($process);
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exit = proc_close($process);

        self::assertIsString($stdout);
        self::assertIsString($stderr);

        return ['stdout' => $stdout, 'stderr' => $stderr, 'exit' => $exit];
    }
}
