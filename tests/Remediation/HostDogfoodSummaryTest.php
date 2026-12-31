<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests\Remediation;

use PHPUnit\Framework\TestCase;
use voku\PhpRuntimeAudit\Advisories\RuntimeAuditReportBuilder;

/** The summary that the real-host CI check may publish; the inventory itself stays private. */
final class HostDogfoodSummaryTest extends TestCase
{
    private string $directory;

    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir() . '/pra-host-summary-' . bin2hex(random_bytes(6));
        mkdir($this->directory);
    }

    protected function tearDown(): void
    {
        array_map(unlink(...), glob($this->directory . '/*.json') ?: []);
        rmdir($this->directory);
    }

    public function test_summary_names_the_exhausted_budget_and_the_size_but_no_host_details(): void
    {
        $json = json_encode(self::inventory(3), JSON_THROW_ON_ERROR);
        [$exit, $stdout, $stderr] = $this->summarize($json . "\n");

        self::assertSame(0, $exit, $stderr);
        $summary = json_decode($stdout, true, 16, JSON_THROW_ON_ERROR);
        self::assertIsArray($summary);
        self::assertSame(['runtime.workers', 'advisory.assessment_targets', 'advisory.assessment-budget'], $summary['blocked_check_ids']);
        self::assertSame(4, $summary['coverage_blocked']);
        self::assertSame(3, $summary['omitted_subject_count']);
        self::assertSame(['unknown' => 30, 'not_affected' => 4], $summary['verdict_counts']);
        self::assertSame(strlen($json), $summary['inventory_bytes']);
        self::assertSame(RuntimeAuditReportBuilder::MAX_REPORT_BYTES, $summary['inventory_byte_limit']);
        self::assertStringNotContainsString('secret', $stdout . $stderr);
        self::assertStringNotContainsString('8.3.6-0ubuntu0', $stdout . $stderr);
    }

    public function test_summary_requires_the_number_of_omitted_subjects(): void
    {
        [$exit, $stdout, $stderr] = $this->summarize(json_encode(self::inventory('3 secret'), JSON_THROW_ON_ERROR));

        self::assertNotSame(0, $exit);
        self::assertStringContainsString('Missing omitted subject count.', $stdout . $stderr);
        self::assertStringNotContainsString('secret', $stdout . $stderr);
    }

    /** @return array<string, mixed> */
    private static function inventory(mixed $omittedSubjects): array
    {
        $entries = [];
        foreach (['runtime.workers', 'advisory.assessment_targets', 'advisory.assessment-budget', '/srv/secret-app'] as $checkId) {
            $entries[] = ['check_id' => $checkId, 'status' => 'blocked', 'gap' => 'Not assessed: worker-1-1 in /srv/secret-app.'];
        }

        return [
            'report_schema_version' => '1.0',
            'summary' => [
                'web_worker_count' => 1,
                'assessment_count' => 34,
                'omitted_subject_count' => $omittedSubjects,
                'verdict_counts' => ['unknown' => 30, 'not_affected' => 4],
            ],
            'records' => [
                ['record_type' => 'observation', 'facts' => [['key' => 'packages.php', 'value' => '8.3.6-0ubuntu0 in /srv/secret-app']]],
                ['record_type' => 'coverage', 'entries' => $entries],
            ],
        ];
    }

    /** @return array{int, string, string} */
    private function summarize(string $inventoryJson): array
    {
        file_put_contents($this->directory . '/inventory.json', $inventoryJson);
        file_put_contents($this->directory . '/plan.json', '{"actions":[],"automatic_apply":false}');
        $process = proc_open(
            [PHP_BINARY, dirname(__DIR__, 2) . '/tools/host-dogfood/summarize.php', $this->directory . '/inventory.json', $this->directory . '/plan.json'],
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
        );
        self::assertIsResource($process);
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        self::assertIsString($stdout);
        self::assertIsString($stderr);
        fclose($pipes[1]);
        fclose($pipes[2]);

        return [proc_close($process), $stdout, $stderr];
    }
}
