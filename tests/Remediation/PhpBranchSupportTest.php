<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests\Remediation;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpRuntimeAudit\Advisories\AdvisoryCatalog;
use voku\PhpRuntimeAudit\Advisories\AdvisoryEvaluator;
use voku\PhpRuntimeAudit\Advisories\RuntimeAuditReportBuilder;
use voku\PhpRuntimeAudit\Remediation\RemediationPlan;
use voku\PhpRuntimeAudit\Remediation\RemediationPlanBuilder;
use voku\PhpRuntimeAudit\Remediation\RemediationReportMarkdownRenderer;
use voku\PhpRuntimeAudit\RuntimeInventory\FixtureProcessRunner;
use voku\PhpRuntimeAudit\RuntimeInventory\RuntimeInventoryCollector;

final class PhpBranchSupportTest extends TestCase
{
    /** @return iterable<string, array{string, string, string, ?string, string}> PHP version, UTC day of the plan, branch, last day of support, status */
    public static function upstreamBuilds(): iterable
    {
        yield 'more than 90 days before the last day' => ['8.2.37', '2026-10-01', '8.2', '2026-12-31', 'supported'];
        yield '90 days before the last day' => ['8.2.37', '2026-10-02', '8.2', '2026-12-31', 'ending'];
        yield 'the day before the last day' => ['8.2.37', '2026-12-30', '8.2', '2026-12-31', 'ending'];
        yield 'the last day' => ['8.2.37', '2026-12-31', '8.2', '2026-12-31', 'ending'];
        yield 'the day after the last day' => ['8.2.37', '2027-01-01', '8.2', '2026-12-31', 'ended'];
        yield 'a branch with a year left' => ['8.3.38', '2026-12-30', '8.3', '2027-12-31', 'supported'];
        yield 'a branch that no advisory lists' => ['8.1.34', '2026-12-30', '8.1', '2025-12-31', 'ended'];
        yield 'a branch without a date' => ['8.7.1', '2026-12-30', '8.7', null, 'unknown'];
    }

    #[DataProvider('upstreamBuilds')]
    public function test_an_upstream_build_gets_the_support_status_of_its_branch(string $version, string $today, string $branch, ?string $until, string $status): void
    {
        $plan = $this->plan($this->report('container-fpm-upstream', $version), $today);

        self::assertSame($today . 'T00:00:00Z', $plan->generatedAt);
        self::assertSame(
            array_map(static fn(string $subjectId): array => [
                'subject_id' => $subjectId,
                'branch' => $branch,
                'security_support_until' => $until,
                'status' => $status,
                'proven_upstream_build' => true,
            ], $this->subjectIds($plan)),
            $plan->toArray()['php_branch_support'],
        );
        self::assertCount(3, $plan->branchSupport);
    }

    public function test_a_distribution_package_is_not_called_an_upstream_build(): void
    {
        $plan = $this->plan($this->report('debian-fpm'), '2027-01-01');

        self::assertCount(5, $plan->branchSupport);
        foreach ($plan->branchSupport as $support) {
            self::assertSame('8.2', $support->branch);
            self::assertSame('ended', $support->status->value);
            self::assertFalse($support->provenUpstreamBuild);
        }
    }

    public function test_an_apache_module_without_a_version_is_unknown(): void
    {
        $status = [];
        foreach ($this->plan($this->report('ubuntu-apache'), '2026-12-30')->branchSupport as $support) {
            $status[strstr($support->subjectId, '-', true)][] = [$support->branch, $support->securitySupportUntil, $support->status->value];
        }

        self::assertSame([[null, null, 'unknown']], $status['apache']);
        self::assertSame([['8.3', '2027-12-31', 'supported'], ['8.3', '2027-12-31', 'supported']], $status['package']);
        self::assertSame([['8.3', '2027-12-31', 'supported']], $status['cli']);
    }

    /** @return iterable<string, array{string, mixed}> */
    public static function unreadableVersions(): iterable
    {
        yield 'missing' => ['worker.1.version', null];
        yield 'a list' => ['worker.1.version', ['8.3.38']];
        yield 'text' => ['worker.1.version', 'PHP 8.3.38'];
        yield 'a branch only' => ['worker.1.version', '8.3'];
        yield 'markup after the branch' => ['worker.1.version', '8.3.<b>'];
    }

    #[DataProvider('unreadableVersions')]
    public function test_a_version_that_is_not_readable_is_unknown(string $key, mixed $value): void
    {
        $report = $this->changeFact($this->report('container-fpm-upstream', '8.3.38'), $key, static fn(array $fact): array => [['value' => $value] + $fact]);

        self::assertSame([null, 'unknown', false], $this->workerSupport($report));
    }

    /** @return iterable<string, array{string, callable(array<mixed>): list<array<mixed>>}> fact to change, change */
    public static function contradictoryVersions(): iterable
    {
        $second = ['key' => 'worker.1.version', 'value' => '8.6.1'];
        yield 'a second version' => ['worker.1.version', static fn(array $fact): array => [$fact, ['fact_id' => 'fact.other'] + $second + $fact]];
        yield 'a second version before the first' => ['worker.1.version', static fn(array $fact): array => [['fact_id' => 'fact.other'] + $second + $fact, $fact]];
        yield 'a second version without a source' => ['worker.1.version', static fn(array $fact): array => [$fact, array_diff_key(['fact_id' => 'fact.other'] + $second + $fact, ['source_id' => true])]];
        yield 'a second version with the id of another fact' => ['worker.1.id', static fn(array $fact): array => [$fact, $second + $fact]];
        yield 'another fact with the id of the version' => ['worker.1.version', static fn(array $fact): array => [$fact, ['key' => 'worker.1.label'] + $fact]];
        yield 'a second item for the same subject' => ['worker.1.id', static fn(array $fact): array => [
            $fact,
            ['key' => 'worker.9.id', 'fact_id' => 'fact.other'] + $fact,
            ['key' => 'worker.9.version', 'value' => '8.6.1', 'fact_id' => 'fact.another'] + $fact,
        ]];
        // PHP turns the array key "123" into an integer.
        yield 'a second subject id before a fact with a numeric key' => ['worker.1.id', static fn(array $fact): array => [
            $fact,
            ['fact_id' => 'fact.other'] + $fact,
            ['key' => '123', 'fact_id' => 'fact.another'] + $fact,
        ]];
    }

    /** @param callable(array<mixed>): list<array<mixed>> $change */
    #[DataProvider('contradictoryVersions')]
    public function test_a_runtime_with_contradictory_evidence_is_unknown(string $key, callable $change): void
    {
        $report = $this->report('container-fpm-upstream', '8.3.38');
        self::assertSame(['8.3', 'supported', true], $this->workerSupport($report));

        self::assertSame([null, 'unknown', false], $this->workerSupport($this->changeFact($report, $key, $change)));
    }

    public function test_a_numeric_fact_key_does_not_stop_the_plan_for_an_apache_module(): void
    {
        $report = $this->report('ubuntu-apache');
        $changed = $this->changeFact($report, 'worker.1.id', static fn(array $fact): array => [
            $fact,
            ['fact_id' => 'fact.other'] + $fact,
            ['key' => '123', 'fact_id' => 'fact.another'] + $fact,
        ]);

        self::assertCount(count($this->plan($report, '2026-12-30')->actions), $this->plan($changed, '2026-12-30')->actions);
    }

    public function test_an_installed_package_is_never_called_an_upstream_build(): void
    {
        $report = $this->report('container-fpm-upstream', '8.2.37');
        $cli = $this->plan($report, '2027-01-01')->branchSupport[2]->subjectId;
        self::assertStringStartsWith('cli-', $cli);
        // An edited report: the CLI binary, with its whole upstream proof, presented as a package.
        $package = 'package-' . substr(hash('sha256', "php8.2-cli\0" . '8.2.37'), 0, 20);
        $edited = json_decode(str_replace($cli, $package, json_encode($report, JSON_THROW_ON_ERROR)), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($edited);
        $edited = $this->changeFact(array_filter($edited, is_string(...), ARRAY_FILTER_USE_KEY), 'packages.state', static fn(array $fact): array => [
            $fact,
            ['key' => 'package.0.name', 'value' => 'php8.2-cli', 'fact_id' => 'fact.name'] + $fact,
            ['key' => 'package.0.version', 'value' => '8.2.37', 'fact_id' => 'fact.version'] + $fact,
        ]);

        self::assertSame(
            ['subject_id' => $package, 'branch' => '8.2', 'security_support_until' => '2026-12-31', 'status' => 'ended', 'proven_upstream_build' => false],
            $this->plan($edited, '2027-01-01')->branchSupport[2]->toArray(),
        );
    }

    public function test_the_compared_day_is_the_utc_day(): void
    {
        $report = $this->report('container-fpm-upstream', '8.2.37');
        $plan = (new RemediationPlanBuilder(null, new DateTimeImmutable('2027-01-01T13:59:59+14:00')))->build($report);

        self::assertSame('2026-12-31T23:59:59Z', $plan->generatedAt);
        self::assertSame('ending', $plan->branchSupport[0]->status->value);
    }

    /** @return iterable<string, array{string, mixed}> */
    public static function brokenUpstreamProof(): iterable
    {
        yield 'a PHP-named package record' => ['packages.php_named_record_count', 1];
        yield 'a truncated package inventory' => ['packages.truncated', true];
        yield 'an incomplete package inventory' => ['packages.state', 'incomplete'];
        yield 'an rpm package database' => ['packages.manager', 'rpm'];
        yield 'a package inventory with records' => ['packages.inventory_count', 1];
        yield 'a version label that is not a plain release' => ['worker.1.version', '8.2.37-custom'];
        yield 'an assessment without a basis' => ['assessment_basis', null];
    }

    #[DataProvider('brokenUpstreamProof')]
    public function test_a_build_is_called_upstream_only_with_the_full_proof(string $key, mixed $value): void
    {
        $report = $this->report('container-fpm-upstream', '8.2.37');
        self::assertSame(['8.2', 'ended', true], $this->workerSupport($report));

        if ($key === 'assessment_basis') {
            $worker = $this->plan($report, '2027-01-01')->actions[0];
            $key = 'advisory.' . $worker->cve . '.' . $worker->subjectId . '.assessment_basis';
        }

        self::assertSame(['8.2', 'ended', false], $this->workerSupport($this->changeFact($report, $key, static fn(array $fact): array => [['value' => $value] + $fact])));
    }

    public function test_a_report_without_assessments_has_no_support_entries(): void
    {
        self::assertSame([], $this->plan(['records' => []], '2027-01-01')->toArray()['php_branch_support']);
        self::assertSame([], $this->plan([], '2027-01-01')->toArray()['php_branch_support']);
    }

    /** @return iterable<string, array{string, ?string, string, list<string>}> fixture, PHP version, UTC day of the plan, lines below the bottom line */
    public static function summaryLines(): iterable
    {
        yield 'upstream build before the last day' => ['container-fpm-upstream', '8.2.37', '2026-12-30', [
            '**PHP 8.2 support:** php.net ends security support for PHP 8.2 on 2026-12-31. 3 runtime subjects are upstream builds: plan the move to a supported PHP branch now.',
        ]];
        yield 'upstream build on the last day' => ['container-fpm-upstream', '8.2.37', '2026-12-31', [
            '**PHP 8.2 support:** php.net ends security support for PHP 8.2 on 2026-12-31. 3 runtime subjects are upstream builds: plan the move to a supported PHP branch now.',
        ]];
        yield 'upstream build after the last day' => ['container-fpm-upstream', '8.2.37', '2027-01-01', [
            '**PHP 8.2 support:** php.net ended security support for PHP 8.2 on 2026-12-31. 3 runtime subjects are upstream builds: move to a supported PHP branch, because php.net publishes no more fixes for this one.',
        ]];
        yield 'packages before the last day' => ['debian-fpm', null, '2026-12-30', [
            '**PHP 8.2 support:** php.net ends security support for PHP 8.2 on 2026-12-31. 5 runtime subjects are not proven to be upstream builds: after that day, fixes can only come from the distribution or package source. Confirm that it will still support PHP 8.2.',
        ]];
        yield 'packages after the last day' => ['debian-fpm', null, '2027-01-01', [
            '**PHP 8.2 support:** php.net ended security support for PHP 8.2 on 2026-12-31. 5 runtime subjects are not proven to be upstream builds: fixes can now only come from the distribution or package source. Confirm that it still supports PHP 8.2.',
        ]];
        yield 'supported branch' => ['container-fpm-upstream', '8.3.38', '2026-12-30', []];
        yield 'supported branch and a module without a version' => ['ubuntu-apache', null, '2026-12-30', [
            '**PHP support status unknown:** 1 of 4 runtime subjects. The report shows no clear PHP version for it, or this release has no support date for its branch. Unknown is not supported.',
        ]];
        yield 'branch without a date' => ['container-fpm-upstream', '8.7.1', '2026-12-30', [
            '**PHP support status unknown:** 3 of 3 runtime subjects. The report shows no clear PHP version for them, or this release has no support date for their branch. Unknown is not supported.',
        ]];
    }

    /** @param list<string> $expected */
    #[DataProvider('summaryLines')]
    public function test_the_summary_names_the_support_directly_below_the_bottom_line(string $fixture, ?string $version, string $today, array $expected): void
    {
        self::assertSame($expected, $this->supportLines($this->plan($this->report($fixture, $version), $today)));
    }

    public function test_a_host_without_an_identified_runtime_is_not_counted_as_one(): void
    {
        $root = sys_get_temp_dir() . '/pra-support-' . bin2hex(random_bytes(8));
        mkdir($root);
        file_put_contents($root . '/commands.json', '{"commands":{}}');
        try {
            $inventory = (new RuntimeInventoryCollector(new FixtureProcessRunner($root), $root, '2026-12-30T00:00:00Z'))->collect();
        } finally {
            unlink($root . '/commands.json');
            rmdir($root);
        }
        $plan = $this->plan((new RuntimeAuditReportBuilder())->build($inventory, (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load())), '2026-12-30');

        self::assertSame(['unknown'], array_map(static fn($support): string => $support->status->value, $plan->branchSupport));
        self::assertSame(
            ['**PHP support status unknown:** no runtime subject was identified, so its PHP branch is not known. Unknown is not supported.'],
            $this->supportLines($plan),
        );
    }

    public function test_one_line_per_branch_covers_upstream_and_other_builds(): void
    {
        $report = $this->report('container-fpm-upstream', '8.2.37');
        $cli = $this->plan($report, '2027-01-01')->branchSupport[2]->subjectId;
        self::assertStringStartsWith('cli-', $cli);
        $report = $this->changeFact($report, 'advisory.CVE-2026-109618.' . $cli . '.assessment_basis', static fn(array $fact): array => []);
        $report = $this->changeFact($report, 'worker.1.version', static fn(array $fact): array => [['value' => '8.1.34'] + $fact]);

        self::assertSame([
            '**PHP 8.1 support:** php.net ended security support for PHP 8.1 on 2025-12-31. 1 runtime subject is an upstream build: move to a supported PHP branch, because php.net publishes no more fixes for this one.',
            '**PHP 8.2 support:** php.net ended security support for PHP 8.2 on 2026-12-31. 1 runtime subject is an upstream build: move to a supported PHP branch, because php.net publishes no more fixes for this one. 1 runtime subject is not proven to be an upstream build: fixes can now only come from the distribution or package source. Confirm that it still supports PHP 8.2.',
        ], $this->supportLines($this->plan($report, '2027-01-01')));
    }

    /** @return list<string> the lines between the bottom line and the summary table */
    private function supportLines(RemediationPlan $plan): array
    {
        $lines = explode("\n", (new RemediationReportMarkdownRenderer())->render($plan));
        $start = array_key_first(array_filter($lines, static fn(string $line): bool => str_starts_with($line, '**Bottom line:**')));
        $end = array_key_first(array_filter($lines, static fn(string $line): bool => str_starts_with($line, '| Runtime subject |')));
        self::assertIsInt($start);
        self::assertIsInt($end);
        $between = array_slice($lines, $start + 1, $end - $start - 1);
        $support = array_values(array_filter($between, static fn(string $line): bool => $line !== ''));
        // Each line is its own Markdown paragraph.
        self::assertSame(['', ...array_merge(...array_map(static fn(string $line): array => [$line, ''], $support))], $between);

        return $support;
    }

    /** @param array<string, mixed> $report */
    private function plan(array $report, string $today): RemediationPlan
    {
        return (new RemediationPlanBuilder(null, new DateTimeImmutable($today . 'T00:00:00Z')))->build($report);
    }

    /** @return list<string> */
    private function subjectIds(RemediationPlan $plan): array
    {
        return array_values(array_unique(array_map(static fn($action): string => $action->subjectId, $plan->actions)));
    }

    /**
     * @param array<string, mixed> $report
     * @return array{?string, string, bool} branch, status and proven upstream build of the FPM worker on 2027-01-01
     */
    private function workerSupport(array $report): array
    {
        foreach ($this->plan($report, '2027-01-01')->branchSupport as $support) {
            if (str_starts_with($support->subjectId, 'worker-')) {
                return [$support->branch, $support->status->value, $support->provenUpstreamBuild];
            }
        }

        self::fail('The report has no FPM worker.');
    }

    /** @return array<string, mixed> */
    private function report(string $fixture, ?string $version = null): array
    {
        $root = dirname(__DIR__) . '/fixtures/runtime/' . $fixture;
        $commands = file_get_contents($root . '/commands.json');
        self::assertIsString($commands);
        // The fixture runner reads only commands.json, so the filesystem evidence stays the fixture's own.
        $runnerRoot = sys_get_temp_dir() . '/pra-support-' . bin2hex(random_bytes(8));
        mkdir($runnerRoot);
        file_put_contents($runnerRoot . '/commands.json', $version === null ? $commands : str_replace('8.3.36', $version, $commands));
        try {
            $inventory = (new RuntimeInventoryCollector(new FixtureProcessRunner($runnerRoot), $root, '2026-12-30T00:00:00Z'))->collect();
        } finally {
            unlink($runnerRoot . '/commands.json');
            rmdir($runnerRoot);
        }

        return (new RuntimeAuditReportBuilder())->build($inventory, (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load()));
    }

    /**
     * @param array<string, mixed> $report
     * @param callable(array<mixed>): list<array<mixed>> $change
     * @return array<string, mixed>
     */
    private function changeFact(array $report, string $key, callable $change): array
    {
        $changed = 0;
        $records = [];
        foreach (is_array($report['records'] ?? null) ? $report['records'] : [] as $record) {
            if (is_array($record) && is_array($record['facts'] ?? null)) {
                $facts = [];
                foreach ($record['facts'] as $fact) {
                    if (is_array($fact) && ($fact['key'] ?? null) === $key) {
                        ++$changed;
                        array_push($facts, ...$change($fact));
                    } else {
                        $facts[] = $fact;
                    }
                }
                $record['facts'] = $facts;
            }
            $records[] = $record;
        }
        self::assertSame(1, $changed, 'The report states ' . $key . ' once.');

        return ['records' => $records] + $report;
    }
}
