<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests\Remediation;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpRuntimeAudit\Advisories\AdvisoryCatalog;
use voku\PhpRuntimeAudit\Advisories\AdvisoryEvaluator;
use voku\PhpRuntimeAudit\Advisories\RuntimeAuditReportBuilder;
use voku\PhpRuntimeAudit\Remediation\RemediationAction;
use voku\PhpRuntimeAudit\Remediation\RemediationActionKind;
use voku\PhpRuntimeAudit\Remediation\RemediationPlan;
use voku\PhpRuntimeAudit\Remediation\RemediationPlanBuilder;
use voku\PhpRuntimeAudit\Remediation\RemediationReportMarkdownRenderer;
use voku\PhpRuntimeAudit\RuntimeInventory\FixtureProcessRunner;
use voku\PhpRuntimeAudit\RuntimeInventory\RuntimeInventoryCollector;

/**
 * What REPORT.md must keep while it stays short: every runtime subject, every advisory, every
 * different proposal, and the settings that help until the update.
 *
 * @phpstan-import-type RuntimeInventory from RuntimeInventoryCollector
 * @phpstan-import-type OpenMitigation from RemediationPlan
 */
final class RemediationReportLayoutTest extends TestCase
{
    /** @return iterable<string, array{string, int, int}> fixture, extra packages, most lines */
    public static function hosts(): iterable
    {
        foreach (glob(dirname(__DIR__) . '/fixtures/runtime/*/commands.json') ?: [] as $file) {
            // The RHEL host with two pools has the most sections: upgrade, review, no verdict, not affected and fixed.
            $name = basename(dirname($file));
            yield $name => [$name, 0, $name === 'rhel10-fpm-pool-override' ? 230 : 210];
        }
        // The fixture has 5 subjects.
        yield 'a host with 42 subjects' => ['debian-fpm', 37, 250];
    }

    #[DataProvider('hosts')]
    public function test_the_report_is_short_and_still_names_every_subject_and_advisory(string $fixture, int $extraPackages, int $mostLines): void
    {
        $plan = $this->planFor($fixture, $extraPackages);
        $markdown = (new RemediationReportMarkdownRenderer())->render($plan);

        self::assertLessThanOrEqual($mostLines, substr_count($markdown, "\n"));

        $details = self::section($markdown, 'Details');
        $subjects = array_unique(array_column($plan->actions, 'subjectId'));
        if ($extraPackages > 0) {
            self::assertCount(5 + $extraPackages, $subjects);
            self::assertCount(5 + $extraPackages, array_unique(array_column($plan->actions, 'subjectLabel')), 'every subject has a name of its own');
        }
        foreach ($subjects as $subject) {
            self::assertStringContainsString('`' . $subject . '`', $details);
        }

        $rows = self::rows(self::section($markdown, 'Advisories'));
        self::assertSame(array_values(array_unique(array_column($plan->actions, 'cve'))), array_column($rows, 0), 'every advisory has one row');
        foreach ($rows as $row) {
            $actions = array_values(array_filter($plan->actions, static fn(RemediationAction $action): bool => $action->cve === $row[0]));
            self::assertSame($actions[0]->advisoryTitle, stripslashes($row[1]));
            foreach ($actions as $action) {
                $version = $action->upgradeTo ?? $action->fixedBuild;
                self::assertTrue($version === null || in_array($version, explode(', ', stripslashes($row[2])), true), $row[0] . ' names the version its proposals name');
            }
            self::assertSame(count($subjects), array_sum(array_map(intval(...), array_slice($row, 3, 5))), 'the five counts cover every subject');
            self::assertSame((string) $actions[0]->sourceUrl, stripslashes($row[8]));
        }
    }

    /** @return iterable<string, array{string, list<string>, string}> fixture, builds in the plan, build in REPORT.md */
    public static function packageUpgrades(): iterable
    {
        yield 'RHEL 10' => ['rhel10-fpm', ['8.3.37-1.el10_3', '8.3.38-1.el10_3'], '8.3.38-1.el10_3'];
    }

    /** @param list<string> $builds */
    #[DataProvider('packageUpgrades')]
    public function test_the_report_names_the_newest_build_that_the_package_needs(string $fixture, array $builds, string $newest): void
    {
        $plan = $this->planFor($fixture);
        $upgrades = array_filter($plan->actions, static fn(RemediationAction $action): bool => $action->kind === RemediationActionKind::UpgradePackage);

        self::assertSame($builds, array_values(array_unique(array_column($upgrades, 'fixedBuild'))));
        self::assertStringContainsString('Upgrade the vendor PHP package to ' . $newest . ' or later (24 advisories)', stripslashes((new RemediationReportMarkdownRenderer())->render($plan)));
    }

    /** @return iterable<string, array{RemediationAction, string, int, int}> the second subject's action, what only it says, sections, entries */
    public static function pairs(): iterable
    {
        $second = ['subjectId' => 'cli-bbbb', 'evidenceIds' => ['fact.b']];
        yield 'nothing' => [self::action(...$second), '', 1, 1];
        yield 'reason' => [self::action(...$second, reason: 'Another reason.'), 'Another reason.', 1, 2];
        yield 'advisory' => [self::action(...$second, cve: 'CVE-2024-0002'), 'CVE-2024-0002', 1, 2];
        yield 'configuration review' => [self::action(...$second, configurationReview: true), '**Configuration review required:** CVE-2024-0001', 1, 2];
        yield 'action' => [self::action(...$second, action: 'Do something else.'), 'Do something else.', 2, 2];
        yield 'prerequisites' => [self::action(...$second, prerequisites: ['Take a backup.', 'Call the owner.']), 'Call the owner.', 2, 2];
        yield 'risk' => [self::action(...$second, risk: 'Another risk.'), 'Another risk.', 2, 2];
        yield 'rollback' => [self::action(...$second, rollback: 'Another way back.'), 'Another way back.', 2, 2];
        yield 'check' => [self::action(...$second, verification: 'Another check.'), 'Another check.', 2, 2];
        yield 'unknowns' => [self::action(...$second, unknowns: ['Something else.']), 'Something else.', 2, 2];
        yield 'maintenance window' => [self::action(...$second, maintenanceWindowRequired: false), 'likely needed: no', 2, 2];
        yield 'kind' => [self::action(...$second, kind: RemediationActionKind::InvestigateConfiguration), '`investigate_configuration`', 2, 2];
    }

    #[DataProvider('pairs')]
    public function test_two_subjects_share_only_what_is_the_same_for_both(RemediationAction $second, string $difference, int $sections, int $entries): void
    {
        $markdown = self::render([self::action(), $second]);

        self::assertSame($sections, substr_count($markdown, "\n### "));
        self::assertSame($entries, substr_count($markdown, "\n**Applies to:** "));
        foreach (['`cli-aaaa`', '`cli-bbbb`', '`fact.a`', '`fact.b`', $difference] as $expected) {
            self::assertStringContainsString($expected, self::section($markdown, 'Details'));
        }
    }

    public function test_equal_summary_rows_are_merged_and_long_ones_point_to_the_details(): void
    {
        $actions = [];
        foreach (['PHP CLI A', 'PHP CLI A', 'PHP CLI B', 'PHP CLI C', 'PHP CLI D', 'PHP CLI E', 'PHP CLI E'] as $index => $label) {
            $actions[] = self::action(subjectId: 'cli-' . $index, subjectLabel: $label);
        }
        $markdown = self::render($actions);

        self::assertStringContainsString("|\n| 2 × PHP CLI A, PHP CLI B, PHP CLI C and 3 more (see Details) | 1 | 0 | 0 | 0 | ", $markdown);
        self::assertStringContainsString("\n**Applies to:** 2 × PHP CLI A (`cli-0`, `cli-1`), PHP CLI B (`cli-2`), PHP CLI C (`cli-3`), PHP CLI D (`cli-4`), 2 × PHP CLI E (`cli-5`, `cli-6`)\n", $markdown);
        self::assertStringContainsString('**Bottom line:** 7 of 7 runtime subjects need an upgrade.', $markdown);
        // "and 1 more" would be no shorter than the name itself.
        self::assertStringContainsString("|\n| 2 × PHP CLI A, PHP CLI B, PHP CLI C, PHP CLI D | 1 | 0 | 0 | 0 | ", self::render(array_slice($actions, 0, 5)));
    }

    public function test_an_advisory_names_the_fixed_version_of_every_subject(): void
    {
        $markdown = self::render([
            self::action(upgradeTo: '8.2.37'),
            self::action(subjectId: 'cli-bbbb', upgradeTo: '8.3.38'),
            self::action(subjectId: 'cli-cccc', upgradeTo: '8.2.37'),
            self::action(subjectId: 'cli-dddd', kind: RemediationActionKind::NoActionRequired),
        ]);

        self::assertStringContainsString("\n| CVE-2024-0001 | Title | 8.2.37, 8.3.38 | 3 | 0 | 0 | 0 | 1 |  |\n", $markdown);
        self::assertStringContainsString("\n| CVE-2024-0001 | Title |  | 0 | 0 | 0 | 0 | 1 |  |\n", self::render([self::action(kind: RemediationActionKind::NoActionRequired)]));
        // An empty cell beside a source would look like "no fix exists".
        self::assertMatchesRegularExpression('/^\| CVE-2026-129474 \| [^|]+ \| see source \| 0 \| 0 \| 0 \| 5 \| 0 \| https:/m', self::render($this->planFor('debian-fpm-vulnerable')->actions));
    }

    public function test_an_open_question_about_one_advisory_is_asked_once_for_all_of_them(): void
    {
        $about = static fn(string $cve): RemediationAction => self::action(cve: $cve, unknowns: ['Which PHP is used.', 'Whether this host is affected by ' . $cve . ' at all.']);

        self::assertStringContainsString("\n- **Still unknown:**\n  - Which PHP is used.\n  - Whether this host is affected by any of these advisories at all.\n- ", self::render([$about('CVE-2024-0001'), $about('CVE-2024-0002')]));
        self::assertStringContainsString("\n  - Whether this host is affected by CVE-2024-0001 at all.\n", self::render([$about('CVE-2024-0001')]));
    }

    public function test_more_evidence_than_shown_is_counted(): void
    {
        $ids = array_map(static fn(int $index): string => 'fact.x' . $index, range(1, 8));
        $markdown = self::render([self::action(evidenceIds: [...$ids, 'fact.advisory.CVE-2024-0001.a', 'fact.advisory.CVE-2024-0001.b'])]);

        self::assertStringContainsString('`fact.x6`, 2 more in the JSON plan, 2 facts about single advisories (`fact.advisory.<CVE>.*`) in the JSON plan', $markdown);
        self::assertStringNotContainsString('fact.x7', $markdown);
    }

    public function test_the_settings_to_review_are_never_cut(): void
    {
        $ids = array_map(static fn(int $index): string => 'fact.x' . $index, range(1, 8));
        $settings = array_map(static fn(int $index): string => 'fact.configuration.target.' . $index . '.fpm.session.serialize_handler', range(1, 8));
        $actions = [];
        foreach ($settings as $index => $setting) {
            $actions[] = self::action(subjectId: 'worker-' . $index, evidenceIds: [...$ids, $setting], configurationReview: true);
        }

        self::assertStringContainsString(
            "\n- **Evidence:** `" . implode('`, `', [...$settings, ...array_slice($ids, 0, 6)]) . "`, 2 more in the JSON plan\n",
            self::render($actions),
        );
    }

    public function test_an_id_without_visible_text_does_not_open_inline_code(): void
    {
        $markdown = self::render([self::action(subjectId: "\x01", evidenceIds: ["\x01", 'fact.a'])]);

        self::assertStringNotContainsString('``', $markdown);
        self::assertStringContainsString('(`(empty)`)', $markdown);
        self::assertStringContainsString('`(empty)`, `fact.a`', $markdown);
    }

    public function test_reasons_from_an_edited_report_keep_their_text_and_advisories(): void
    {
        $note = 'Configuration exposure (assessed separately): Same.';
        $markdown = self::render([
            self::action(reason: '123'),
            self::action(reason: $note, cve: 'CVE-2024-0002'),
            self::action(reason: 'Other. ' . $note, cve: 'CVE-2024-0003'),
        ]);

        foreach (['CVE-2024-0001: 123', 'CVE-2024-0002: ', 'CVE-2024-0003: '] as $expected) {
            self::assertStringContainsString("\n  - " . $expected, $markdown);
        }
    }

    public function test_the_mitigations_of_open_advisories_are_shown_with_the_most_effective_first(): void
    {
        $catalog = AdvisoryCatalog::load();
        $plan = $this->planFor('container-fpm-upstream');
        $open = [];
        foreach ($plan->actions as $action) {
            if (!in_array($action->kind, [RemediationActionKind::NoActionRequired, RemediationActionKind::NotAffected], true)) {
                $open[$action->cve] = true;
            }
        }
        $expected = [];
        $meanings = ['blocks-described-vector' => 'removes the described problem', 'required-for-explicit-enable' => 'needed even after the update', 'partial' => 'only limits the problem'];
        $fixed = 0;
        $leftOut = [];
        foreach ($meanings as $effect => $meaning) {
            foreach ($catalog->advisories as $advisory) {
                foreach ($advisory['mitigations'] as $mitigation) {
                    self::assertArrayHasKey($mitigation['effect'], $meanings);
                    if ($mitigation['effect'] === $effect) {
                        // The fixture has PHP-FPM and the command line of PHP 8.3.
                        $fits = !in_array($mitigation['php_since'], ['8.4', '8.5', '8.6'], true) && in_array($mitigation['sapis'], [[], ['fpm']], true);
                        match (true) {
                            !isset($open[$advisory['cve']]) => ++$fixed,
                            $fits => $expected[] = [$mitigation['setting'], $mitigation['value'], self::limit($mitigation), $meaning, $advisory['cve']],
                            default => $leftOut[] = $mitigation['setting'],
                        };
                    }
                }
            }
        }
        self::assertGreaterThan(0, $fixed, 'the fixture has an advisory that is fixed for every subject');

        $section = self::section((new RemediationReportMarkdownRenderer())->render($plan), 'Settings that help until you have updated');
        self::assertSame($expected, array_map(static fn(array $row): array => array_map(stripslashes(...), $row), self::rows($section)));
        self::assertStringContainsString('They do not replace the update, and this list does not say what is already set on this server.', $section);

        self::assertCount(count($expected), $plan->mitigations);
        self::assertSame($plan->mitigations, $plan->toArray()['mitigations']);
        self::assertSame(['cve', 'setting', 'value', 'effect', 'php_since', 'sapis', 'source_url'], array_keys($plan->mitigations[0]));
        self::assertSame(['cgi.fix_pathinfo', 'ignore_user_abort'], $leftOut);
        self::assertSame($leftOut, array_column($plan->mitigationsLeftOut, 'setting'));
        self::assertSame($plan->mitigationsLeftOut, $plan->toArray()['mitigations_left_out']);
        self::assertStringContainsString("\nLeft out, because no PHP found here both fits and still needs them: cgi.fix_pathinfo (php-cgi), ignore_user_abort (Apache module). ", stripslashes($section));
    }

    /** @param array{php_since: string|null, sapis: list<string>, ...} $mitigation */
    private static function limit(array $mitigation): string
    {
        return implode(', ', [
            ...array_map(static fn(string $sapi): string => ['fpm' => 'PHP-FPM', 'apache' => 'Apache module', 'cgi' => 'php-cgi'][$sapi], $mitigation['sapis']),
            ...($mitigation['php_since'] === null ? [] : ['PHP ' . $mitigation['php_since'] . ' or later']),
        ]);
    }

    /** @return iterable<string, array{string, list<string>, list<string>}> fixture, settings that are shown, settings that are left out */
    public static function settingsPerHost(): iterable
    {
        $fpm = ['pm.max_requests', 'pm.status_path', 'catch_workers_output', 'request_terminate_timeout', 'emergency_restart_threshold', 'nginx fastcgi_keep_conn / Apache mod_proxy_fcgi enablereuse'];
        yield 'PHP-FPM 8.2 on Debian' => ['debian-fpm', [...array_diff($fpm, ['pm.max_requests']), 'opcache.jit', 'opcache.enable'], ['fatal_error_backtraces', 'cgi.fix_pathinfo', 'ignore_user_abort']];
        // Red Hat's php package is the Apache module and its php-cli package has php-cgi too, so neither is ruled out.
        yield 'PHP-FPM 8.3 on RHEL' => ['rhel10-fpm', [...$fpm, 'cgi.fix_pathinfo', 'ignore_user_abort'], ['fatal_error_backtraces']];
        yield 'PHP-FPM 8.5' => ['debian-php85-fpm', [...$fpm, 'fatal_error_backtraces', 'zend.exception_ignore_args'], ['cgi.fix_pathinfo', 'ignore_user_abort']];
        yield 'Apache module whose version is unknown' => ['ubuntu-apache', ['ignore_user_abort', 'fatal_error_backtraces', 'zend.exception_ignore_args', 'opcache.jit'], ['cgi.fix_pathinfo']];
        yield 'a worker whose version is unknown' => ['deleted-worker', [...$fpm, 'fatal_error_backtraces', 'zend.exception_ignore_args'], ['cgi.fix_pathinfo', 'ignore_user_abort']];
    }

    /**
     * @param list<string> $shown
     * @param list<string> $leftOut
     */
    #[DataProvider('settingsPerHost')]
    public function test_a_setting_is_shown_only_where_the_php_version_and_kind_can_use_it(string $fixture, array $shown, array $leftOut): void
    {
        $plan = $this->planFor($fixture);
        $section = self::section((new RemediationReportMarkdownRenderer())->render($plan), 'Settings that help until you have updated');
        $rows = array_map(stripslashes(...), array_column(self::rows($section), 0));

        self::assertSame([], array_diff($shown, $rows));
        self::assertSame([], array_intersect($leftOut, $rows));
        self::assertSame([], array_diff($leftOut, array_column($plan->mitigationsLeftOut, 'setting')));
        foreach ($leftOut as $setting) {
            self::assertStringContainsString($setting, stripslashes(substr($section, (int) strpos($section, "\nLeft out, "))));
        }
    }

    public function test_a_host_that_can_use_no_setting_gets_the_left_out_line_without_a_table(): void
    {
        $leftOut = ['cve' => 'CVE-2024-0001', 'setting' => 'cgi.fix_pathinfo', 'value' => '0', 'effect' => 'partial', 'php_since' => '8.5', 'sapis' => ['cgi'], 'source_url' => 'https://example.com/'];
        $section = self::section((new RemediationReportMarkdownRenderer())->render(new RemediationPlan('2026-12-30T00:00:00+00:00', null, [self::action()], [], mitigationsLeftOut: [$leftOut])), 'Settings that help until you have updated');

        self::assertStringNotContainsString('|', $section);
        self::assertStringContainsString('still needs them: cgi.fix_pathinfo (php-cgi, PHP 8.5 or later).', stripslashes($section));
    }

    public function test_a_setting_in_the_table_is_not_called_left_out(): void
    {
        $setting = ['cve' => 'CVE-2024-0001', 'setting' => 'opcache.jit', 'value' => 'disable', 'effect' => 'partial', 'php_since' => null, 'sapis' => ['fpm'], 'source_url' => 'https://example.com/'];
        $leftOut = [[...$setting, 'cve' => 'CVE-2024-0002', 'sapis' => ['cgi']], [...$setting, 'setting' => 'cgi.fix_pathinfo', 'sapis' => ['cgi']]];
        $plan = new RemediationPlan('2026-12-30T00:00:00+00:00', null, [self::action()], [], mitigations: [$setting], mitigationsLeftOut: $leftOut);
        $section = self::section((new RemediationReportMarkdownRenderer())->render($plan), 'Settings that help until you have updated');

        self::assertCount(1, self::rows($section));
        self::assertStringContainsString('still needs them: cgi.fix_pathinfo (php-cgi).', stripslashes($section));
    }

    public function test_a_not_affected_subject_gets_no_check_and_no_approval(): void
    {
        $markdown = self::render([self::action(kind: RemediationActionKind::NotAffected, reason: 'Not this branch.')]);

        self::assertStringContainsString("\n### 1. Not affected, no action: 1 runtime subject\n", $markdown);
        self::assertStringContainsString("\n- **Why:** Not this branch.\n", $markdown);
        self::assertStringNotContainsString('**Check afterwards:**', $markdown);
        self::assertStringNotContainsString('**Approval:**', $markdown);
        self::assertStringContainsString("\n| CVE-2024-0001 | Title |  | 0 | 0 | 0 | 1 | 0 |  |\n", $markdown);
    }

    public function test_an_advisory_that_is_open_for_one_subject_keeps_its_mitigations(): void
    {
        $plan = $this->planFor('rhel10-fpm');
        $fixed = [];
        foreach ($plan->actions as $action) {
            if ($action->cve === 'CVE-2026-109618') {
                $fixed[] = $action->kind === RemediationActionKind::NoActionRequired;
            }
        }

        self::assertContains(true, $fixed);
        self::assertContains(false, $fixed);
        self::assertContains('CVE-2026-109618', array_column($plan->mitigations, 'cve'));
    }

    public function test_without_mitigations_there_is_no_empty_table(): void
    {
        self::assertStringNotContainsString('Settings that help', self::render([self::action()]));
    }

    public function test_mitigations_come_from_the_catalog_and_never_from_the_report(): void
    {
        $report = $this->reportFor('debian-fpm');
        $forged = ['cve' => 'CVE-2026-109618', 'setting' => 'forged_setting', 'value' => 'forged', 'effect' => 'partial', 'source_url' => 'https://example.com/'];
        $report['mitigations'] = [$forged];
        self::assertIsArray($report['records']);
        foreach ($report['records'] as $index => $record) {
            self::assertIsArray($record);
            $report['records'][$index] = [...$record, 'mitigations' => [$forged]];
        }
        $path = sys_get_temp_dir() . '/pra-catalog-' . bin2hex(random_bytes(8)) . '.json';
        $bundled = (string) file_get_contents(dirname(__DIR__, 2) . '/resources/advisories/php2shell/v1.json');
        self::assertSame(1, substr_count($bundled, '"setting": "opcache.enable"'));
        file_put_contents($path, str_replace('"setting": "opcache.enable"', '"setting": "from.the.catalog"', $bundled));
        try {
            $plan = (new RemediationPlanBuilder(AdvisoryCatalog::load($path)))->build($report);
        } finally {
            unlink($path);
        }

        $settings = array_column($plan->mitigations, 'setting');
        self::assertContains('from.the.catalog', $settings);
        self::assertNotContains('opcache.enable', $settings);
        self::assertNotContains('forged_setting', $settings);
        self::assertStringNotContainsString('forged', (new RemediationReportMarkdownRenderer())->render($plan));
    }

    /** @return iterable<string, array{string, int, bool}> process name, number of processes, warning expected */
    public static function processCounts(): iterable
    {
        yield 'as many workers as are read' => ['php-fpm8.2', 16, false];
        yield 'one worker more' => ['php-fpm8.2', 17, true];
        yield 'one process more than are looked at' => ['sh', 4097, true];
    }

    #[DataProvider('processCounts')]
    public function test_a_host_with_more_processes_than_are_read_gets_a_warning(string $name, int $processes, bool $warned): void
    {
        $root = sys_get_temp_dir() . '/pra-processes-' . bin2hex(random_bytes(8));
        self::assertTrue(mkdir($root . '/proc', 0700, true));
        try {
            for ($pid = 1; $pid <= $processes; ++$pid) {
                mkdir($root . '/proc/' . $pid);
                file_put_contents($root . '/proc/' . $pid . '/comm', $name . "\n");
            }
            $inventory = (new RuntimeInventoryCollector(new FixtureProcessRunner(dirname(__DIR__) . '/fixtures/runtime/debian-fpm'), $root, '2026-10-25T00:00:00Z'))->collect();
        } finally {
            for ($pid = 1; $pid <= $processes; ++$pid) {
                unlink($root . '/proc/' . $pid . '/comm');
                rmdir($root . '/proc/' . $pid);
            }
            rmdir($root . '/proc');
            rmdir($root);
        }
        $catalog = AdvisoryCatalog::load();
        $plan = (new RemediationPlanBuilder($catalog))->build((new RuntimeAuditReportBuilder())->build($inventory, (new AdvisoryEvaluator())->evaluate($inventory, $catalog)));

        $warning = 'Not every process was read: the audit reads at most 16 PHP-FPM and Apache processes and stops looking after 4096 processes in total. Further ones are neither assessed nor counted, so another PHP version may run unseen (runtime.workers).';
        self::assertSame($warned, in_array($warning, $plan->warnings, true));
        self::assertSame($warned, str_contains((new RemediationReportMarkdownRenderer())->render($plan), "\n- " . $warning . "\n"), 'the whole warning reaches REPORT.md');
    }

    public function test_the_plan_keeps_every_rationale_complete(): void
    {
        $report = $this->reportFor('debian-fpm-vulnerable');
        $plan = (new RemediationPlanBuilder())->build($report);
        $rationales = [];
        self::assertIsArray($report['records']);
        foreach ($report['records'] as $record) {
            if (is_array($record) && ($record['record_type'] ?? null) === 'assessment') {
                self::assertIsString($record['record_id']);
                self::assertIsString($record['rationale']);
                self::assertNotSame('', $record['rationale']);
                $rationales[$record['record_id']] = $record['rationale'];
            }
        }
        self::assertCount(count($plan->actions), $rationales);
        self::assertNotSame([], array_filter($rationales, static fn(string $rationale): bool => strlen($rationale) > 1024));
        foreach ($plan->actions as $action) {
            self::assertTrue(str_ends_with($action->why, $rationales['assessment:' . $action->cve . ':' . $action->subjectId]), $action->actionId);
        }

        $longest = str_repeat('ä', 2000);
        foreach ($report['records'] as $index => $record) {
            if (is_array($record) && ($record['record_type'] ?? null) === 'assessment') {
                $report['records'][$index] = [...$record, 'rationale' => $longest];
            }
        }
        self::assertStringEndsWith($longest, (new RemediationPlanBuilder())->build($report)->actions[0]->why);
    }

    /** @return iterable<string, array{string}> how a hostile text starts */
    public static function hostileStarts(): iterable
    {
        foreach (['', '# ', '- ', '> ', '1. ', '| ', '```', "\n\n## "] as $start) {
            yield json_encode($start, JSON_THROW_ON_ERROR) => [$start];
        }
    }

    #[DataProvider('hostileStarts')]
    public function test_hostile_text_cannot_change_the_structure_of_the_report(string $start): void
    {
        $hostile = $start . "x | \n\n# Heading\n- item\r\n```\n<script>alert(1)</script> [a](javascript:x) `code` **bold** |---| \x1B[31m";
        $actions = static fn(string $text): array => [
            self::action(subjectLabel: $text . 'A', advisoryTitle: $text, reason: $text . 'A', evidenceIds: [$text], upgradeTo: $text),
            self::action(subjectLabel: $text . 'A', reason: $text . 'B', cve: 'CVE-2024-0002'),
            self::action(subjectId: $text, subjectLabel: $text . 'B', reason: $text, prerequisites: [$text, $text . 'B'], cve: 'CVE-2024-0002'),
            self::action(subjectId: 'cli-cccc', kind: RemediationActionKind::AwaitVendorEvidence, subjectLabel: $text . 'C', why: $text, reason: null),
        ];
        $mitigations = static fn(string $text): array => [
            ['cve' => 'CVE-2024-0001', 'setting' => $text, 'value' => $text, 'effect' => $text, 'php_since' => $text, 'sapis' => [$text], 'source_url' => 'https://example.com/'],
        ];

        self::assertSame(
            self::structure(self::render($actions('plain'), $mitigations('plain'))),
            self::structure(self::render($actions($hostile), $mitigations($hostile))),
        );
    }

    /**
     * What a Markdown reader sees as structure: per line its block type and the unescaped characters
     * that end a cell, open a tag, a link or code.
     *
     * @return list<string>
     */
    private static function structure(string $markdown): array
    {
        self::assertStringNotContainsString("\x1B", $markdown);
        $lines = [];
        foreach (explode("\n", $markdown) as $line) {
            preg_match('/\A(?:#+ |(?:  )?- |\||\*\*|)(?:#+ |[-+*>] ?|[0-9]+[.)] |```)?/', $line, $block);
            // Backslash escapes mean nothing inside code, so code goes first.
            $text = (string) preg_replace('/(?<!\\\\)`[^`]*`/', '<code>', $line);
            $text = (string) preg_replace('/\\\\./', '', $text);
            $lines[] = ($block[0] ?? '') . ' ' . preg_replace('/[^|<>\[\]`*]/', '', $text);
        }

        return $lines;
    }

    /**
     * @param list<string> $evidenceIds
     * @param list<string> $prerequisites
     * @param list<string> $unknowns
     */
    private static function action(
        string $subjectId = 'cli-aaaa',
        string $subjectLabel = 'PHP CLI',
        string $cve = 'CVE-2024-0001',
        string $advisoryTitle = 'Title',
        RemediationActionKind $kind = RemediationActionKind::UpgradePackage,
        string $why = 'Why.',
        array $evidenceIds = ['fact.a'],
        array $prerequisites = ['Take a backup.'],
        string $action = 'Upgrade.',
        string $risk = 'A risk.',
        string $rollback = 'A way back.',
        string $verification = 'A check.',
        array $unknowns = ['Something.'],
        bool $maintenanceWindowRequired = true,
        ?string $reason = 'A reason.',
        ?string $upgradeTo = null,
        bool $configurationReview = false,
    ): RemediationAction {
        return new RemediationAction(
            'action',
            $subjectId,
            $subjectLabel,
            $cve,
            $advisoryTitle,
            $kind,
            $why,
            $evidenceIds,
            $prerequisites,
            $action,
            $risk,
            $rollback,
            $verification,
            $unknowns,
            $maintenanceWindowRequired,
            $reason,
            upgradeTo: $upgradeTo,
            configurationReview: $configurationReview,
        );
    }

    /**
     * @param list<RemediationAction> $actions
     * @param list<OpenMitigation> $mitigations
     */
    private static function render(array $actions, array $mitigations = []): string
    {
        return (new RemediationReportMarkdownRenderer())->render(new RemediationPlan('2026-12-30T00:00:00+00:00', null, $actions, [], mitigations: $mitigations));
    }

    private static function section(string $markdown, string $title): string
    {
        $start = strpos($markdown, "\n## " . $title . "\n");
        self::assertIsInt($start, $title);
        $end = strpos($markdown, "\n## ", $start + 1);

        return $end === false ? substr($markdown, $start) : substr($markdown, $start, $end - $start);
    }

    /** @return list<list<string>> the cells of each table row below the header */
    private static function rows(string $section): array
    {
        $rows = [];
        foreach (explode("\n", $section) as $line) {
            if (str_starts_with($line, '| ')) {
                $rows[] = array_map(trim(...), array_slice(preg_split('/(?<!\\\\)\|/', $line) ?: [], 1, -1));
            }
        }

        return array_slice($rows, 1);
    }

    private function planFor(string $fixture, int $extraPackages = 0): RemediationPlan
    {
        return (new RemediationPlanBuilder(null, new \DateTimeImmutable('2026-12-30T00:00:00Z')))->build($this->reportFor($fixture, $extraPackages));
    }

    /** @return array<string, mixed> */
    private function reportFor(string $fixture, int $extraPackages = 0): array
    {
        $root = dirname(__DIR__) . '/fixtures/runtime/' . $fixture;
        $inventory = (new RuntimeInventoryCollector(new FixtureProcessRunner($root), $root, '2026-10-25T00:00:00Z'))->collect();
        for ($extra = 0; $extra < $extraPackages; ++$extra) {
            // Different versions on ten PHP branches, so the packages do not simply collapse into one entry.
            $branch = 3 + intdiv($extra, 4);
            $index = count($inventory['packages']);
            $package = ['name' => sprintf('php8.%d-%s', $branch, ['cli', 'fpm', 'cgi', 'cli'][$extra % 4]), 'version' => sprintf('8.%d.%d-1', $branch, $extra)];
            $inventory['packages'][] = $package;
            foreach ($package as $field => $value) {
                $inventory['facts'][] = [
                    'fact_id' => 'fact.package.' . $index . '.' . $field,
                    'key' => 'package.' . $index . '.' . $field,
                    'value' => $value,
                    'source_id' => $inventory['facts'][0]['source_id'],
                ];
            }
        }

        return (new RuntimeAuditReportBuilder())->build($inventory, (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load()));
    }
}
