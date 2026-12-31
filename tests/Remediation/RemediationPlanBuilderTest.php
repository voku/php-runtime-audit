<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests\Remediation;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpRuntimeAudit\Advisories\AdvisoryCatalog;
use voku\PhpRuntimeAudit\Advisories\AdvisoryEvaluator;
use voku\PhpRuntimeAudit\Advisories\DpkgVersion;
use voku\PhpRuntimeAudit\Advisories\RuntimeAuditReportBuilder;
use voku\PhpRuntimeAudit\Remediation\RemediationActionKind;
use voku\PhpRuntimeAudit\Remediation\RemediationPlanBuilder;
use voku\PhpRuntimeAudit\Remediation\RemediationPlan;
use voku\PhpRuntimeAudit\Remediation\RemediationAction;
use voku\PhpRuntimeAudit\Remediation\RemediationReportMarkdownRenderer;
use voku\PhpRuntimeAudit\Remediation\SubjectIdentity;
use voku\PhpRuntimeAudit\RuntimeInventory\FixtureProcessRunner;
use voku\PhpRuntimeAudit\RuntimeInventory\ProcessCommandSpec;
use voku\PhpRuntimeAudit\RuntimeInventory\ProcessResult;
use voku\PhpRuntimeAudit\RuntimeInventory\ProcessRunner;
use voku\PhpRuntimeAudit\RuntimeInventory\RuntimeInventoryCollector;
use voku\PhpRuntimeAudit\RuntimeInventory\SystemProcessRunner;

/**
 * @phpstan-import-type RuntimeInventory from RuntimeInventoryCollector
 */
final class RemediationPlanBuilderTest extends TestCase
{
    public function test_verified_fixed_package_produces_no_action_required_with_no_approval_gap(): void
    {
        $plan = $this->buildPlanFor('debian-fpm');

        $verifiedFixed = array_values(array_filter(
            $plan->actions,
            static fn($action): bool => $action->kind === RemediationActionKind::NoActionRequired,
        ));
        self::assertNotEmpty($verifiedFixed, 'debian-fpm should produce at least one verified_fixed package assessment.');
        foreach ($verifiedFixed as $action) {
            self::assertTrue($action->requiresHumanApproval);
            self::assertSame('Not applicable.', $action->rollback);
            self::assertNotEmpty($action->evidenceIds, 'A verified_fixed action should still cite the evidence that established it.');
        }
    }

    public function test_verified_fixed_missing_patch_evidence_never_produces_no_action_required(): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        $evaluation = (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load());
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);

        $targetIndex = null;
        $targetId = null;
        $subjectId = null;
        foreach ($report['records'] as $index => $record) {
            if (($record['record_type'] ?? null) !== 'assessment'
                || ($record['verdict'] ?? null) !== 'verified_fixed'
                || !is_string($record['subject_id'] ?? null)
                || !str_starts_with($record['subject_id'], 'package-')) {
                continue;
            }
            $targetIndex = $index;
            $targetId = $record['record_id'];
            $subjectId = $record['subject_id'];
            break;
        }
        self::assertNotNull($targetIndex, 'The fixture must contain a verified fixed package assessment.');
        self::assertIsString($targetId);

        $factsById = [];
        foreach ($report['records'] as $record) {
            if (($record['record_type'] ?? null) !== 'observation') {
                continue;
            }
            $rawFacts = $record['facts'] ?? null;
            if (!is_array($rawFacts)) {
                continue;
            }
            foreach ($rawFacts as $fact) {
                if (is_array($fact) && is_string($fact['fact_id'] ?? null)) {
                    $factsById[$fact['fact_id']] = $fact;
                }
            }
        }
        // The evaluator deliberately includes subject/package identity IDs in
        // patch_evidence_ids. Their presence alone cannot prove a fixed patch.
        $identityOnlyEvidenceIds = [];
        $originalPatchEvidenceIds = $report['records'][$targetIndex]['patch_evidence_ids'] ?? null;
        self::assertIsArray($originalPatchEvidenceIds);
        foreach ($originalPatchEvidenceIds as $evidenceId) {
            if (!is_string($evidenceId)) {
                continue;
            }
            $fact = $factsById[$evidenceId] ?? null;
            if (is_array($fact) && is_string($fact['key'] ?? null)
                && str_starts_with($fact['key'], 'package.')) {
                $identityOnlyEvidenceIds = [$evidenceId];
                break;
            }
        }
        self::assertNotEmpty($identityOnlyEvidenceIds);

        // The producer creates a separate basis for each subject. A basis for
        // another subject with the same CVE must not validate this subject.
        $cve = explode(':', $targetId)[1];
        $otherSubjectBasisEvidenceIds = [];
        foreach ($factsById as $evidenceId => $fact) {
            if (!is_string($fact['key'] ?? null)) {
                continue;
            }
            if (str_starts_with($fact['key'], 'advisory.' . $cve . '.')
                && str_ends_with($fact['key'], '.assessment_basis')
                && $fact['key'] !== 'advisory.' . $cve . '.' . $subjectId . '.assessment_basis') {
                $otherSubjectBasisEvidenceIds = [$evidenceId];
                break;
            }
        }
        self::assertNotEmpty($otherSubjectBasisEvidenceIds, 'The fixture must include a second subject assessment basis.');

        foreach ([[], ['fact.nonexistent.patch-evidence'], $identityOnlyEvidenceIds, $otherSubjectBasisEvidenceIds] as $unresolvedEvidenceIds) {
            $mutated = $report;
            $mutated['records'][$targetIndex]['patch_evidence_ids'] = $unresolvedEvidenceIds;
            $plan = (new RemediationPlanBuilder())->build($mutated);
            $actions = array_values(array_filter(
                $plan->actions,
                static fn($action): bool => $action->subjectId === $subjectId
                    && $action->cve === explode(':', $targetId)[1],
            ));

            self::assertCount(1, $actions);
            self::assertSame(RemediationActionKind::AwaitVendorEvidence, $actions[0]->kind);
            self::assertNotEmpty($actions[0]->evidenceIds, 'Identity facts should still resolve, but not serve as patch proof.');
            self::assertStringContainsString('no resolvable patch evidence', implode(' ', $plan->warnings));
            self::assertFalse($plan->toArray()['automatic_apply']);
        }
    }

    public function test_verified_fixed_inconsistent_patch_status_does_not_suppress_remediation(): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        $evaluation = (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load());
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);

        $targetIndex = null;
        foreach ($report['records'] as $index => $record) {
            if (($record['record_type'] ?? null) === 'assessment'
                && ($record['verdict'] ?? null) === 'verified_fixed'
                && ($record['patch_status'] ?? null) === 'verified_fixed') {
                $targetIndex = $index;
                break;
            }
        }
        self::assertNotNull($targetIndex, 'Fixture needs a real evidence-backed fixed assessment.');
        self::assertNotEmpty($report['records'][$targetIndex]['patch_evidence_ids']);

        $subjectId = $report['records'][$targetIndex]['subject_id'];
        $recordId = $report['records'][$targetIndex]['record_id'];
        self::assertIsString($subjectId);
        self::assertIsString($recordId);
        $cve = explode(':', $recordId)[1];

        // The assessment still cites its genuine fixed basis, but its other
        // explicit security field is inconsistent. It must not mean "safe".
        foreach (['unknown', 'potentially_affected', null] as $patchStatus) {
            $mutated = $report;
            if ($patchStatus === null) {
                unset($mutated['records'][$targetIndex]['patch_status']);
            } else {
                $mutated['records'][$targetIndex]['patch_status'] = $patchStatus;
            }
            $plan = (new RemediationPlanBuilder())->build($mutated);
            $actions = array_values(array_filter(
                $plan->actions,
                static fn($action): bool => $action->subjectId === $subjectId && $action->cve === $cve,
            ));
            self::assertCount(1, $actions);
            self::assertSame(RemediationActionKind::AwaitVendorEvidence, $actions[0]->kind);
            self::assertTrue($actions[0]->requiresHumanApproval);
            self::assertFalse($plan->toArray()['automatic_apply']);
        }
    }

    public function test_potentially_affected_worker_produces_upgrade_proposal_with_full_fields(): void
    {
        $plan = $this->buildPlanFor('debian-fpm-vulnerable');

        $upgrades = array_values(array_filter(
            $plan->actions,
            static fn($action): bool => $action->kind === RemediationActionKind::UpgradePackage,
        ));
        self::assertNotEmpty($upgrades, 'debian-fpm-vulnerable should produce at least one potentially_affected proposal.');
        foreach ($upgrades as $action) {
            self::assertTrue($action->requiresHumanApproval);
            self::assertTrue($action->maintenanceWindowRequired);
            self::assertNotSame('', $action->why);
            self::assertNotEmpty($action->prerequisites);
            self::assertNotSame('', $action->action);
            self::assertNotSame('', $action->risk);
            self::assertNotSame('', $action->rollback);
            self::assertNotSame('', $action->verification);
            self::assertStringNotContainsString('rm -rf', $action->action);
            self::assertStringNotContainsString(';', $action->action, 'The action text must never read like a shell command.');
        }
    }

    public function test_needs_investigation_configuration_never_claims_a_patch_verdict(): void
    {
        $plan = $this->buildPlanFor('rhel10-fpm-pool-override');

        $investigations = array_values(array_filter(
            $plan->actions,
            static fn($action): bool => $action->kind === RemediationActionKind::InvestigateConfiguration,
        ));
        self::assertNotEmpty($investigations, 'rhel10-fpm-pool-override should produce a needs_investigation proposal.');
        foreach ($investigations as $action) {
            self::assertStringNotContainsString('verified_fixed', strtolower($action->action));
            self::assertStringContainsString('review', strtolower($action->action));
        }
    }

    public function test_configuration_investigation_cites_target_configuration_facts_in_action_and_markdown(): void
    {
        $inventory = $this->collectInventory('rhel10-fpm-pool-override');
        $evaluation = (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load());
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);
        $factsById = [];
        $factsByKey = [];
        $assessment = null;
        foreach ($report['records'] as $record) {
            $recordSubjectId = $record['subject_id'] ?? null;
            if (($record['record_type'] ?? null) === 'assessment'
                && is_string($recordSubjectId)
                && ($record['record_id'] ?? null) === 'assessment:CVE-2026-115560:' . $recordSubjectId
                && ($record['verdict'] ?? null) === 'needs_investigation') {
                $assessment = $record;
            }
            $facts = ($record['record_type'] ?? null) === 'observation' ? ($record['facts'] ?? null) : null;
            if (!is_array($facts)) {
                continue;
            }
            foreach ($facts as $fact) {
                if (!is_array($fact) || !is_string($fact['fact_id'] ?? null) || !is_string($fact['key'] ?? null)) {
                    continue;
                }
                $factsById[$fact['fact_id']] = $fact;
                $factsByKey[$fact['key']] = $fact;
            }
        }

        self::assertIsArray($assessment);
        $subjectId = $assessment['subject_id'] ?? null;
        self::assertIsString($subjectId);
        $basis = $factsByKey['advisory.CVE-2026-115560.' . $subjectId . '.assessment_basis'] ?? null;
        self::assertIsArray($basis);
        $basisValue = $basis['value'] ?? null;
        if ($basisValue instanceof \stdClass) {
            $basisValue = get_object_vars($basisValue);
        }
        self::assertIsArray($basisValue);
        $configurationFactIds = $basisValue['configuration_fact_ids'] ?? null;
        self::assertIsArray($configurationFactIds);
        self::assertNotEmpty($configurationFactIds);

        $plan = (new RemediationPlanBuilder())->build($report);
        $action = null;
        foreach ($plan->actions as $candidate) {
            if ($candidate->subjectId === $subjectId && $candidate->cve === 'CVE-2026-115560') {
                $action = $candidate;
                break;
            }
        }
        self::assertNotNull($action);
        self::assertSame(RemediationActionKind::InvestigateConfiguration, $action->kind);

        $markdown = (new RemediationReportMarkdownRenderer())->render($plan);
        foreach ($configurationFactIds as $configurationFactId) {
            self::assertIsString($configurationFactId);
            $configurationFact = $factsById[$configurationFactId] ?? null;
            self::assertIsArray($configurationFact);
            self::assertStringStartsWith('configuration.target.', $configurationFact['key']);
            self::assertStringContainsString('.fpm.', $configurationFact['key']);
            self::assertContains($configurationFactId, $action->evidenceIds);
            self::assertStringContainsString('`' . $configurationFactId . '`', $markdown);
        }
    }

    public function test_fpm_remediation_citations_are_scoped_to_each_runtime_configuration_root(): void
    {
        $inventory = $this->collectInventory('cve115560-config');
        $secondWorker = $inventory['workers'][0];
        $secondWorker['id'] = 'worker-805-54321';
        $secondWorker['pid'] = 805;
        $secondWorker['parent_pid'] = null;
        $secondWorker['process_name'] = 'php-fpm8.3';
        $secondWorker['executable_path'] = '/usr/sbin/php-fpm8.3';
        $secondWorker['version'] = '8.3.5';
        $secondWorker['fpm_configuration_path'] = null;
        $secondWorker['fpm_configuration_state'] = 'default';
        $secondWorker['fpm_pool_name'] = null;
        $inventory['workers'][] = $secondWorker;

        $secondRoot = '/etc/php/8.3/fpm';
        $secondFile = $secondRoot . '/php.ini';
        $uploadSetting = $inventory['configuration_by_sapi']['fpm']['session.upload_progress.enabled'];
        $uploadSetting['observations'][] = [
            'value' => '1',
            'file' => $secondFile,
            'context' => 'global',
            'configuration_root' => $secondRoot,
        ];
        $uploadSetting['files'][] = $secondFile;
        $uploadSetting['state'] = 'conflict';
        $uploadSetting['value'] = null;
        $inventory['configuration_by_sapi']['fpm']['session.upload_progress.enabled'] = $uploadSetting;

        $serializeSetting = $inventory['configuration_by_sapi']['fpm']['session.serialize_handler'];
        $serializeSetting['observations'][] = [
            'value' => 'php_serialize',
            'file' => $secondFile,
            'context' => 'global',
            'configuration_root' => $secondRoot,
        ];
        $serializeSetting['files'][] = $secondFile;
        $serializeSetting['state'] = 'conflict';
        $serializeSetting['value'] = null;
        $inventory['configuration_by_sapi']['fpm']['session.serialize_handler'] = $serializeSetting;

        $evaluation = (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load());
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);
        $plan = (new RemediationPlanBuilder())->build($report);
        $actions = array_values(array_filter(
            $plan->actions,
            static fn($action): bool => $action->cve === 'CVE-2026-115560'
                && $action->kind === RemediationActionKind::InvestigateConfiguration,
        ));
        $factsById = [];
        $factsByKey = [];
        foreach ($evaluation['facts'] as $fact) {
            $factsById[$fact['fact_id']] = $fact;
            $factsByKey[$fact['key']] = $fact['value'];
        }
        $expectedRoots = [];
        foreach (array_slice($inventory['workers'], 0, -1) as $worker) {
            $expectedRoots[$worker['id']] = '/usr/local/etc';
        }
        $expectedRoots[$secondWorker['id']] = $secondRoot;

        self::assertNotEmpty($actions);
        $rootsCovered = [];
        foreach ($actions as $action) {
            $expectedRoot = $expectedRoots[$action->subjectId] ?? null;
            self::assertIsString($expectedRoot, 'An FPM remediation action must resolve to a known worker runtime.');
            $basis = $factsByKey['advisory.CVE-2026-115560.' . $action->subjectId . '.assessment_basis'] ?? null;
            self::assertIsArray($basis);
            $configurationFactIds = $basis['configuration_fact_ids'] ?? null;
            self::assertIsArray($configurationFactIds);
            self::assertNotEmpty($configurationFactIds);
            foreach ($configurationFactIds as $configurationFactId) {
                self::assertIsString($configurationFactId);
                $configurationFact = $factsById[$configurationFactId] ?? null;
                self::assertIsArray($configurationFact);
                self::assertContains($configurationFactId, $action->evidenceIds);
                $configurationValue = $configurationFact['value'];
                if ($configurationValue instanceof \stdClass) {
                    $configurationValue = get_object_vars($configurationValue);
                }
                self::assertIsArray($configurationValue);
                $observations = $configurationValue['observations'] ?? null;
                self::assertIsArray($observations);
                self::assertNotEmpty($observations);
                foreach ($observations as $observation) {
                    self::assertIsArray($observation);
                    self::assertSame($expectedRoot, $observation['configuration_root']);
                }
            }
            $rootsCovered[$expectedRoot] = true;
        }

        self::assertArrayHasKey('/usr/local/etc', $rootsCovered);
        self::assertArrayHasKey($secondRoot, $rootsCovered);
    }

    public function test_unknown_subject_evidence_and_unknown_vendor_status_use_different_kinds(): void
    {
        $plan = $this->buildPlanFor('alpine-fpm');

        $kinds = array_map(static fn($action): string => $action->kind->value, $plan->actions);
        self::assertContains(RemediationActionKind::AwaitVendorEvidence->value, $kinds);
        foreach ($plan->actions as $action) {
            if ($action->kind !== RemediationActionKind::AwaitVendorEvidence) {
                continue;
            }
            self::assertNotEmpty($action->unknowns);
            self::assertNotEmpty($action->prerequisites);
        }
    }

    public function test_every_action_requires_human_approval_and_proposes_no_automatic_change(): void
    {
        foreach (['debian-fpm', 'debian-fpm-vulnerable', 'rhel10-fpm-pool-override', 'alpine-fpm', 'ubuntu-apache'] as $fixture) {
            $plan = $this->buildPlanFor($fixture);
            foreach ($plan->actions as $action) {
                self::assertTrue($action->requiresHumanApproval, $fixture . ' produced an action that does not require approval.');
            }
            self::assertFalse($plan->toArray()['automatic_apply']);
        }
    }

    public function test_evidence_ids_only_ever_reference_facts_actually_present_in_the_report(): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        $evaluation = (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load());
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);

        $knownFactIds = [];
        foreach ($report['records'] as $record) {
            $facts = ($record['record_type'] ?? null) === 'observation' ? ($record['facts'] ?? null) : null;
            if (!is_array($facts)) {
                continue;
            }
            foreach ($facts as $fact) {
                if (is_array($fact) && is_string($fact['fact_id'] ?? null)) {
                    $knownFactIds[$fact['fact_id']] = true;
                }
            }
        }

        $plan = (new RemediationPlanBuilder())->build($report);
        foreach ($plan->actions as $action) {
            foreach ($action->evidenceIds as $evidenceId) {
                self::assertArrayHasKey($evidenceId, $knownFactIds, 'A remediation action cited an evidence_id not present in the report.');
            }
        }
    }

    public function test_inactive_fpm_executable_subject_resolves_from_runtime_facts(): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        $executable = $inventory['fpm_executables'][0];
        $inventory['workers'] = [];
        $evaluation = (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load());
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);
        $plan = (new RemediationPlanBuilder())->build($report);

        $actions = array_values(array_filter(
            $plan->actions,
            static fn($action): bool => $action->subjectId === $executable['id'],
        ));

        self::assertNotEmpty($actions, 'The inactive FPM executable should have remediation proposals for its assessments.');
        foreach ($actions as $action) {
            self::assertStringNotContainsString('Unrecognized runtime subject', $action->subjectLabel);
            self::assertStringContainsString($executable['binary_path'], $action->subjectLabel);
            self::assertNotEmpty($action->evidenceIds);
        }
    }

    public function test_remediation_resolves_citations_and_subject_identity_across_report_chunks(): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        $sourceId = $inventory['sources'][0]['source_id'] ?? null;
        self::assertIsString($sourceId);

        /** @var list<array{fact_id: string, key: string, value: int, source_id: string}> $paddingFacts */
        $paddingFacts = [];
        for ($index = 0; $index < 1024; ++$index) {
            $paddingFacts[] = [
                'fact_id' => 'fact.test.padding.' . $index,
                'key' => 'test.padding.' . $index,
                'value' => $index,
                'source_id' => $sourceId,
            ];
        }
        $inventory['facts'] = [...$paddingFacts, ...$inventory['facts']];

        $evaluation = (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load());
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);
        $observations = array_values(array_filter(
            $report['records'],
            static fn(array $record): bool => ($record['record_type'] ?? null) === 'observation',
        ));
        self::assertGreaterThan(1, count($observations));

        /** @var array<string, true> $laterFactIds */
        $laterFactIds = [];
        foreach (array_slice($observations, 1) as $observation) {
            $facts = $observation['facts'] ?? null;
            if (!is_array($facts)) {
                continue;
            }
            foreach ($facts as $fact) {
                $factId = is_array($fact) ? ($fact['fact_id'] ?? null) : null;
                if (is_string($factId)) {
                    $laterFactIds[$factId] = true;
                }
            }
        }

        /** @var array<string, mixed>|null $assessment */
        $assessment = null;
        foreach ($report['records'] as $record) {
            $subjectId = $record['subject_id'] ?? null;
            if (($record['record_type'] ?? null) !== 'assessment' || !is_string($subjectId) || $subjectId === 'local-host') {
                continue;
            }
            $patchEvidenceIds = $record['patch_evidence_ids'] ?? null;
            if (!is_array($patchEvidenceIds) || !array_is_list($patchEvidenceIds)) {
                continue;
            }
            foreach ($patchEvidenceIds as $evidenceId) {
                if (!is_string($evidenceId)) {
                    continue;
                }
                if (isset($laterFactIds[$evidenceId])) {
                    $assessment = $record;
                    break 2;
                }
            }
        }
        self::assertIsArray($assessment, 'A runtime subject assessment should cite evidence stored only in a later observation chunk.');
        $subjectId = $assessment['subject_id'] ?? null;
        $recordId = $assessment['record_id'] ?? null;
        $patchEvidenceIds = $assessment['patch_evidence_ids'] ?? null;
        self::assertIsString($subjectId);
        self::assertIsString($recordId);
        self::assertIsArray($patchEvidenceIds);
        $cve = explode(':', $recordId)[1] ?? null;
        self::assertIsString($cve);

        $plan = (new RemediationPlanBuilder())->build($report);
        $action = null;
        foreach ($plan->actions as $candidate) {
            if ($candidate->subjectId === $subjectId && $candidate->cve === $cve) {
                $action = $candidate;
                break;
            }
        }
        self::assertNotNull($action);
        self::assertStringNotContainsString('No matching runtime fact', $action->subjectLabel);
        foreach ($patchEvidenceIds as $evidenceId) {
            if (is_string($evidenceId) && isset($laterFactIds[$evidenceId])) {
                self::assertContains($evidenceId, $action->evidenceIds);
                break;
            }
        }
    }

    public function test_apache_module_subject_resolves_to_a_readable_label(): void
    {
        $plan = $this->buildPlanFor('ubuntu-apache');

        $apacheActions = array_values(array_filter(
            $plan->actions,
            static fn($action): bool => str_starts_with($action->subjectId, 'apache-'),
        ));
        self::assertNotEmpty($apacheActions, 'ubuntu-apache should produce at least one apache-module subject.');
        foreach ($apacheActions as $action) {
            self::assertStringNotContainsString('Unrecognized', $action->subjectLabel);
            self::assertStringNotContainsString('No matching', $action->subjectLabel);
        }
    }

    public function test_omitted_assessments_surface_as_a_report_warning(): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        $sourceId = $inventory['facts'][0]['source_id'];
        for ($added = 0; $added < 12; ++$added) {
            $index = count($inventory['packages']);
            $inventory['packages'][] = ['name' => sprintf('php8.%d-cli', 3 + $added % 3), 'version' => '8.3.' . $added . '-1'];
            $inventory['facts'][] = ['fact_id' => 'fact.package.' . $index . '.version', 'key' => 'package.' . $index . '.version', 'value' => '8.3.' . $added . '-1', 'source_id' => $sourceId];
        }
        // Leaves 256 KiB of the report, too little for these 17 subjects.
        for ($bytes = 256 * 1024; $bytes < RuntimeAuditReportBuilder::MAX_REPORT_BYTES; $bytes += 65_536) {
            $inventory['facts'][] = ['fact_id' => 'fact.padding.' . $bytes, 'key' => 'padding.' . $bytes, 'value' => str_repeat('x', 65_536), 'source_id' => $sourceId];
        }
        $catalog = \voku\PhpRuntimeAudit\Tests\Advisories\AdvisoryEvaluatorTest::syntheticCatalogWithAdvisoryCount(19);
        $report = (new RuntimeAuditReportBuilder())->build($inventory, (new AdvisoryEvaluator())->evaluate($inventory, $catalog));

        $warnings = (new RemediationPlanBuilder($catalog))->build($report)->warnings;
        $budgetWarnings = array_filter($warnings, static fn(string $warning): bool => str_contains($warning, 'Not every runtime subject was assessed'));
        self::assertCount(1, $budgetWarnings);
        self::assertSame([], array_filter(
            $this->buildPlanFor('debian-fpm')->warnings,
            static fn(string $warning): bool => str_contains($warning, 'Not every runtime subject was assessed'),
        ));
    }

    public function test_omitted_assessment_targets_surface_as_a_report_warning(): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        $master = $inventory['workers'][0];
        $copies = [];
        for ($child = 1; $child <= 130; ++$child) {
            $copy = $master;
            $copy['id'] = 'worker-' . (1000 + $child) . '-1';
            $copy['pid'] = 1000 + $child;
            $copies[] = $copy;
        }
        $inventory['workers'] = array_merge($inventory['workers'], $copies);
        $report = (new RuntimeAuditReportBuilder())->build($inventory, (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load()));

        $plan = (new RemediationPlanBuilder())->build($report);
        self::assertCount(1, array_filter($plan->warnings, static fn(string $warning): bool => str_contains($warning, 'assessment target limit')));
        self::assertSame([], $plan->mitigationsLeftOut, 'a subject without an assessment can be the one that a setting fits');
        self::assertSame([], array_filter(
            $this->buildPlanFor('debian-fpm')->warnings,
            static fn(string $warning): bool => str_contains($warning, 'assessment target limit'),
        ));
    }

    public function test_no_setting_is_left_out_when_the_report_does_not_say_enough_about_each_php(): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        $report = (new RuntimeAuditReportBuilder())->build($inventory, (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load()));
        $leftOut = static fn(array $records): array => array_column((new RemediationPlanBuilder())->build([...$report, 'records' => $records])->mitigationsLeftOut, 'setting');
        $coverage = static fn(string $checkId, string $status): array => ['record_type' => 'coverage', 'entries' => [['check_id' => $checkId, 'status' => $status, 'gap' => null]]];

        foreach (['advisory.assessment-budget', 'advisory.assessment_targets'] as $checkId) {
            self::assertSame(['fatal_error_backtraces', 'cgi.fix_pathinfo', 'ignore_user_abort'], $leftOut([...$report['records'], $coverage($checkId, 'attempted')]));
            self::assertSame([], $leftOut([...$report['records'], $coverage($checkId, 'blocked')]), $checkId . ': a PHP without an assessment can be the one that a setting fits');
        }
        // The worker has two versions now, so its version is unknown.
        $records = array_map(static function (array $record): array {
            foreach (is_array($record['facts'] ?? null) ? $record['facts'] : [] as $fact) {
                if (is_array($fact) && $fact['key'] === 'worker.1.version') {
                    $record['facts'] = [...(array) $record['facts'], [...$fact, 'fact_id' => 'fact.worker.1.version.again', 'value' => '8.2.1']];
                }
            }

            return $record;
        }, $report['records']);
        self::assertSame(['cgi.fix_pathinfo', 'ignore_user_abort'], $leftOut($records));
    }

    /** @return iterable<string, array{string, string}> */
    public static function sandboxCauses(): iterable
    {
        yield 'user namespaces refused' => [SystemProcessRunner::ERROR_SANDBOX_REFUSED, 'the sandbox self-test failed, mostly because user namespaces are refused, so the audit read only files'];
        yield 'setpriv or unshare missing' => [SystemProcessRunner::ERROR_SANDBOX_TOOLS_MISSING, 'Run apt install util-linux, dnf install util-linux or (Alpine) apk add busybox, or use a container with --network none'];
    }

    #[DataProvider('sandboxCauses')]
    public function test_an_unavailable_command_sandbox_is_named_in_the_report_and_decides_nothing(string $error, string $cause): void
    {
        $root = dirname(__DIR__) . '/fixtures/runtime/debian-fpm';
        $inventory = (new RuntimeInventoryCollector(self::refusingRunner($error), $root, '2026-10-25T00:00:00Z'))->collect();
        $report = (new RuntimeAuditReportBuilder())->build($inventory, (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load()));

        $plan = (new RemediationPlanBuilder())->build($report);

        $isolationWarnings = array_values(array_filter($plan->warnings, static fn(string $warning): bool => str_contains($warning, 'runtime.command_isolation')));
        self::assertCount(1, $isolationWarnings);
        self::assertStringContainsString($cause, $isolationWarnings[0]);
        self::assertStringContainsString('--network none --security-opt no-new-privileges', $isolationWarnings[0]);
        self::assertLessThanOrEqual(256, strlen($isolationWarnings[0]), 'REPORT.md truncates warnings at 256 bytes; the fix must stay visible');
        self::assertCount(1, array_filter($plan->warnings, static fn(string $warning): bool => str_starts_with($warning, 'The package list is unknown too: no command could read it.')));
        self::assertNotSame([], $plan->actions);
        foreach ($plan->actions as $action) {
            self::assertNotContains($action->kind, [RemediationActionKind::NoActionRequired, RemediationActionKind::UpgradePackage, RemediationActionKind::UpgradePhpRelease], 'no verdict without command facts');
        }
        $markdown = (new RemediationReportMarkdownRenderer())->render($plan);
        $warningsAt = strpos($markdown, "## Report warnings");
        self::assertIsInt($warningsAt);
        self::assertLessThan(strpos($markdown, '## Details'), $warningsAt, 'the cause is shown before the details');
        self::assertStringContainsString($cause, $markdown);
        self::assertStringContainsString('no-new-privileges (runtime.command\\_isolation).', $markdown, 'the whole warning, fix included, reaches REPORT.md');

        self::assertSame([], array_values(array_filter(
            $this->buildPlanFor('debian-fpm')->warnings,
            static fn(string $warning): bool => str_contains($warning, 'runtime.command_isolation'),
        )));
    }

    public function test_an_unrecognised_command_isolation_gap_keeps_the_warning_that_names_both_causes(): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        $report = (new RuntimeAuditReportBuilder())->build($inventory, (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load()));
        $report['records'][] = ['record_type' => 'coverage', 'entries' => [[
            'check_id' => 'runtime.command_isolation', 'status' => 'blocked', 'evidence_ids' => [], 'gap' => 'an older collector wording',
        ]]];

        $warnings = array_values(array_filter(
            (new RemediationPlanBuilder())->build($report)->warnings,
            static fn(string $warning): bool => str_contains($warning, 'runtime.command_isolation'),
        ));

        self::assertCount(1, $warnings);
        self::assertStringContainsString('setpriv/unshare missing or user namespaces refused', $warnings[0]);
        self::assertLessThanOrEqual(256, strlen($warnings[0]));
    }

    /** @return iterable<string, array{string, bool}> */
    public static function workerCoverageGaps(): iterable
    {
        yield 'denied links among other worker gaps' => [
            'Some process or worker details were inaccessible or incomplete; unobserved runtimes remain unknown. A PHP-FPM worker was found, but its active runtime version could not be resolved. '
                . RuntimeInventoryCollector::FPM_WORKER_ACCESS_DENIED_GAP,
            true,
        ];
        yield 'denied links alone' => [RuntimeInventoryCollector::FPM_WORKER_ACCESS_DENIED_GAP, true];
        yield 'unresolved worker without an access cause' => [
            'A PHP-FPM worker was found, but its active runtime version could not be resolved.',
            false,
        ];
        yield 'a mention of SYS_PTRACE is not the collector sentence' => ['Run with --cap-add SYS_PTRACE.', false];
    }

    #[DataProvider('workerCoverageGaps')]
    public function test_denied_fpm_worker_links_are_named_in_the_report_with_their_fix(string $gap, bool $expectWarning): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        $report = (new RuntimeAuditReportBuilder())->build($inventory, (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load()));
        $report['records'][] = ['record_type' => 'coverage', 'entries' => [[
            'check_id' => 'runtime.workers', 'status' => 'attempted', 'evidence_ids' => [], 'gap' => $gap,
        ]]];

        $plan = (new RemediationPlanBuilder())->build($report);
        $warnings = array_values(array_filter(
            $plan->warnings,
            static fn(string $warning): bool => str_contains($warning, '(runtime.workers)'),
        ));

        if (!$expectWarning) {
            self::assertSame([], $warnings);

            return;
        }
        self::assertCount(1, $warnings);
        self::assertStringContainsString('Host FPM: audit as root there.', $warnings[0]);
        self::assertStringContainsString('audit a disposable copy run with --network none --security-opt no-new-privileges --cap-add SYS_PTRACE, never the live one', $warnings[0]);
        self::assertLessThanOrEqual(256, strlen($warnings[0]), 'REPORT.md truncates warnings at 256 bytes; the fix must stay visible');
        $markdown = (new RemediationReportMarkdownRenderer())->render($plan);
        $warningsAt = strpos($markdown, '## Report warnings');
        self::assertIsInt($warningsAt);
        self::assertLessThan(strpos($markdown, '## Details'), $warningsAt, 'the cause is shown before the details');
        self::assertStringContainsString('never the live one (runtime.workers).', $markdown, 'the whole warning, fix included, reaches REPORT.md');
    }

    public function test_a_resolved_fpm_worker_gets_no_access_warning(): void
    {
        self::assertSame([], array_values(array_filter(
            $this->buildPlanFor('debian-fpm')->warnings,
            static fn(string $warning): bool => str_contains($warning, '(runtime.workers)'),
        )));
    }

    public function test_upstream_build_below_the_fix_gets_one_php_release_upgrade_and_keeps_its_fixed_verdicts(): void
    {
        $plan = $this->buildPlanFor('container-fpm-upstream');

        $upgrades = array_values(array_filter($plan->actions, static fn($action): bool => $action->kind === RemediationActionKind::UpgradePhpRelease));
        $fixed = array_values(array_filter($plan->actions, static fn($action): bool => $action->kind === RemediationActionKind::NoActionRequired));
        self::assertCount(3 * 28, $upgrades);
        self::assertCount(3 * 2, $fixed, 'Upstream-release fixed verdicts are not downgraded to unknown.');
        self::assertCount(3 * 4, array_filter($plan->actions, static fn($action): bool => $action->kind === RemediationActionKind::NotAffected));
        self::assertSame([], array_values(array_filter($plan->actions, static fn($action): bool => $action->kind === RemediationActionKind::UpgradePackage)));
        foreach ($upgrades as $action) {
            self::assertSame('8.3.36', $action->upgradeFrom);
            self::assertContains($action->upgradeTo, ['8.3.37', '8.3.38']);
            self::assertTrue($action->maintenanceWindowRequired);
            self::assertStringContainsString('PHP ' . $action->upgradeTo . ' or later', $action->action);
            self::assertStringNotContainsString(';', $action->action, 'The action text must never read like a shell command.');
            self::assertSame(['from' => '8.3.36', 'to' => $action->upgradeTo], $action->toArray()['upgrade']);
        }
        self::assertSame([], $plan->warnings);

        $markdown = (new RemediationReportMarkdownRenderer())->render($plan);
        $firstScreen = implode("\n", array_slice(explode("\n", $markdown), 0, 20));
        // CVE-2026-115560 needs its configuration step even after the update, so the summary names it now.
        self::assertStringContainsString('**Bottom line:** 3 of 3 runtime subjects need an upgrade. Upgrade PHP 8.3.36 → 8.3.38 and review the configuration for 1 of the 28 advisories.', $firstScreen);
        self::assertStringContainsString('| 28 | 0 | 0 | 4 | 2 | Upgrade PHP 8.3.36 → 8.3.38 and review the configuration for 1 of the 28 advisories |', $firstScreen);
        // One section per kind (upgrade, not affected, fixed), because all three subjects need the same steps.
        self::assertSame(3, substr_count($markdown, "\n### "));
        self::assertSame(1, substr_count($markdown, '- **Action:** Rebuild or redeploy this runtime on PHP 8.3.38 or later'));
        foreach ($upgrades as $action) {
            self::assertStringContainsString($action->cve, $markdown);
        }
    }

    /** @return iterable<string, array{string, RemediationActionKind}> */
    public static function afterUpdateConfigurationUpgrades(): iterable
    {
        yield 'upstream PHP release' => ['container-fpm-upstream', RemediationActionKind::UpgradePhpRelease];
        yield 'vendor package' => ['debian-fpm-vulnerable', RemediationActionKind::UpgradePackage];
    }

    #[DataProvider('afterUpdateConfigurationUpgrades')]
    public function test_an_upgrade_names_the_configuration_step_the_advisory_requires_even_after_the_update(string $fixture, RemediationActionKind $kind): void
    {
        $inventory = $this->collectInventory($fixture);
        $report = (new RuntimeAuditReportBuilder())->build($inventory, (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load()));
        $states = self::exposureStates($report, 'CVE-2026-115560');
        self::assertNotSame([], $states);
        self::assertNotContains('needs_investigation', $states, 'the fixture has no configuration finding of its own');

        $plan = (new RemediationPlanBuilder())->build($report);

        $flagged = 0;
        foreach ($plan->actions as $action) {
            if ($action->kind !== $kind) {
                continue;
            }
            if ($action->cve !== 'CVE-2026-115560') {
                self::assertFalse($action->configurationReview, $action->cve . ' has no after-update configuration step');
                self::assertArrayNotHasKey('configuration_review_required', $action->toArray());
                continue;
            }
            ++$flagged;
            self::assertTrue($action->configurationReview);
            self::assertTrue($action->toArray()['configuration_review_required'] ?? null);
            $prerequisite = array_values(array_filter($action->prerequisites, static fn(string $line): bool => str_contains($line, 'it also requires:')));
            self::assertCount(1, $prerequisite);
            self::assertStringContainsString('Upgrading alone does not resolve this advisory; it also requires: session.serialize_handler identical for every reader and writer of a shared session store while upload progress is enabled, even after the update', $prerequisite[0]);
            self::assertStringContainsString('(configuration_exposure: ' . $states[$action->subjectId] . ')', $prerequisite[0]);
            self::assertStringNotContainsString('configuration_exposure: needs_investigation', $prerequisite[0]);
            foreach ($action->evidenceIds as $evidenceId) {
                self::assertContains($evidenceId, self::factIds($report), 'every cited id exists in the report');
            }
        }
        self::assertGreaterThan(0, $flagged);

        $markdown = (new RemediationReportMarkdownRenderer())->render($plan);
        self::assertMatchesRegularExpression('/ and review the configuration for 1 of the [0-9]+ advisories\.\n/', $markdown, 'the review rides on the upgrade step');
        self::assertStringNotContainsString('Review the flagged configuration', $markdown, 'the Review column of an upgrade row is 0, so no separate Review step');
        self::assertStringContainsString("\n- **Configuration review required:** CVE-2026-115560\n", $markdown);
        self::assertStringContainsString("\n  - CVE-2026-115560: Upgrading alone does not resolve this advisory; it also requires: ", $markdown, 'the step names its advisory');
    }

    /** @return iterable<string, array{string}> */
    public static function exposureStatesBesideTheFinding(): iterable
    {
        yield 'unknown' => ['unknown'];
        yield 'not observed' => ['not_observed'];
        yield 'unrecognised value' => ['<b>forged</b>'];
    }

    #[DataProvider('exposureStatesBesideTheFinding')]
    public function test_the_after_update_step_is_named_for_any_exposure_state_and_echoes_only_a_plain_token(string $state): void
    {
        $report = self::withExposureState($this->upstreamReport(), 'CVE-2026-115560', $state);

        $actions = self::actionsFor((new RemediationPlanBuilder())->build($report), 'CVE-2026-115560', RemediationActionKind::UpgradePhpRelease);

        self::assertNotSame([], $actions);
        $echoed = $state === '<b>forged</b>' ? 'unrecognized' : $state;
        foreach ($actions as $action) {
            self::assertTrue($action->configurationReview);
            self::assertStringContainsString('it also requires: session.serialize_handler', implode("\n", $action->prerequisites));
            self::assertStringContainsString('(configuration_exposure: ' . $echoed . ')', implode("\n", $action->prerequisites));
            self::assertStringNotContainsString('forged', implode("\n", $action->prerequisites));
        }
    }

    public function test_a_configuration_finding_keeps_its_own_prerequisite(): void
    {
        $report = self::withExposureState($this->upstreamReport(), 'CVE-2026-115560', 'needs_investigation');

        foreach (self::actionsFor((new RemediationPlanBuilder())->build($report), 'CVE-2026-115560', RemediationActionKind::UpgradePhpRelease) as $action) {
            self::assertTrue($action->configurationReview);
            self::assertContains('This subject also has a configuration finding for this advisory (configuration_exposure: needs_investigation). Review the cited configuration evidence as part of the same change: upgrading alone does not resolve it.', $action->prerequisites);
            self::assertStringNotContainsString('it also requires:', implode("\n", $action->prerequisites));
        }
    }

    public function test_no_after_update_step_without_an_exposure_fact_or_without_the_catalog_effect(): void
    {
        $report = $this->upstreamReport();
        $withoutExposure = self::mapExposureFacts($report, 'CVE-2026-115560', static fn(array $fact): ?array => null);
        $actions = self::actionsFor((new RemediationPlanBuilder())->build($withoutExposure), 'CVE-2026-115560', RemediationActionKind::UpgradePhpRelease);
        self::assertNotSame([], $actions);
        foreach ($actions as $action) {
            self::assertFalse($action->configurationReview, 'no cited exposure, no flag');
        }

        // CVE-2026-126714 has an exposure fact but no mitigation the catalog marks as required after the update.
        $actions = self::actionsFor((new RemediationPlanBuilder())->build($report), 'CVE-2026-126714', RemediationActionKind::UpgradePhpRelease);
        self::assertNotSame([], self::exposureStates($report, 'CVE-2026-126714'));
        self::assertNotSame([], $actions);
        foreach ($actions as $action) {
            self::assertFalse($action->configurationReview);
        }
    }

    /** @return array<string, mixed> */
    private function upstreamReport(): array
    {
        $inventory = $this->collectInventory('container-fpm-upstream');

        return (new RuntimeAuditReportBuilder())->build($inventory, (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load()));
    }

    /**
     * @param array<string, mixed> $report
     * @return array<string, string> subject id => exposure state
     */
    private static function exposureStates(array $report, string $cve): array
    {
        $states = [];
        foreach (self::facts($report) as $fact) {
            if (preg_match('/\Aadvisory\.' . preg_quote($cve, '/') . '\.(.+)\.configuration_exposure\z/', $fact['key'], $match) === 1) {
                $value = $fact['value'] instanceof \stdClass ? get_object_vars($fact['value']) : $fact['value'];
                self::assertIsArray($value);
                self::assertIsString($value['state'] ?? null);
                $states[$match[1]] = $value['state'];
            }
        }

        return $states;
    }

    /**
     * @param array<string, mixed> $report
     * @return array<string, mixed>
     */
    private static function withExposureState(array $report, string $cve, string $state): array
    {
        $changed = 0;
        $report = self::mapExposureFacts($report, $cve, static function (array $fact) use ($state, &$changed): array {
            $value = $fact['value'] instanceof \stdClass ? get_object_vars($fact['value']) : $fact['value'];
            self::assertIsArray($value);
            $value['state'] = $state;
            $fact['value'] = $value;
            ++$changed;

            return $fact;
        });
        self::assertGreaterThan(0, $changed);

        return $report;
    }

    /**
     * Replaces (or, when the callback returns null, removes) every configuration_exposure fact of one advisory.
     *
     * @param array<string, mixed> $report
     * @param callable(array<mixed>): (array<mixed>|null) $change
     * @return array<string, mixed>
     */
    private static function mapExposureFacts(array $report, string $cve, callable $change): array
    {
        $records = $report['records'] ?? null;
        self::assertIsArray($records);
        foreach ($records as $recordIndex => $record) {
            if (!is_array($record) || ($record['record_type'] ?? null) !== 'observation' || !is_array($record['facts'] ?? null)) {
                continue;
            }
            $facts = [];
            foreach ($record['facts'] as $fact) {
                $key = is_array($fact) ? ($fact['key'] ?? null) : null;
                if (is_array($fact) && is_string($key) && str_starts_with($key, 'advisory.' . $cve . '.') && str_ends_with($key, '.configuration_exposure')) {
                    $fact = $change($fact);
                }
                if ($fact !== null) {
                    $facts[] = $fact;
                }
            }
            $record['facts'] = $facts;
            $records[$recordIndex] = $record;
        }
        $report['records'] = $records;

        return $report;
    }

    /**
     * @param array<string, mixed> $report
     * @return list<array{key: string, fact_id: string, value: mixed}>
     */
    private static function facts(array $report): array
    {
        $facts = [];
        foreach (is_array($report['records'] ?? null) ? $report['records'] : [] as $record) {
            if (!is_array($record) || ($record['record_type'] ?? null) !== 'observation' || !is_array($record['facts'] ?? null)) {
                continue;
            }
            foreach ($record['facts'] as $fact) {
                if (is_array($fact) && is_string($fact['key'] ?? null) && is_string($fact['fact_id'] ?? null)) {
                    $facts[] = ['key' => $fact['key'], 'fact_id' => $fact['fact_id'], 'value' => $fact['value'] ?? null];
                }
            }
        }

        return $facts;
    }

    /**
     * @param array<string, mixed> $report
     * @return list<string>
     */
    private static function factIds(array $report): array
    {
        return array_map(static fn(array $fact): string => $fact['fact_id'], self::facts($report));
    }

    /** @return list<RemediationAction> */
    private static function actionsFor(RemediationPlan $plan, string $cve, RemediationActionKind $kind): array
    {
        return array_values(array_filter($plan->actions, static fn(RemediationAction $action): bool => $action->cve === $cve && $action->kind === $kind));
    }

    private const RENAME_KEY = '__rename_key__';
    private const DUPLICATE_FACT = '__duplicate_fact__';

    /** @return iterable<string, array{string, mixed}> */
    public static function forgedUpstreamReleaseEvidence(): iterable
    {
        yield 'a PHP-named package record' => ['packages.php_named_record_count', 1];
        yield 'a truncated package inventory' => ['packages.truncated', true];
        yield 'an incomplete package inventory' => ['packages.state', 'incomplete'];
        yield 'a non-release runtime version' => ['worker.1.version', '8.3.99-custom'];
        yield 'an rpm package database' => ['packages.manager', 'rpm'];
        yield 'a package inventory with records' => ['packages.inventory_count', 1];
        yield 'a runtime version cited from a non-version fact' => ['worker.1.version', self::RENAME_KEY];
        yield 'a second cited fact with the same key' => ['packages.state', self::DUPLICATE_FACT];
    }

    #[DataProvider('forgedUpstreamReleaseEvidence')]
    public function test_an_upstream_release_basis_needs_its_cited_package_free_evidence(string $key, mixed $value): void
    {
        $inventory = $this->collectInventory('container-fpm-upstream');
        $evaluation = (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load());
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);
        $records = $report['records'];
        foreach ($records as $recordIndex => $record) {
            if (($record['record_type'] ?? null) !== 'observation' || !is_array($record['facts'] ?? null)) {
                continue;
            }
            $facts = [];
            foreach ($record['facts'] as $fact) {
                if (is_array($fact) && ($fact['key'] ?? null) === $key) {
                    if ($value === self::DUPLICATE_FACT) {
                        self::assertIsString($fact['fact_id']);
                        $facts[] = $fact;
                        $duplicateOf = $fact['fact_id'];
                        $fact['fact_id'] = $duplicateOf . '.duplicate';
                    } elseif ($value === self::RENAME_KEY) {
                        $fact['key'] = 'worker.1.label';
                    } else {
                        $fact['value'] = $value;
                    }
                }
                $facts[] = $fact;
            }
            $record['facts'] = $facts;
            $records[$recordIndex] = $record;
        }
        if (isset($duplicateOf)) {
            foreach ($records as $recordIndex => $record) {
                if (($record['record_type'] ?? null) === 'assessment' && is_array($record['patch_evidence_ids'] ?? null)
                    && in_array($duplicateOf, $record['patch_evidence_ids'], true)) {
                    $record['patch_evidence_ids'][] = $duplicateOf . '.duplicate';
                    $records[$recordIndex] = $record;
                }
            }
        }
        $report['records'] = $records;

        $plan = (new RemediationPlanBuilder())->build($report);
        $workerActions = array_values(array_filter($plan->actions, static fn($action): bool => str_starts_with($action->subjectId, 'worker-')));
        self::assertNotSame([], $workerActions);
        foreach ($workerActions as $action) {
            self::assertNotSame(RemediationActionKind::UpgradePhpRelease, $action->kind);
            self::assertNotSame(RemediationActionKind::NoActionRequired, $action->kind);
        }
    }

    public function test_a_not_affected_verdict_needs_no_action_and_names_the_reason(): void
    {
        $plan = $this->buildPlanFor('debian-fpm');
        $actions = self::actionsFor($plan, 'CVE-2026-129501', RemediationActionKind::NotAffected);

        self::assertCount(5, $actions);
        foreach ($actions as $action) {
            self::assertSame('PHP 8.2 is outside the affected versions of this advisory. The affected XML serializer came with the new DOM classes in PHP 8.4.0.', $action->reason);
            self::assertStringContainsString((string) $action->reason, $action->why);
            self::assertStringStartsWith('No remediation action is required', $action->action);
            self::assertFalse($action->maintenanceWindowRequired);
            self::assertFalse($action->configurationReview);
            self::assertContains('fact.advisory.CVE-2026-129501.not_affected_upstream', $action->evidenceIds);
            self::assertSame('not_affected', $action->toArray()['kind']);
        }
        self::assertSame([], array_filter($plan->warnings, static fn(string $warning): bool => str_contains($warning, 'downgraded')));
    }

    /** @return iterable<string, array{string}> */
    public static function forgedNotAffectedClaims(): iterable
    {
        yield 'a branch that the advisory counts as affected' => ['affected-branch'];
        yield 'another version of the subject' => ['version'];
        yield 'a version without a plain number' => ['version-text'];
        yield 'another source' => ['source'];
        yield 'another basis' => ['basis'];
        yield 'no reason' => ['reason'];
        yield 'no cited evidence' => ['evidence'];
        yield 'a version that is not cited' => ['uncited-version'];
        yield 'another patch status' => ['patch-status'];
        yield 'the same basis twice' => ['duplicate'];
    }

    #[DataProvider('forgedNotAffectedClaims')]
    public function test_a_report_cannot_claim_that_an_advisory_does_not_affect_a_php_branch(string $forgery): void
    {
        $cve = $forgery === 'affected-branch' ? 'CVE-2026-128090' : 'CVE-2026-129501';
        $inventory = $this->collectInventory('debian-fpm');
        $report = (new RuntimeAuditReportBuilder())->build($inventory, (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load()));
        $versions = array_map(static fn(array $fact): string => $fact['fact_id'], array_filter(
            self::facts($report),
            static fn(array $fact): bool => preg_match('/\A(?:worker|package|runtime\.cli|runtime\.fpm_executable)\.[0-9]+\.version\z/', $fact['key']) === 1,
        ));
        $records = $report['records'];
        foreach ($records as $recordIndex => $record) {
            if (($record['record_type'] ?? null) === 'assessment' && is_string($record['record_id'] ?? null) && str_starts_with($record['record_id'], 'assessment:' . $cve . ':')) {
                if ($forgery === 'affected-branch') {
                    // The verdict of an advisory that does list a fix for PHP 8.2, with all evidence that the report has.
                    $record = [...$record, 'verdict' => 'not_affected', 'patch_status' => 'not_affected', 'patch_evidence_ids' => [
                        ...array_values($versions), 'fact.advisory.' . $cve . '.' . self::string($record['subject_id']) . '.assessment_basis',
                    ]];
                }
                $record = match ($forgery) {
                    'evidence' => [...$record, 'patch_evidence_ids' => ['fact.os.id']],
                    'uncited-version' => [...$record, 'patch_evidence_ids' => array_values(array_diff(
                        array_filter((array) $record['patch_evidence_ids'], is_string(...)),
                        $versions,
                    ))],
                    'patch-status' => [...$record, 'patch_status' => 'unknown'],
                    default => $record,
                };
                $records[$recordIndex] = $record;
            }
            if (!is_array($record['facts'] ?? null)) {
                continue;
            }
            $facts = [];
            foreach ($record['facts'] as $fact) {
                self::assertIsArray($fact);
                if (in_array($fact['fact_id'], $versions, true) && in_array($forgery, ['version', 'version-text'], true)) {
                    $fact['value'] = $forgery === 'version' ? '8.4.20' : 'not a version';
                }
                if (is_string($fact['key']) && str_starts_with($fact['key'], 'advisory.' . $cve . '.') && str_ends_with($fact['key'], '.assessment_basis')) {
                    $basis = $fact['value'] instanceof \stdClass ? get_object_vars($fact['value']) : $fact['value'];
                    self::assertIsArray($basis);
                    $fact['value'] = match ($forgery) {
                        'affected-branch' => [...$basis, 'patch_basis' => 'upstream_branch', 'source_url' => self::advisorySource($cve)],
                        'source' => [...$basis, 'source_url' => 'https://example.com/'],
                        'basis' => [...$basis, 'patch_basis' => 'vendor_rule'],
                        'reason' => [...$basis, 'reason' => "\x01"],
                        default => $basis,
                    };
                    if ($forgery === 'duplicate') {
                        $facts[] = [...$fact, 'fact_id' => self::string($fact['fact_id']) . '.duplicate'];
                    }
                }
                $facts[] = $fact;
            }
            $records[$recordIndex]['facts'] = $facts;
        }
        $report['records'] = $records;

        $plan = (new RemediationPlanBuilder())->build($report);

        $actions = array_values(array_filter($plan->actions, static fn(RemediationAction $action): bool => $action->cve === $cve));
        self::assertCount(5, $actions);
        foreach ($actions as $action) {
            self::assertNotSame(RemediationActionKind::NotAffected, $action->kind, $action->subjectId);
            self::assertNotSame(RemediationActionKind::NoActionRequired, $action->kind, $action->subjectId);
        }
        self::assertCount(5, array_filter($plan->warnings, static fn(string $warning): bool => str_starts_with($warning, $cve . ' claims not_affected for ')));
    }

    public function test_a_not_affected_claim_for_another_version_than_the_one_of_the_subject_is_downgraded(): void
    {
        $cve = 'CVE-2026-129501';
        $inventory = $this->collectInventory('debian-fpm');
        $report = (new RuntimeAuditReportBuilder())->build($inventory, (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load()));
        $records = $report['records'];
        foreach ($records as $recordIndex => $record) {
            if (is_string($record['subject_id'] ?? null) && str_starts_with($record['subject_id'], 'worker-') && is_array($record['patch_evidence_ids'] ?? null)) {
                $records[$recordIndex]['patch_evidence_ids'] = [...$record['patch_evidence_ids'], 'fact.runtime.cli.1.version'];
            }
            $facts = [];
            foreach (is_array($record['facts'] ?? null) ? $record['facts'] : [] as $fact) {
                self::assertIsArray($fact);
                if ($fact['key'] === 'worker.1.version') {
                    $fact['value'] = '8.5.4';
                }
                if (is_string($fact['key']) && str_starts_with($fact['key'], 'advisory.' . $cve . '.worker-') && str_ends_with($fact['key'], '.assessment_basis')) {
                    // The basis cites the version of the command line, which is on PHP 8.2.
                    $fact['value'] = [...($fact['value'] instanceof \stdClass ? get_object_vars($fact['value']) : (array) $fact['value']), 'runtime_fact_id' => 'fact.runtime.cli.1.version'];
                }
                $facts[] = $fact;
            }
            if ($facts !== []) {
                $records[$recordIndex]['facts'] = $facts;
            }
        }
        $report['records'] = $records;

        $kinds = [];
        foreach ((new RemediationPlanBuilder())->build($report)->actions as $action) {
            if ($action->cve === $cve) {
                $kinds[explode('-', $action->subjectId)[0]] = $action->kind;
            }
        }
        self::assertSame(RemediationActionKind::AwaitVendorEvidence, $kinds['worker'] ?? null);
        self::assertSame(RemediationActionKind::NotAffected, $kinds['cli'] ?? null);
    }

    private static function advisorySource(string $cve): string
    {
        return array_column(AdvisoryCatalog::load()->advisories, 'source_url', 'cve')[$cve];
    }

    private static function string(mixed $value): string
    {
        self::assertIsString($value);

        return $value;
    }

    /** @return iterable<string, array{string, string, list<string>|null}> package manager, package, kinds of PHP in it */
    public static function kindsOfPhpInPackages(): iterable
    {
        yield 'Debian CLI' => ['dpkg', 'php8.2-cli', ['cli']];
        yield 'Debian CGI' => ['dpkg', 'php8.2-cgi', ['cgi']];
        yield 'Debian FPM' => ['dpkg', 'php8.2-fpm', ['fpm']];
        yield 'Debian Apache module' => ['dpkg', 'libapache2-mod-php8.2', ['apache']];
        yield 'Debian shared files' => ['dpkg', 'php8.2-common', null];
        yield 'RHEL package with the Apache module' => ['rpm', 'php', null];
        yield 'RHEL CLI, which has php-cgi too' => ['rpm', 'php8.4-cli', ['cli', 'cgi']];
        yield 'Remi FPM' => ['rpm', 'php84-php-fpm', ['fpm']];
        yield 'Remi CLI, which has php-cgi too' => ['rpm', 'php84-php-cli', ['cli', 'cgi']];
        yield 'Remi CGI' => ['rpm', 'php84-php-cgi', ['cgi']];
        yield 'an RPM with a version in its name' => ['rpm', 'php84', null];
        yield 'Alpine CLI' => ['apk', 'php84', ['cli']];
        yield 'Alpine FPM' => ['apk', 'php84-fpm', ['fpm']];
    }

    /** @param list<string>|null $kinds */
    #[DataProvider('kindsOfPhpInPackages')]
    public function test_a_package_names_the_kinds_of_php_only_where_its_name_tells_them(string $manager, string $package, ?array $kinds): void
    {
        $facts = [];
        foreach (['packages.manager' => $manager, 'package.0.name' => $package, 'package.0.version' => '1'] as $key => $value) {
            $facts[$key] = ['key' => $key, 'fact_id' => 'fact.' . $key, 'value' => $value, 'source_id' => 'source.test'];
        }
        $identity = SubjectIdentity::resolveIndexed($facts, 'package-' . substr(hash('sha256', $package . "\0" . '1'), 0, 20));

        self::assertSame('Installed package ' . $package . ' 1', $identity->label);
        self::assertSame($kinds, $identity->sapis);
    }

    public function test_a_vendor_rule_upgrade_names_the_catalogued_fixed_build(): void
    {
        $catalog = AdvisoryCatalog::load();
        $plan = $this->buildPlanFor('debian-fpm-vulnerable');

        $upgrades = array_values(array_filter($plan->actions, static fn(RemediationAction $action): bool => $action->kind === RemediationActionKind::UpgradePackage));
        self::assertNotSame([], $upgrades);
        $highest = null;
        foreach ($upgrades as $action) {
            $expected = [];
            foreach ($catalog->advisories as $advisory) {
                foreach ($advisory['cve'] === $action->cve ? $advisory['vendor_rules'] : [] as $rule) {
                    if ($rule['vendor'] === 'debian' && $rule['release'] === 'bookworm') {
                        $expected[] = $rule['fixed_version'];
                    }
                }
            }
            self::assertCount(1, $expected, $action->cve . ' has one bookworm rule');
            self::assertSame($expected[0], $action->fixedBuild, 'the build comes from the loaded catalog');
            self::assertSame('debian', $action->fixedBuildVendor);
            self::assertStringContainsString(' to ' . $expected[0] . ' or later ', $action->action);
            self::assertSame($expected[0], $action->toArray()['fixed_build']);
            if ($highest === null || DpkgVersion::compare($expected[0], $highest) > 0) {
                $highest = $expected[0];
            }
        }
        self::assertIsString($highest);

        $markdown = (new RemediationReportMarkdownRenderer())->render($plan);
        $escaped = str_replace('~', '\~', $highest);
        self::assertStringContainsString('Upgrade the vendor PHP package to ' . $escaped . ' or later (', $markdown, 'the summary names the build that covers every advisory');
        self::assertStringContainsString('- **Action:** Upgrade the vendor-maintained PHP package identified for this subject to ' . $escaped . ' or later', $markdown);
        self::assertStringContainsString(
            sprintf("\n| %s | %s | %s | ", $upgrades[0]->cve, $upgrades[0]->advisoryTitle, str_replace('~', '\~', (string) $upgrades[0]->fixedBuild)),
            $markdown,
        );
        self::assertStringNotContainsString('\\\~', $markdown, 'the build is escaped once');
    }

    public function test_a_basis_that_matches_no_single_catalogued_rule_names_no_build(): void
    {
        $inventory = $this->collectInventory('debian-fpm-vulnerable');
        $report = (new RuntimeAuditReportBuilder())->build($inventory, (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load()));
        $records = $report['records'];
        $tampered = 0;
        foreach ($records as $recordIndex => $record) {
            if (!is_array($record['facts'] ?? null)) {
                continue;
            }
            $facts = [];
            foreach ($record['facts'] as $fact) {
                if (is_array($fact) && is_string($fact['key'] ?? null) && str_ends_with($fact['key'], '.assessment_basis')) {
                    $basis = $fact['value'] instanceof \stdClass ? get_object_vars($fact['value']) : $fact['value'];
                    self::assertIsArray($basis);
                    // A report cannot choose the build: an unknown revision selects no rule, and a
                    // fixed_version written into the basis is never read.
                    $basis['revision'] = '1999-01-01';
                    $basis['fixed_version'] = '99:9.9.9';
                    $fact['value'] = $basis;
                    ++$tampered;
                }
                $facts[] = $fact;
            }
            $records[$recordIndex]['facts'] = $facts;
        }
        self::assertGreaterThan(0, $tampered);
        $report['records'] = $records;

        $plan = (new RemediationPlanBuilder())->build($report);

        $upgrades = array_values(array_filter($plan->actions, static fn(RemediationAction $action): bool => $action->kind === RemediationActionKind::UpgradePackage));
        self::assertNotSame([], $upgrades, 'the verdict does not depend on naming a build');
        foreach ($upgrades as $action) {
            self::assertNull($action->fixedBuild);
            self::assertStringStartsWith(RemediationPlanBuilder::UPGRADE_PACKAGE_ACTION, $action->action);
            self::assertArrayNotHasKey('fixed_build', $action->toArray());
        }
        $markdown = (new RemediationReportMarkdownRenderer())->render($plan);
        self::assertStringContainsString('Upgrade the vendor PHP package to its fixed build (', $markdown);
        self::assertStringNotContainsString('9.9.9', $markdown);
    }

    /** @return iterable<string, array{string, list<string>, string|null}> */
    public static function packageBuildGroups(): iterable
    {
        yield 'Debian builds are ordered the dpkg way' => ['debian', ['8.2.35-1~deb12u1', '8.2.37-1~deb12u1', '8.2.36-1~deb12u1'], '8.2.37-1\~deb12u1'];
        yield 'equal RHEL builds are named' => ['rhel', ['8.3.36-1.el10_2', '8.3.36-1.el10_2'], '8.3.36-1.el10\_2'];
        yield 'the RHEL build with the newest PHP release is named' => ['rhel', ['8.3.36-1.el10_2', '8.3.38-1.el10_3', '8.3.37-1.el10_3'], '8.3.38-1.el10\_3'];
        yield 'the Alpine build with the newest PHP release is named' => ['alpine', ['8.4.9-r0', '8.4.10-r0'], '8.4.10-r0'];
        yield 'RHEL builds of one PHP release have no order, so none is named' => ['rhel', ['8.3.36-1.el10_2', '8.3.37-1.el10_2', '8.3.37-1.el10_3'], null];
        yield 'two builds of an older PHP release do not matter' => ['rhel', ['8.3.37-1.el10_2', '8.3.37-1.el10_3', '8.3.38-1.el10_3'], '8.3.38-1.el10\_3'];
        yield 'RHEL builds of different PHP branches name none' => ['rhel', ['8.3.38-1.el10_3', '8.4.29-1.el10_3'], null];
    }

    /** @param list<string> $builds */
    #[DataProvider('packageBuildGroups')]
    public function test_the_report_names_one_package_build_only_when_it_covers_every_advisory(string $vendor, array $builds, ?string $named): void
    {
        $actions = [];
        foreach ($builds as $index => $build) {
            $cve = 'CVE-2026-' . (90000 + $index);
            $actions[] = new RemediationAction(
                'action-' . $cve,
                'package-aaaa',
                'Installed package php',
                $cve,
                'Title ' . $cve,
                RemediationActionKind::UpgradePackage,
                'why',
                [],
                [],
                sprintf('Upgrade the vendor-maintained PHP package identified for this subject to %s or later (the fixed build in the catalogued vendor rule), using your distribution\'s normal package manager.', $build),
                'risk',
                'rollback',
                'verify',
                [],
                true,
                fixedBuild: $build,
                fixedBuildVendor: $vendor,
            );
        }

        $markdown = (new RemediationReportMarkdownRenderer())->render(new RemediationPlan('2026-12-18T00:00:00+00:00', null, $actions, []));

        if ($named === null) {
            self::assertStringContainsString('Upgrade the vendor PHP package to its fixed build (' . count($builds) . ' advisories)', $markdown);
            self::assertStringContainsString('- **Action:** ' . RemediationPlanBuilder::UPGRADE_PACKAGE_ACTION, $markdown);
            self::assertStringNotContainsString('or later', $markdown);

            return;
        }
        self::assertStringContainsString('Upgrade the vendor PHP package to ' . $named . ' or later (' . count($builds) . ' advisories)', $markdown);
        self::assertStringContainsString('subject to ' . $named . ' or later', $markdown);
    }

    public function test_a_reason_with_a_configuration_note_is_not_listed_twice(): void
    {
        $markdown = (new RemediationReportMarkdownRenderer())->render($this->buildPlanFor('debian-fpm-vulnerable'));

        $sections = 0;
        foreach (explode("- **Why:**\n", $markdown) as $index => $chunk) {
            if ($index === 0) {
                continue;
            }
            $bullets = [];
            foreach (explode("\n", $chunk) as $line) {
                if (!str_starts_with($line, '  - ')) {
                    break;
                }
                $bullets[] = (string) preg_replace('/\A  - (?:CVE-[0-9-]+: )?/', '', $line);
            }
            self::assertNotSame([], $bullets);
            foreach ($bullets as $bullet) {
                $at = strpos($bullet, 'Configuration exposure (assessed separately):');
                self::assertTrue($at === false || $at === 0, 'a configuration note is its own bullet: ' . $bullet);
            }
            self::assertSame($bullets, array_values(array_unique($bullets)));
            $sections += (int) in_array('The installed package inventory is below the sourced fixed build for this package subject; active worker code identity is assessed separately.', $bullets, true);
        }
        self::assertGreaterThan(0, $sections, 'the fixture has upgrade sections whose reasons carried a configuration note');
    }

    /** @return iterable<string, array{array<string, string>}> */
    public static function basisRedirections(): iterable
    {
        yield 'another release of the same vendor' => [['release' => 'trixie']];
        yield 'another release, source and revision (the trixie rule)' => [['release' => 'trixie', '__trixie_rule__' => '1']];
    }

    /** @param array<string, string> $changes */
    #[DataProvider('basisRedirections')]
    public function test_an_edited_basis_cannot_point_the_build_at_another_release_or_branch(array $changes): void
    {
        $catalog = AdvisoryCatalog::load();
        $trixieRules = [];
        foreach ($catalog->advisories as $advisory) {
            foreach ($advisory['vendor_rules'] as $rule) {
                if ($rule['vendor'] === 'debian' && $rule['release'] === 'trixie') {
                    $trixieRules[$advisory['cve']] = $rule;
                }
            }
        }
        $inventory = $this->collectInventory('debian-fpm-vulnerable');
        $report = (new RuntimeAuditReportBuilder())->build($inventory, (new AdvisoryEvaluator())->evaluate($inventory, $catalog));
        $records = $report['records'];
        $redirected = 0;
        foreach ($records as $recordIndex => $record) {
            if (!is_array($record['facts'] ?? null)) {
                continue;
            }
            $facts = [];
            foreach ($record['facts'] as $fact) {
                if (is_array($fact) && is_string($fact['key'] ?? null)
                    && preg_match('/\Aadvisory\.(CVE-[0-9]+-[0-9]+)\..+\.assessment_basis\z/', $fact['key'], $matches) === 1
                    && isset($trixieRules[$matches[1]])) {
                    $basis = $fact['value'] instanceof \stdClass ? get_object_vars($fact['value']) : $fact['value'];
                    self::assertIsArray($basis);
                    $basis['release'] = $changes['release'];
                    if (isset($changes['__trixie_rule__'])) {
                        $basis['source_url'] = $trixieRules[$matches[1]]['source_url'];
                        $basis['revision'] = $trixieRules[$matches[1]]['revision'];
                    }
                    $fact['value'] = $basis;
                    ++$redirected;
                }
                $facts[] = $fact;
            }
            $records[$recordIndex]['facts'] = $facts;
        }
        self::assertGreaterThan(0, $redirected);
        $report['records'] = $records;

        $plan = (new RemediationPlanBuilder($catalog))->build($report);

        foreach ($plan->actions as $action) {
            if (isset($trixieRules[$action->cve])) {
                self::assertNotSame($trixieRules[$action->cve]['fixed_version'], $action->fixedBuild, 'a php8.2 package is never sent to the php8.4 build');
                self::assertStringNotContainsString('deb13', $action->action);
            }
        }
        self::assertStringNotContainsString('deb13u1 or later', (new RemediationReportMarkdownRenderer())->render($plan));
    }

    /** @return iterable<string, array{string}> */
    public static function installedAtOrAboveTheFix(): iterable
    {
        yield 'installed above every rule' => ['8.2.99-1~deb12u1'];
        yield 'installed equal to the newest rule' => ['8.2.37-1~deb12u1'];
    }

    #[DataProvider('installedAtOrAboveTheFix')]
    public function test_a_build_at_or_below_the_installed_dpkg_build_is_never_named(string $installed): void
    {
        // Two releases can ship one branch (Ubuntu resolute and stonking both ship PHP 8.5), so an
        // edited basis can select a rule whose build is lower than what is installed. An
        // installed build above every rule stands in for that: no build may be named.
        $inventory = $this->collectInventory('debian-fpm-vulnerable');
        $report = (new RuntimeAuditReportBuilder())->build($inventory, (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load()));
        $records = $report['records'];
        $raised = 0;
        foreach ($records as $recordIndex => $record) {
            if (!is_array($record['facts'] ?? null)) {
                continue;
            }
            $facts = [];
            foreach ($record['facts'] as $fact) {
                if (is_array($fact) && is_string($fact['key'] ?? null) && preg_match('/\Apackage\.[0-9]+\.version\z/', $fact['key']) === 1) {
                    $fact['value'] = $installed;
                    ++$raised;
                }
                $facts[] = $fact;
            }
            $records[$recordIndex]['facts'] = $facts;
        }
        self::assertGreaterThan(0, $raised);
        $report['records'] = $records;

        $plan = (new RemediationPlanBuilder())->build($report);

        $upgrades = array_values(array_filter($plan->actions, static fn(RemediationAction $action): bool => $action->kind === RemediationActionKind::UpgradePackage));
        self::assertNotSame([], $upgrades, 'the edited report keeps its potentially_affected verdicts');
        foreach ($upgrades as $action) {
            self::assertNull($action->fixedBuild, $action->cve . ' names no build at or below the installed one');
        }
        self::assertDoesNotMatchRegularExpression('/deb[0-9]+u[0-9]+ or later/', (new RemediationReportMarkdownRenderer())->render($plan));
        self::assertStringNotContainsString(' (fixed in ', (new RemediationReportMarkdownRenderer())->render($plan));
    }

    /** @return iterable<string, array{string, string|null}> */
    public static function rhelInstalledVersions(): iterable
    {
        yield 'an older upstream release gets the catalogued build' => ['8.3.30-1.el10', '8.3.36-1.el10_2'];
        yield 'the same upstream release names none' => ['8.3.36-1.el10_2', null];
        yield 'a newer upstream release names none' => ['8.3.40-1.el10', null];
        yield 'an unparseable version names none' => ['custom', null];
    }

    /** Outside dpkg, builds are ordered by their upstream release, as the evaluator orders them. */
    #[DataProvider('rhelInstalledVersions')]
    public function test_a_non_dpkg_build_is_named_only_above_the_cited_upstream_release(string $installed, ?string $named): void
    {
        $catalog = AdvisoryCatalog::load();
        $advisory = null;
        foreach ($catalog->advisories as $candidate) {
            if ($candidate['cve'] === 'CVE-2026-109618') {
                $advisory = $candidate;
            }
        }
        self::assertIsArray($advisory);
        $rule = array_values(array_filter($advisory['vendor_rules'], static fn(array $rule): bool => $rule['fixed_version'] === '8.3.36-1.el10_2'))[0];
        $facts = [
            'fact.package.0.version' => ['fact_id' => 'fact.package.0.version', 'key' => 'package.0.version', 'value' => $installed, 'source_id' => 's'],
            'fact.package.0.name' => ['fact_id' => 'fact.package.0.name', 'key' => 'package.0.name', 'value' => 'php-cli', 'source_id' => 's'],
        ];
        $basis = ['patch_basis' => 'vendor_rule', 'package_fact_id' => 'fact.package.0.version', 'vendor' => 'rhel', 'release' => '10', 'source_url' => $rule['source_url'], 'revision' => $rule['revision']];

        $build = (new \ReflectionMethod(RemediationPlanBuilder::class, 'vendorFixedBuild'))->invoke(
            null,
            $advisory,
            $basis,
            $facts,
            ['package.0.version' => $facts['fact.package.0.version'], 'package.0.name' => $facts['fact.package.0.name']],
            ['fact.package.0.version'],
        );

        self::assertSame($named === null ? null : ['version' => $named, 'vendor' => 'rhel'], $build);
    }

    public function test_both_forms_of_the_configuration_note_are_split_from_the_reason(): void
    {
        $action = static fn(string $cve, string $reason): RemediationAction => new RemediationAction(
            'action-' . $cve,
            'package-aaaa',
            'Installed package php8.2-fpm',
            $cve,
            'Title ' . $cve,
            RemediationActionKind::UpgradePackage,
            'why',
            [],
            [],
            'Upgrade.',
            'risk',
            'rollback',
            'verify',
            [],
            true,
            reason: $reason,
        );
        $patch = 'The running web worker maps to a vendor package below the sourced fixed build for the identified release.';
        $markdown = (new RemediationReportMarkdownRenderer())->render(new RemediationPlan('2026-12-18T00:00:00+00:00', null, [
            $action('CVE-2026-90001', $patch . ' Configuration exposure (assessed separately, also needs investigation): One or more inspected settings are risky.'),
            $action('CVE-2026-90002', $patch),
            $action('CVE-2026-90003', $patch . ' Configuration exposure (assessed separately): No PHP web runtime was identified.'),
        ], []));

        $why = substr($markdown, (int) strpos($markdown, "- **Why:**\n"));
        $why = substr($why, 0, (int) strpos($why, "\n- **Evidence:**"));
        self::assertSame([
            '- **Why:**',
            '  - ' . $patch,
            '  - CVE-2026-90001: Configuration exposure (assessed separately, also needs investigation): One or more inspected settings are risky.',
            '  - CVE-2026-90003: Configuration exposure (assessed separately): No PHP web runtime was identified.',
        ], explode("\n", $why));
    }

    private function buildPlanFor(string $fixture): RemediationPlan
    {
        $inventory = $this->collectInventory($fixture);
        $evaluation = (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load());
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);

        return (new RemediationPlanBuilder())->build($report);
    }

    private static function refusingRunner(string $error): ProcessRunner
    {
        return new class ($error) implements ProcessRunner {
            public function __construct(private readonly string $error) {}

            public function run(ProcessCommandSpec $command): ProcessResult
            {
                return new ProcessResult(null, '', error: $this->error);
            }
        };
    }

    /** @phpstan-return RuntimeInventory */
    private function collectInventory(string $name): array
    {
        $root = dirname(__DIR__) . '/fixtures/runtime/' . $name;

        return (new RuntimeInventoryCollector(
            new FixtureProcessRunner($root),
            $root,
            '2026-10-25T00:00:00Z',
        ))->collect();
    }

    /** @return iterable<string, array{0: string, 1: string, 2?: string}> version, summary row, catalog text to leave out */
    public static function upstreamBranchGaps(): iterable
    {
        yield 'a branch no advisory covers' => ['7.4.33', '| 0 | 0 | 34 | 0 | 0 | No change proposed: the evidence cannot decide 34 advisories: no advisory in this pack lists a fix for the PHP 7.4 branch, which may be end of life; consider moving to a supported PHP branch |'];
        // The state before the November advisories had their 8.6 entries, as for the next new branch.
        yield 'a newer branch only some advisories cover' => ['8.6.1', '| 0 | 0 | 19 | 0 | 15 | No change proposed: the evidence cannot decide 19 advisories: these advisories list no fix for the PHP 8.6 branch, so whether it is affected is not encoded |', ', "8.6": "8.6.0"'];
        yield 'PHP 8.6 with the bundled entries' => ['8.6.1', '| 0 | 1 | 2 | 0 | 31 | Review the flagged configuration for 1 advisory; 2 more advisories have no verdict (see Details) |'];
    }

    #[DataProvider('upstreamBranchGaps')]
    public function test_an_upstream_build_on_a_branch_without_listed_fixes_names_the_branch_gap_as_the_cause(string $version, string $row, string $leaveOut = ''): void
    {
        $root = dirname(__DIR__) . '/fixtures/runtime/container-fpm-upstream';
        $commands = file_get_contents($root . '/commands.json');
        self::assertIsString($commands);
        // The fixture runner reads only commands.json, so the filesystem evidence stays the fixture's own.
        $runnerRoot = sys_get_temp_dir() . '/pra-eol-' . bin2hex(random_bytes(8));
        mkdir($runnerRoot);
        file_put_contents($runnerRoot . '/commands.json', str_replace('8.3.36', $version, $commands));
        try {
            $inventory = (new RuntimeInventoryCollector(new FixtureProcessRunner($runnerRoot), $root, '2026-10-25T00:00:00Z'))->collect();
        } finally {
            unlink($runnerRoot . '/commands.json');
            rmdir($runnerRoot);
        }
        $catalog = AdvisoryCatalog::load();
        if ($leaveOut !== '') {
            $bundled = file_get_contents(dirname(__DIR__, 2) . '/resources/advisories/php2shell/v1.json');
            self::assertIsString($bundled);
            self::assertStringContainsString($leaveOut, $bundled);
            $catalogPath = sys_get_temp_dir() . '/pra-catalog-' . bin2hex(random_bytes(8)) . '.json';
            file_put_contents($catalogPath, str_replace($leaveOut, '', $bundled));
            try {
                $catalog = AdvisoryCatalog::load($catalogPath);
            } finally {
                unlink($catalogPath);
            }
        }
        $evaluation = (new AdvisoryEvaluator())->evaluate($inventory, $catalog);
        $plan = (new RemediationPlanBuilder())->build((new RuntimeAuditReportBuilder())->build($inventory, $evaluation));

        $markdown = (new RemediationReportMarkdownRenderer())->render($plan);

        self::assertStringContainsString($row, $markdown);
        self::assertStringNotContainsString('no vendor backport applies', $markdown);
    }

    public function test_a_summary_with_several_causes_names_the_most_frequent_ones_with_counts(): void
    {
        $actions = [];
        foreach (['cause A' => 4, 'cause B' => 3, 'cause C' => 2, 'cause D' => 1] as $cause => $count) {
            for ($i = 0; $i < $count; ++$i) {
                $cve = sprintf('CVE-2024-%04d', count($actions) + 1);
                $actions[] = new RemediationAction(
                    'action-' . $cve,
                    'cli-aaaa',
                    'PHP CLI',
                    $cve,
                    'Title ' . $cve,
                    RemediationActionKind::AwaitVendorEvidence,
                    'why',
                    [],
                    [],
                    'Wait.',
                    'risk',
                    'rollback',
                    'verify',
                    [],
                    false,
                    reason: ucfirst($cause) . '. Detail for ' . $cve . '.',
                );
            }
        }

        $markdown = (new RemediationReportMarkdownRenderer())->render(new RemediationPlan('2026-12-18T00:00:00+00:00', null, $actions, []));

        self::assertStringContainsString('No change proposed: the evidence cannot decide 10 advisories (4: cause A; 3: cause B; 2: cause C; 1 more for other reasons, see Details)', $markdown);
    }

    public function test_a_merged_report_section_keeps_every_advisorys_configuration_review(): void
    {
        $action = static fn(string $cve, bool $review): RemediationAction => new RemediationAction(
            'action-' . $cve,
            'cli-aaaa',
            'PHP CLI',
            $cve,
            'Title ' . $cve,
            RemediationActionKind::UpgradePackage,
            'why',
            [],
            $review ? ['Take a backup.', 'Review the flagged configuration; upgrading alone does not resolve it.'] : ['Take a backup.'],
            'Upgrade the package.',
            'risk',
            'rollback',
            'verify',
            [],
            false,
            configurationReview: $review,
        );
        $plan = new RemediationPlan('2026-12-17T00:00:00+00:00', null, [
            $action('CVE-2024-0001', false),
            $action('CVE-2024-0002', true),
        ], []);

        $markdown = (new RemediationReportMarkdownRenderer())->render($plan);

        self::assertStringContainsString("\n- **Configuration review required:** CVE-2024-0002\n", $markdown);
        self::assertStringContainsString(
            "\n- **Before you start:**\n  - Take a backup.\n  - CVE-2024-0002: Review the flagged configuration; upgrading alone does not resolve it.\n",
            $markdown,
        );
        self::assertSame(1, substr_count($markdown, 'Take a backup.'));
    }

    /** @return iterable<string, array{list<array{RemediationActionKind, bool}>, string, string}> */
    public static function summaryWordings(): iterable
    {
        $upgrade = RemediationActionKind::UpgradePackage;
        $release = RemediationActionKind::UpgradePhpRelease;
        $review = RemediationActionKind::InvestigateConfiguration;
        $unknown = RemediationActionKind::AwaitVendorEvidence;
        $fixed = RemediationActionKind::NoActionRequired;
        yield 'one upgrade with its configuration review, one no verdict' => [
            [[$upgrade, true], [$unknown, false], [$fixed, false]],
            '| 1 | 0 | 1 | 0 | 1 | Upgrade the vendor PHP package to its fixed build (1 advisory) and review the configuration for this advisory; 1 more advisory has no verdict (see Details) |',
            '**Bottom line:** 1 of 1 runtime subject needs an upgrade. Upgrade the vendor PHP package to its fixed build (1 advisory) and review the configuration for this advisory; 1 more advisory has no verdict (see Details).',
        ];
        yield 'two upgrades, one configuration finding, no undecided advisories' => [
            [[$upgrade, false], [$upgrade, true], [$review, false]],
            '| 2 | 1 | 0 | 0 | 0 | Upgrade the vendor PHP package to its fixed build (2 advisories) and review the configuration for 1 of the 2 advisories; then Review the flagged configuration for 1 advisory |',
            '**Bottom line:** 1 of 1 runtime subject needs an upgrade. Upgrade the vendor PHP package to its fixed build (2 advisories) and review the configuration for 1 of the 2 advisories; then Review the flagged configuration for 1 advisory.',
        ];
        yield 'each review is named in the step of its own advisories' => [
            [[$release, true], [$release, true], [$upgrade, false]],
            '| 3 | 0 | 0 | 0 | 0 | Upgrade PHP 8.2.35 → 8.2.37 and review the configuration for all 2 advisories; then Upgrade the vendor PHP package to its fixed build (1 advisory) |',
            '**Bottom line:** 1 of 1 runtime subject needs an upgrade. Upgrade PHP 8.2.35 → 8.2.37 and review the configuration for all 2 advisories; then Upgrade the vendor PHP package to its fixed build (1 advisory).',
        ];
        yield 'one upstream advisory with its review' => [
            [[$release, true]],
            '| 1 | 0 | 0 | 0 | 0 | Upgrade PHP 8.2.35 → 8.2.37 and review the configuration for this advisory |',
            '**Bottom line:** 1 of 1 runtime subject needs an upgrade. Upgrade PHP 8.2.35 → 8.2.37 and review the configuration for this advisory.',
        ];
        yield 'review only, two undecided' => [
            [[$review, false], [$unknown, false], [$unknown, false]],
            '| 0 | 1 | 2 | 0 | 0 | Review the flagged configuration for 1 advisory; 2 more advisories have no verdict (see Details) |',
            '**Bottom line:** no upgrade is proposed for the 1 runtime subject assessed.',
        ];
        yield 'one undecided advisory' => [
            [[$unknown, false], [$fixed, false]],
            '| 0 | 0 | 1 | 0 | 1 | No change proposed: the evidence cannot decide 1 advisory: ',
            '**Bottom line:** no upgrade is proposed for the 1 runtime subject assessed.',
        ];
        yield 'one not affected, one fixed' => [
            [[RemediationActionKind::NotAffected, false], [$fixed, false]],
            '| 0 | 0 | 0 | 1 | 1 | None: every assessed advisory is fixed or does not affect this PHP branch |',
            '**Bottom line:** no upgrade is proposed for the 1 runtime subject assessed.',
        ];
    }

    /** @return iterable<string, array{list<string>, string}> */
    public static function unidentifiedSubjectWarnings(): iterable
    {
        yield 'with a warning that names the cause' => [['No command ran: the sandbox could not be created (runtime.command_isolation).'], 'Check the report warnings below and identify which PHP runtime serves this host, then re-run the audit.'];
        yield 'without warnings' => [[], 'Identify which PHP runtime serves this host, then re-run the audit.'];
    }

    /** @param list<string> $warnings */
    #[DataProvider('unidentifiedSubjectWarnings')]
    public function test_the_bottom_line_says_no_advisory_could_be_decided_when_no_runtime_subject_was_identified(array $warnings, string $next): void
    {
        $actions = [];
        foreach ([RemediationActionKind::InvestigateUnknownSubject, RemediationActionKind::InvestigateUnknownSubject] as $index => $kind) {
            $actions[] = new RemediationAction(
                'action-' . $index,
                AdvisoryEvaluator::UNIDENTIFIED_SUBJECT_ID,
                'No runtime subject was identified on this host.',
                sprintf('CVE-2024-%04d', $index + 1),
                'Title',
                $kind,
                'The evidence cannot decide this advisory.',
                [],
                [],
                'Act.',
                'risk',
                'rollback',
                'verify',
                [],
                false,
            );
        }

        $markdown = (new RemediationReportMarkdownRenderer())->render(new RemediationPlan('2026-12-18T00:00:00+00:00', null, $actions, $warnings));

        self::assertStringContainsString(
            '**Bottom line:** no runtime subject was identified, so no advisory could be decided (unknown is not safe). ' . $next,
            $markdown,
        );
        self::assertStringNotContainsString('nothing was assessed', $markdown);
        self::assertStringNotContainsString('runtime subject assessed', $markdown);
        self::assertStringNotContainsString('runtime subjects assessed', $markdown);
        self::assertStringContainsString('| No runtime subject was identified on this host. | 0 | 0 | 2 | 0 |', $markdown, 'the summary row is unchanged');
    }

    /** @return iterable<string, array{bool, string}> */
    public static function hostsWithoutAnIdentifiedRuntime(): iterable
    {
        yield 'no PHP at all, so nothing to warn about' => [false, 'Identify which PHP runtime serves this host, then re-run the audit.'];
        yield 'a PHP binary the sandbox refuses to run' => [true, 'Check the report warnings below and identify which PHP runtime serves this host, then re-run the audit.'];
    }

    #[DataProvider('hostsWithoutAnIdentifiedRuntime')]
    public function test_an_inventory_without_an_identified_runtime_reaches_the_undecided_bottom_line_end_to_end(bool $refusedBinary, string $next): void
    {
        $root = sys_get_temp_dir() . '/pra-no-runtime-' . bin2hex(random_bytes(8));
        self::assertTrue(mkdir($root . '/usr/bin', 0700, true));
        try {
            if ($refusedBinary) {
                self::assertNotFalse(file_put_contents($root . '/usr/bin/php', ''));
                self::assertTrue(chmod($root . '/usr/bin/php', 0755));
            }
            $inventory = (new RuntimeInventoryCollector(self::refusingRunner(SystemProcessRunner::ERROR_SANDBOX_REFUSED), $root, '2026-10-25T00:00:00Z'))->collect();
        } finally {
            if (is_file($root . '/usr/bin/php')) {
                unlink($root . '/usr/bin/php');
            }
            rmdir($root . '/usr/bin');
            rmdir($root . '/usr');
            rmdir($root);
        }
        $catalog = AdvisoryCatalog::load();
        $evaluation = (new AdvisoryEvaluator())->evaluate($inventory, $catalog);

        self::assertCount(count($catalog->advisories), $evaluation['assessments']);
        foreach ($evaluation['assessments'] as $assessment) {
            self::assertSame('local-host', $assessment['subject_id'], 'the id is part of the JSON output');
            self::assertSame('unknown', $assessment['verdict']);
        }

        $plan = (new RemediationPlanBuilder())->build((new RuntimeAuditReportBuilder())->build($inventory, $evaluation));
        self::assertSame($refusedBinary, $plan->warnings !== []);
        $markdown = (new RemediationReportMarkdownRenderer())->render($plan);

        self::assertStringContainsString(
            '**Bottom line:** no runtime subject was identified, so no advisory could be decided (unknown is not safe). ' . $next,
            $markdown,
        );
        self::assertStringContainsString(sprintf('| No runtime subject was identified on this host. | 0 | 0 | %d | 0 |', count($catalog->advisories)), $markdown);
        self::assertStringContainsString('**Advisory list:** as of ' . $catalog->asOf . '. Newer advisories, and any others that are not on this list, were not checked.', $markdown);
    }

    public function test_a_php_binary_that_hangs_is_named_in_the_report_end_to_end(): void
    {
        $root = sys_get_temp_dir() . '/pra-hanging-php-' . bin2hex(random_bytes(8));
        self::assertTrue(mkdir($root . '/usr/bin', 0700, true));
        try {
            self::assertNotFalse(file_put_contents($root . '/usr/bin/php', ''));
            self::assertTrue(chmod($root . '/usr/bin/php', 0755));
            $hangingRunner = new class implements ProcessRunner {
                public function run(ProcessCommandSpec $command): ProcessResult
                {
                    return new ProcessResult(9, '', timedOut: true);
                }
            };
            $inventory = (new RuntimeInventoryCollector($hangingRunner, $root, '2026-10-25T00:00:00Z'))->collect();
        } finally {
            if (is_file($root . '/usr/bin/php')) {
                unlink($root . '/usr/bin/php');
            }
            rmdir($root . '/usr/bin');
            rmdir($root . '/usr');
            rmdir($root);
        }

        $plan = (new RemediationPlanBuilder())->build((new RuntimeAuditReportBuilder())->build($inventory, (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load())));

        $warning = 'PHP was found at /usr/bin/php, but running it for the audit timed out, so its version could not be read. Check it with: /usr/bin/php -v';
        self::assertSame([$warning], $plan->warnings);
        $markdown = (new RemediationReportMarkdownRenderer())->render($plan);
        self::assertStringContainsString("## Report warnings\n\n- " . $warning . "\n", $markdown);
        self::assertStringContainsString(
            '**Bottom line:** no runtime subject was identified, so no advisory could be decided (unknown is not safe). Check the report warnings below',
            $markdown,
        );
    }

    /** @param list<array{RemediationActionKind, bool}> $kinds */
    #[DataProvider('summaryWordings')]
    public function test_the_summary_agrees_with_its_columns_and_counts_in_singular_and_plural(array $kinds, string $row, string $bottomLine): void
    {
        $actions = [];
        foreach ($kinds as $index => [$kind, $review]) {
            $actions[] = new RemediationAction(
                'action-' . $index,
                'cli-aaaa',
                'PHP CLI',
                sprintf('CVE-2024-%04d', $index + 1),
                'Title',
                $kind,
                'The evidence cannot decide this advisory.',
                [],
                [],
                'Act.',
                'risk',
                'rollback',
                'verify',
                [],
                false,
                configurationReview: $review,
                upgradeFrom: $kind === RemediationActionKind::UpgradePhpRelease ? '8.2.35' : null,
                upgradeTo: $kind === RemediationActionKind::UpgradePhpRelease ? '8.2.37' : null,
            );
        }

        $markdown = (new RemediationReportMarkdownRenderer())->render(new RemediationPlan('2026-12-18T00:00:00+00:00', null, $actions, []));

        self::assertStringContainsString($row, $markdown);
        self::assertStringContainsString($bottomLine, $markdown);
        self::assertStringNotContainsString('(s)', $markdown);
        self::assertDoesNotMatchRegularExpression('/\b1 (advisories|runtime subjects)\b/', $markdown);
        self::assertStringNotContainsString(') (', $markdown, 'no stacked parentheticals');
        self::assertStringNotContainsString('of these advisories', $markdown, 'every review count names what it is a part of');
    }
}
