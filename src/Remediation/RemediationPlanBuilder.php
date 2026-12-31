<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Remediation;

use DateTimeImmutable;
use voku\PhpRuntimeAudit\Advisories\AdvisoryCatalog;
use voku\PhpRuntimeAudit\Advisories\DpkgVersion;
use voku\PhpRuntimeAudit\Advisories\RuntimeAuditReportBuilder;
use voku\PhpRuntimeAudit\RuntimeInventory\RuntimeInventoryCollector;

/**
 * Builds reviewable remediation proposals from an already-generated runtime audit report.
 *
 * This is a pure transformation: JSON report in, a RemediationPlan out. It never collects new
 * evidence, never executes anything, and never claims an action needs no human approval. The
 * report is treated as untrusted input (it may come from a different host, an older tool
 * version, or a hand-edited file), so every field is type- and shape-checked before use; a
 * record that fails validation is skipped and recorded as a warning rather than guessed at.
 *
 * @phpstan-import-type AdvisoryDefinition from AdvisoryCatalog
 * @phpstan-import-type OpenMitigation from RemediationPlan
 * @phpstan-type ReportFact array{fact_id: string, key: string, value: mixed, source_id: string}
 */
final class RemediationPlanBuilder
{
    /** The upgrade_package action when no single catalogued fixed build can be named. */
    public const UPGRADE_PACKAGE_ACTION = 'Upgrade the vendor-maintained PHP package identified for this subject to the fixed version published in the advisory, using your distribution\'s normal package manager.';

    private const MAX_RECORDS = RuntimeAuditReportBuilder::MAX_REPORT_RECORDS;
    private const MAX_FACTS = RuntimeAuditReportBuilder::MAX_REPORT_FACTS;

    private readonly AdvisoryCatalog $catalog;

    /** @param ?DateTimeImmutable $now time of the plan, null for the current time; its UTC day decides the PHP branch support */
    public function __construct(?AdvisoryCatalog $catalog = null, private readonly ?DateTimeImmutable $now = null)
    {
        $this->catalog = $catalog ?? AdvisoryCatalog::load();
    }

    /** @param array<string, mixed> $report */
    public function build(array $report): RemediationPlan
    {
        $warnings = [];
        $generatedAt = gmdate('Y-m-d\TH:i:s\Z', $this->now?->getTimestamp());
        $records = $report['records'] ?? null;
        if (!is_array($records) || !array_is_list($records) || count($records) > self::MAX_RECORDS) {
            return new RemediationPlan($generatedAt, null, [], ['The report has no usable records array; no proposals could be built.']);
        }

        /** @var array<string, true> $duplicateFactIds */
        $duplicateFactIds = [];
        $skippedEvidence = false;
        $facts = $this->extractFacts($records, $warnings, $duplicateFactIds, $skippedEvidence);
        $factsById = [];
        $factsByKey = [];
        /** @var array<string, true> $duplicateAssessmentBasisKeys */
        $duplicateAssessmentBasisKeys = [];
        foreach ($facts as $fact) {
            $factsById[$fact['fact_id']] = $fact;
            if (str_ends_with($fact['key'], '.assessment_basis') && isset($factsByKey[$fact['key']])) {
                // Two observations claiming one security basis make its
                // provenance ambiguous, even when only one fact was cited.
                $duplicateAssessmentBasisKeys[$fact['key']] = true;
            }
            $factsByKey[$fact['key']] = $fact;
        }
        $advisoriesByCve = [];
        foreach ($this->catalog->advisories as $advisory) {
            $advisoriesByCve[$advisory['cve']] = $advisory;
        }

        $everySubjectAssessed = true;
        foreach ($records as $record) {
            if (!is_array($record) || ($record['record_type'] ?? null) !== 'coverage' || !is_array($record['entries'] ?? null)) {
                continue;
            }
            foreach ($record['entries'] as $entry) {
                if (is_array($entry) && ($entry['check_id'] ?? null) === 'advisory.assessment-budget' && ($entry['status'] ?? null) !== 'attempted') {
                    $everySubjectAssessed = false;
                    $warnings[] = 'Not every runtime subject was assessed: the report hit its assessment budget, so some subjects have no proposals here. See the advisory.assessment-budget coverage entry; absence of a proposal is not evidence of safety.';
                }
                if (is_array($entry) && ($entry['check_id'] ?? null) === 'runtime.command_isolation' && ($entry['status'] ?? null) !== 'attempted') {
                    // Pick the cause by the collector's exact gap text; any other text (an older or
                    // edited report) keeps the wording that names both causes.
                    $warnings[] = match ($entry['gap'] ?? null) {
                        RuntimeInventoryCollector::COMMAND_ISOLATION_TOOLS_MISSING_GAP => 'No command ran: setpriv or unshare is missing, so only files were read. Run apt install util-linux, dnf install util-linux or (Alpine) apk add busybox, or use a container with --network none --security-opt no-new-privileges (runtime.command_isolation).',
                        RuntimeInventoryCollector::COMMAND_ISOLATION_GAP => 'No command ran: the sandbox self-test failed, mostly because user namespaces are refused, so the audit read only files. Run as root on the host, or in a container with --network none --security-opt no-new-privileges (runtime.command_isolation).',
                        default => 'No command ran: the sandbox could not be created (setpriv/unshare missing or user namespaces refused). Run as root on the host, or in a container with --network none --security-opt no-new-privileges (runtime.command_isolation).',
                    };
                    if (($factsByKey['packages.state']['value'] ?? null) === 'unknown' && is_string($factsByKey['packages.manager']['value'] ?? null)) {
                        $cause = $factsByKey['packages.manager']['value'] === 'apk' && isset($factsByKey['packages.file_observation.reason'])
                            ? '/lib/apk/db/installed is damaged, over 8 MiB or not readable'
                            : 'no command could read it';
                        $warnings[] = 'The package list is unknown too: ' . $cause . '. Without it, most advisories stay "no verdict", also for a PHP that already has the fix (runtime.packages).';
                    }
                }
                if (is_array($entry) && ($entry['check_id'] ?? null) === 'runtime.workers'
                    && is_string($entry['gap'] ?? null)
                    && str_contains($entry['gap'], RuntimeInventoryCollector::FPM_WORKER_ACCESS_DENIED_GAP)) {
                    $warnings[] = 'PHP-FPM worker version unknown: /proc links denied. Host FPM: audit as root there. Container FPM: audit a disposable copy run with --network none --security-opt no-new-privileges --cap-add SYS_PTRACE, never the live one (runtime.workers).';
                }
                if (is_array($entry) && ($entry['check_id'] ?? null) === 'runtime.workers'
                    && is_string($entry['gap'] ?? null)
                    && str_contains($entry['gap'], RuntimeInventoryCollector::WORKER_LIMIT_GAP)) {
                    $warnings[] = sprintf(
                        'Not every process was read: the audit reads at most %d PHP-FPM and Apache processes and stops looking after %d processes in total. Further ones are neither assessed nor counted, so another PHP version may run unseen (runtime.workers).',
                        RuntimeInventoryCollector::MAX_WORKERS,
                        RuntimeInventoryCollector::MAX_PROCESSES,
                    );
                }
                if (is_array($entry) && ($entry['check_id'] ?? null) === 'advisory.assessment_targets' && ($entry['status'] ?? null) !== 'attempted') {
                    $everySubjectAssessed = false;
                    $warnings[] = 'Not every runtime subject was assessed: the report hit its assessment target limit, so some subjects have no proposals here. See the advisory.assessment_targets coverage entry; absence of a proposal is not evidence of safety.';
                }
            }
        }
        array_push($warnings, ...PhpProbeWarnings::fromFacts($factsByKey));

        $actions = [];
        foreach ($records as $record) {
            if (!is_array($record) || ($record['record_type'] ?? null) !== 'assessment') {
                continue;
            }
            /** @var array<string, mixed> $record */
            $action = $this->buildAction($record, $factsById, $factsByKey, $duplicateAssessmentBasisKeys, $duplicateFactIds, $advisoriesByCve, $warnings);
            if ($action !== null) {
                $actions[] = $action;
            }
        }

        // A skipped fact could state another version, so then no fact decides the support.
        $unambiguousFacts = $skippedEvidence ? [] : self::unambiguousFacts($facts);
        $actionsBySubject = [];
        foreach ($actions as $action) {
            $actionsBySubject[$action->subjectId][] = $action;
        }
        $branchSupport = [];
        foreach ($actionsBySubject as $subjectActions) {
            $branchSupport[] = $this->branchSupport($subjectActions, $unambiguousFacts, substr($generatedAt, 0, 10));
        }

        $summary = $report['summary'] ?? null;
        $distribution = is_array($summary) ? ($summary['distribution'] ?? null) : null;

        return new RemediationPlan(
            $generatedAt,
            is_string($distribution) ? SafeText::plain($distribution, 64) : null,
            $actions,
            $warnings,
            $skippedEvidence ? null : self::advisoriesAsOf($facts),
            $branchSupport,
            // A PHP that was found but not assessed can be the one that a setting fits, so then none is left out.
            ...$this->openMitigations($actions, $everySubjectAssessed ? $unambiguousFacts : []),
        );
    }

    /**
     * The settings that the catalog names for every advisory that is still open for at least one subject:
     * first those that fit one of these subjects, then those that fit none of them. A setting fits when the
     * PHP branch has it and when it works for this kind of PHP. What the report does not tell, or tells
     * twice, never leaves a setting out.
     *
     * @param list<RemediationAction> $actions
     * @param array<string, ReportFact> $factsByKey
     * @return array{list<OpenMitigation>, list<OpenMitigation>}
     */
    private function openMitigations(array $actions, array $factsByKey): array
    {
        $subjects = [];
        $open = [];
        foreach ($actions as $action) {
            if (!in_array($action->kind, [RemediationActionKind::NoActionRequired, RemediationActionKind::NotAffected], true)) {
                $open[$action->cve][] = $subjects[$action->subjectId] ??= SubjectIdentity::resolveIndexed($factsByKey, $action->subjectId);
            }
        }
        $fitting = [];
        $leftOut = [];
        foreach ($this->catalog->advisories as $advisory) {
            foreach (isset($open[$advisory['cve']]) ? $advisory['mitigations'] : [] as $mitigation) {
                $fits = false;
                foreach ($open[$advisory['cve']] as $subject) {
                    $branch = self::versionBranch($subject->version);
                    $fits = $fits || (($mitigation['php_since'] === null || $branch === null || version_compare($branch, $mitigation['php_since'], '>='))
                        && ($mitigation['sapis'] === [] || $subject->sapis === null || array_intersect($mitigation['sapis'], $subject->sapis) !== []));
                }
                if ($fits) {
                    $fitting[] = ['cve' => $advisory['cve'], ...$mitigation];
                } else {
                    $leftOut[] = ['cve' => $advisory['cve'], ...$mitigation];
                }
            }
        }

        return [$fitting, $leftOut];
    }

    /**
     * A runtime counts as an upstream build only when the basis of each of its assessments says so,
     * the package inventory backs it, and its version is a plain release. This reads the bases
     * themselves instead of an assessment's citations, because an unknown verdict cites none, which
     * is the usual verdict on a branch that no advisory fixes any more.
     *
     * @param non-empty-list<RemediationAction> $actions all actions of one subject
     * @param array<string, ReportFact> $factsByKey
     */
    private function branchSupport(array $actions, array $factsByKey, string $today): PhpBranchSupport
    {
        $subjectId = $actions[0]->subjectId;
        $version = SubjectIdentity::resolveIndexed($factsByKey, $subjectId)->version;
        $provenUpstreamBuild = $version !== null && self::upstreamVersion($version) === $version && !str_starts_with($subjectId, 'package-');
        foreach ($actions as $action) {
            $basis = $factsByKey['advisory.' . $action->cve . '.' . $subjectId . '.assessment_basis']['value'] ?? null;
            if ($basis instanceof \stdClass) {
                $basis = get_object_vars($basis);
            }
            $provenUpstreamBuild = $provenUpstreamBuild && is_array($basis)
                && ($basis['patch_basis'] ?? null) === 'upstream_release'
                && self::inventoryHasNoPhpPackage($factsByKey, $basis['package_manager'] ?? null);
        }

        return PhpBranchSupport::assess(
            $subjectId,
            self::versionBranch(self::upstreamVersion($version)),
            $provenUpstreamBuild,
            $this->catalog->securitySupportUntil,
            $today,
        );
    }

    /**
     * The facts by key, without those that the report contradicts or repeats: a key stated twice, and
     * the id of a subject that more than one item carries, because each item can state another version.
     *
     * @param list<ReportFact> $facts
     * @return array<string, ReportFact>
     */
    private static function unambiguousFacts(array $facts): array
    {
        $subjectIds = [];
        foreach ($facts as $index => $fact) {
            if (str_ends_with($fact['key'], '.id') && is_string($fact['value'])) {
                $subjectIds[$index] = $fact['value'];
            }
        }
        $keyCounts = array_count_values(array_column($facts, 'key'));
        $subjectCounts = array_count_values($subjectIds);

        $unambiguous = [];
        foreach ($facts as $index => $fact) {
            if ($keyCounts[$fact['key']] === 1 && (!isset($subjectIds[$index]) || $subjectCounts[$subjectIds[$index]] === 1)) {
                $unambiguous[$fact['key']] = $fact;
            }
        }

        return $unambiguous;
    }

    /**
     * A complete dpkg or apk package inventory that holds no PHP-named package.
     *
     * @param array<string, ReportFact> $factsByKey
     */
    private static function inventoryHasNoPhpPackage(array $factsByKey, mixed $packageManager): bool
    {
        return ($factsByKey['packages.state']['value'] ?? null) === 'attempted'
            && in_array($factsByKey['packages.manager']['value'] ?? null, ['dpkg', 'apk'], true)
            && $packageManager === $factsByKey['packages.manager']['value']
            && ($factsByKey['packages.inventory_count']['value'] ?? null) === 0
            && ($factsByKey['packages.php_named_record_count']['value'] ?? null) === 0
            && ($factsByKey['packages.truncated']['value'] ?? null) === false;
    }

    /**
     * The date of the advisory list the audit used. It never falls back to the catalog loaded here,
     * which may be newer. All facts that state the date have to agree. Do not call it when evidence
     * was skipped, because that is not among $facts and could state another date.
     *
     * @phpstan-param list<ReportFact> $facts
     */
    private static function advisoriesAsOf(array $facts): ?string
    {
        $asOf = null;
        foreach ($facts as $fact) {
            if (!str_starts_with($fact['key'], 'advisory.')) {
                continue;
            }
            $value = $fact['value'] instanceof \stdClass ? get_object_vars($fact['value']) : $fact['value'];
            if (str_ends_with($fact['key'], '.as_of')) {
                $date = $value;
            } elseif (is_array($value) && array_key_exists('as_of', $value)) {
                $date = $value['as_of'];
            } elseif ($fact['key'] === 'advisory.catalog') {
                return null;
            } else {
                continue;
            }
            if (!is_string($date)
                || preg_match('/\A([0-9]{4})-([0-9]{2})-([0-9]{2})\z/', $date, $parts) !== 1
                || !checkdate((int) $parts[2], (int) $parts[3], (int) $parts[1])
                || ($asOf !== null && $date !== $asOf)) {
                return null;
            }
            $asOf = $date;
        }

        return $asOf;
    }

    /**
     * @param list<mixed> $records
     * @param list<string> $warnings
     * @param array<string, true> $duplicateFactIds
     * @param bool $skippedEvidence set to true when a fact, an observation or a record without a type is skipped; other record types are not evidence
     * @phpstan-return list<ReportFact>
     */
    private function extractFacts(array $records, array &$warnings, array &$duplicateFactIds, bool &$skippedEvidence): array
    {
        $foundObservation = false;
        $facts = [];
        $seenFactIds = [];
        foreach ($records as $record) {
            if (!is_array($record) || !is_string($record['record_type'] ?? null)) {
                $skippedEvidence = true;

                continue;
            }
            if ($record['record_type'] !== 'observation') {
                continue;
            }
            $foundObservation = true;
            $rawFacts = $record['facts'] ?? null;
            if (!is_array($rawFacts) || !array_is_list($rawFacts)) {
                $skippedEvidence = true;
                $warnings[] = 'The observation record has no usable facts list; evidence citations will be incomplete.';

                continue;
            }
            foreach ($rawFacts as $fact) {
                if (!is_array($fact) || !is_string($fact['fact_id'] ?? null)
                    || !is_string($fact['key'] ?? null) || !is_string($fact['source_id'] ?? null)) {
                    $skippedEvidence = true;

                    continue;
                }
                if (isset($seenFactIds[$fact['fact_id']])) {
                    // Duplicate identifiers make citations ambiguous even if the
                    // first observation appears valid. Never silently trust it.
                    $duplicateFactIds[$fact['fact_id']] = true;
                    $skippedEvidence = true;

                    continue;
                }
                if (count($facts) >= self::MAX_FACTS) {
                    $skippedEvidence = true;
                    $warnings[] = 'The report exceeds the supported fact count; evidence citations may be incomplete.';

                    return $facts;
                }
                $facts[] = [
                    'fact_id' => $fact['fact_id'],
                    'key' => $fact['key'],
                    'value' => $fact['value'] ?? null,
                    'source_id' => $fact['source_id'],
                ];
                $seenFactIds[$fact['fact_id']] = true;
            }
        }

        if (!$foundObservation) {
            $warnings[] = 'No observation record was found; evidence citations will be incomplete.';
        }

        return $facts;
    }

    /**
     * @param array<string, mixed> $record
     * @param array<string, ReportFact> $factsById
     * @param array<string, ReportFact> $factsByKey
     * @param array<string, true> $duplicateAssessmentBasisKeys
     * @param array<string, true> $duplicateFactIds
     * @phpstan-param array<string, AdvisoryDefinition> $advisoriesByCve
     * @param list<string> $warnings
     */
    private function buildAction(array $record, array $factsById, array $factsByKey, array $duplicateAssessmentBasisKeys, array $duplicateFactIds, array $advisoriesByCve, array &$warnings): ?RemediationAction
    {
        $recordId = $record['record_id'] ?? null;
        $subjectId = $record['subject_id'] ?? null;
        $verdict = $record['verdict'] ?? null;
        $patchStatus = $record['patch_status'] ?? null;
        $rationale = $record['rationale'] ?? null;
        $patchEvidenceIds = $record['patch_evidence_ids'] ?? null;
        if (!is_string($recordId) || !is_string($subjectId) || $subjectId === ''
            || !is_string($verdict) || !is_string($rationale)
            || !is_array($patchEvidenceIds) || !array_is_list($patchEvidenceIds)) {
            $warnings[] = 'An assessment record is missing required fields and was skipped.';

            return null;
        }
        $parts = explode(':', $recordId, 3);
        if (count($parts) !== 3 || $parts[0] !== 'assessment' || preg_match('/\ACVE-[0-9]{4}-[0-9]{4,}\z/', $parts[1]) !== 1 || $parts[2] !== $subjectId) {
            $warnings[] = 'An assessment record_id is malformed or inconsistent with its subject_id and was skipped.';

            return null;
        }
        $cve = $parts[1];
        $advisory = $advisoriesByCve[$cve] ?? null;
        $validPatchEvidenceIds = [];
        // The producer keys each assessment basis by this assessment's
        // subject_id (also used as its target ID), including web workers.
        // Another PHP subject's basis must not substantiate this verdict.
        $assessmentBasisKey = 'advisory.' . $cve . '.' . $subjectId . '.assessment_basis';
        $hasMatchingPatchBasis = false;
        foreach ($patchEvidenceIds as $evidenceId) {
            if (is_string($evidenceId) && isset($factsById[$evidenceId])) {
                $validPatchEvidenceIds[] = $evidenceId;
                // Identity facts and another subject's advisory facts
                // are not evidence that this particular runtime is fixed.
                if ($factsById[$evidenceId]['key'] === $assessmentBasisKey && !isset($duplicateFactIds[$evidenceId])) {
                    $basisValue = $factsById[$evidenceId]['value'];
                    if ($basisValue instanceof \stdClass) {
                        $basisValue = get_object_vars($basisValue);
                    }
                    // A matching key with only blank provenance or rationale is
                    // not usable evidence that this particular subject is fixed.
                    if (is_array($basisValue)
                        && self::hasCveVendorAdvisoryUrl($basisValue['source_url'] ?? null, $advisory)
                        && self::hasVisibleText($basisValue['reason'] ?? null)) {
                        $hasMatchingPatchBasis = true;
                    }
                }
            } elseif (is_string($evidenceId)) {
                $warnings[] = sprintf('%s cites evidence_id "%s" that does not match any fact in this report; it was dropped.', $cve, SafeText::plain($evidenceId, 64));
            }
        }

        foreach ($patchEvidenceIds as $evidenceId) {
            if (is_string($evidenceId) && isset($duplicateFactIds[$evidenceId])) {
                $warnings[] = sprintf('%s cites duplicate fact_id "%s"; its patch evidence is ambiguous.', $cve, SafeText::plain($evidenceId, 64));
            }
        }

        if (isset($duplicateAssessmentBasisKeys[$assessmentBasisKey])) {
            $warnings[] = sprintf(
                '%s has conflicting assessment basis facts for %s; the fixed verdict cannot be trusted.',
                $cve,
                SafeText::plain($subjectId, 64),
            );
            $hasMatchingPatchBasis = false;
        }

        $upstreamRelease = isset($duplicateAssessmentBasisKeys[$assessmentBasisKey])
            ? null
            : $this->upstreamReleaseBasis($assessmentBasisKey, $advisory, $validPatchEvidenceIds, $factsById, $duplicateFactIds);
        $basisReason = null;
        $basisFactValue = $factsByKey[$assessmentBasisKey]['value'] ?? null;
        if ($basisFactValue instanceof \stdClass) {
            $basisFactValue = get_object_vars($basisFactValue);
        }
        if (is_array($basisFactValue) && self::hasVisibleText($basisFactValue['reason'] ?? null) && is_string($basisFactValue['reason'])) {
            $basisReason = SafeText::plain($basisFactValue['reason'], 512);
        }

        $vendorFixedBuild = isset($duplicateAssessmentBasisKeys[$assessmentBasisKey]) || !$hasMatchingPatchBasis || $patchStatus !== 'potentially_affected'
            ? null
            : self::vendorFixedBuild($advisory, $basisFactValue, $factsById, $factsByKey, $validPatchEvidenceIds);

        $identity = SubjectIdentity::resolveIndexed($factsByKey, $subjectId);
        // Identity facts identify the subject; they do not establish the patch verdict.
        $validEvidenceIds = array_values(array_unique([...$validPatchEvidenceIds, ...$identity->evidenceIds]));
        // A configuration finding is its own axis: an unpatched verdict outranks it, but an
        // upgrade alone does not resolve it, so the upgrade proposal carries it along.
        $exposureState = $this->configurationExposureState($cve, $subjectId, $factsByKey);
        // Some advisories need a configuration step even after the update (the catalog marks the
        // mitigation required-for-explicit-enable); the upgrade proposal names it up front, whatever
        // the exposure state, instead of leaving it to the re-run after the upgrade.
        $afterUpdateMitigation = $exposureState !== null && $exposureState !== 'needs_investigation'
            ? self::afterUpdateMitigation($advisory)
            : null;
        $configurationReview = $verdict === 'potentially_affected'
            && ($exposureState === 'needs_investigation' || $afterUpdateMitigation !== null);
        if ($verdict === 'needs_investigation' || $configurationReview) {
            $configurationEvidenceIds = $this->configurationEvidenceIds($cve, $subjectId, $factsById, $factsByKey, $configurationReview);
            $validEvidenceIds = array_values(array_unique([...$validEvidenceIds, ...$configurationEvidenceIds]));
        }
        $configurationPrerequisite = $afterUpdateMitigation === null
            ? 'This subject also has a configuration finding for this advisory (configuration_exposure: needs_investigation). Review the cited configuration evidence as part of the same change: upgrading alone does not resolve it.'
            : sprintf(
                'Upgrading alone does not resolve this advisory; it also requires: %s (configuration_exposure: %s). Review this, and any cited configuration evidence, as part of the same change.',
                $afterUpdateMitigation,
                $exposureState,
            );

        $advisoryTitle = $advisory !== null ? SafeText::plain($advisory['title']) : 'Advisory not found in the loaded catalog';
        $sourceNote = $advisory !== null ? sprintf(' See the advisory source for the authoritative fixed version: %s', $advisory['source_url']) : '';

        $actionId = 'remediation.' . $cve . '.' . substr(hash('sha256', $subjectId), 0, 12);
        // The evidence schema allows 2000 characters, each of up to 4 bytes.
        $safeRationale = SafeText::plain($rationale, 8000);

        $verifiedFixedUnknowns = [
            'A matched package version is not proof the running worker process was restarted since patching.',
            'Host compromise status is tracked independently of patch status and remains unknown regardless of this verdict.',
        ];
        $upstreamFixed = $upstreamRelease !== null && version_compare($upstreamRelease['runtime'], $upstreamRelease['fixed'], '>=');
        if ($verdict === 'verified_fixed' && (!($hasMatchingPatchBasis || $upstreamFixed) || $patchStatus !== 'verified_fixed')) {
            $warnings[] = sprintf(
                '%s claims verified_fixed for %s with no resolvable patch evidence or inconsistent fixed patch status; the remediation recommendation was downgraded to unknown.',
                $cve,
                $subjectId,
            );
            // A no-action recommendation requires both explicit security fields to
            // agree and a cited patch basis for this exact CVE and runtime subject.
            // Subject identity alone is not patch proof.
            $verdict = 'unknown';
            $safeRationale = 'The source assessment claims a fixed build without consistent verified patch status and citable patch evidence in this report.';
            $basisReason = $safeRationale;
        }
        if ($verdict === 'not_affected' && ($patchStatus !== 'not_affected' || isset($duplicateAssessmentBasisKeys[$assessmentBasisKey])
            || !$this->provesUnaffectedBranch($assessmentBasisKey, $advisory, $identity->version, $validPatchEvidenceIds, $factsById, $duplicateFactIds))) {
            $warnings[] = sprintf(
                '%s claims not_affected for %s without evidence for a PHP branch that the advisory leaves out, or with an inconsistent patch status; the remediation recommendation was downgraded to unknown.',
                $cve,
                $subjectId,
            );
            $verdict = 'unknown';
            $safeRationale = 'The source assessment claims that this PHP is not affected, without consistent and citable evidence for its PHP branch in this report.';
            $basisReason = $safeRationale;
        }
        if ($verdict === 'potentially_affected' && $upstreamRelease !== null && !$upstreamFixed) {
            return new RemediationAction(
                $actionId,
                $subjectId,
                $identity->label,
                $cve,
                $advisoryTitle,
                RemediationActionKind::UpgradePhpRelease,
                sprintf('%s (%s): this upstream PHP %s build is below the upstream fix %s. %s', $advisoryTitle, $cve, $upstreamRelease['runtime'], $upstreamRelease['fixed'], $safeRationale),
                $validEvidenceIds,
                [
                    'Confirm a maintenance window with stakeholders before replacing a production PHP runtime.',
                    'Record the current PHP version, build options and loaded extensions (or the current container image digest) so the change can be reversed.',
                    ...($configurationReview ? [$configurationPrerequisite] : []),
                ],
                sprintf('Rebuild or redeploy this runtime on PHP %s or later of the same branch (for a container, move to a base image tag that ships PHP %s or later). No package manager can apply a vendor fix to this build.', $upstreamRelease['fixed'], $upstreamRelease['fixed']),
                'Replacing the PHP build restarts PHP-FPM, Apache or CLI workloads and can change extension or build behaviour; test the new build before production.',
                'Keep the previous build or image digest so it can be redeployed if the new version causes a regression.',
                'After redeploying, re-run this tool and confirm the runtime reports the new version and this subject\'s patch_status becomes verified_fixed.',
                [
                    'Whether this build carries local patches that the version label does not show.',
                    'Host compromise status is tracked independently of patch status and remains unknown regardless of this verdict.',
                ],
                true,
                $basisReason,
                $upstreamRelease['runtime'],
                $upstreamRelease['fixed'],
                $advisory['source_url'] ?? null,
                $configurationReview,
            );
        }

        return match ($verdict) {
            'verified_fixed' => new RemediationAction(
                $actionId,
                $subjectId,
                $identity->label,
                $cve,
                $advisoryTitle,
                RemediationActionKind::NoActionRequired,
                $hasMatchingPatchBasis
                    ? sprintf('%s (%s): current evidence matches a vendor-fixed build for this subject. %s', $advisoryTitle, $cve, $safeRationale)
                    : sprintf('%s (%s): this upstream PHP build is at or above the upstream fix release. %s', $advisoryTitle, $cve, $safeRationale),
                $validEvidenceIds,
                [],
                'No remediation action is required for this subject based on current evidence.',
                'None; this is a no-action recommendation.',
                'Not applicable.',
                'Re-run the audit after any future change and confirm patch_status remains verified_fixed.',
                $verifiedFixedUnknowns,
                false,
                $basisReason,
                sourceUrl: $advisory['source_url'] ?? null,
            ),
            'not_affected' => new RemediationAction(
                $actionId,
                $subjectId,
                $identity->label,
                $cve,
                $advisoryTitle,
                RemediationActionKind::NotAffected,
                sprintf('%s (%s): the advisory leaves the PHP branch of this subject out of its affected versions. %s', $advisoryTitle, $cve, $safeRationale),
                $validEvidenceIds,
                [],
                'No remediation action is required for this subject: the advisory does not count its PHP branch as affected.',
                'None; this is a no-action recommendation.',
                'Not applicable.',
                'Re-run the audit after a change to another PHP branch, because the answer depends on the branch.',
                ['Whether a vendor or a local patch added the affected code to this build, and whether someone attacked this host before.'],
                false,
                $basisReason,
                sourceUrl: $advisory['source_url'] ?? null,
            ),
            'potentially_affected' => new RemediationAction(
                $actionId,
                $subjectId,
                $identity->label,
                $cve,
                $advisoryTitle,
                RemediationActionKind::UpgradePackage,
                sprintf('%s (%s): current evidence is below the sourced fixed build for this subject. %s', $advisoryTitle, $cve, $safeRationale),
                $validEvidenceIds,
                [
                    'Confirm a maintenance window with stakeholders before changing production PHP packages.',
                    'Record the currently installed package version so the change can be reversed.',
                    'Confirm the vendor-published fixed version against the advisory source before proceeding.',
                    ...($configurationReview ? [$configurationPrerequisite] : []),
                ],
                ($vendorFixedBuild !== null
                    ? sprintf('Upgrade the vendor-maintained PHP package identified for this subject to %s or later (the fixed build in the catalogued vendor rule), using your distribution\'s normal package manager.', $vendorFixedBuild['version'])
                    : self::UPGRADE_PACKAGE_ACTION) . $sourceNote,
                'Upgrading a PHP package can restart PHP-FPM or Apache workers and interrupt in-flight requests; a version change may also alter other runtime behavior.',
                'Keep the previously installed package version recorded before upgrading so it can be reinstalled if the change causes a regression; validate any downgrade procedure outside production first.',
                'After upgrading and restarting the affected worker, re-run this tool and confirm this subject\'s patch_status becomes verified_fixed against fresh evidence; separately confirm application behavior.',
                [
                    'Whether a vendor-specific backport beyond the catalogued rule already applies to this exact package build.',
                    'Whether other configuration in this environment needs to change as part of the same maintenance window.',
                ],
                true,
                $basisReason,
                sourceUrl: $advisory['source_url'] ?? null,
                configurationReview: $configurationReview,
                fixedBuild: $vendorFixedBuild['version'] ?? null,
                fixedBuildVendor: $vendorFixedBuild['vendor'] ?? null,
            ),
            'needs_investigation' => new RemediationAction(
                $actionId,
                $subjectId,
                $identity->label,
                $cve,
                $advisoryTitle,
                RemediationActionKind::InvestigateConfiguration,
                sprintf('%s (%s): evidence shows a configuration or process condition that needs human review; this is not a confirmed patch verdict. %s', $advisoryTitle, $cve, $safeRationale),
                $validEvidenceIds,
                ['Review the cited configuration evidence against your organization\'s hardening baseline before changing anything.'],
                'Have an administrator manually review the cited configuration and process evidence; do not change production configuration automatically.',
                'Manually changing session, upload, or pool configuration can affect running applications that depend on current behavior, and reloading a worker to apply a configuration change causes a brief interruption.',
                'Keep a copy of the current configuration file before making any change.',
                'After any configuration change, reload the affected worker, re-run this tool, and confirm the relevant configuration facts reflect the intended state.',
                [
                    'Whether this configuration is intentional for this environment.',
                    'Patch status for this subject is tracked independently of this configuration finding.',
                ],
                true,
                $basisReason,
                sourceUrl: $advisory['source_url'] ?? null,
            ),
            'unknown' => $identity->kind === 'unknown'
                ? new RemediationAction(
                    $actionId,
                    $subjectId,
                    $identity->label,
                    $cve,
                    $advisoryTitle,
                    RemediationActionKind::InvestigateUnknownSubject,
                    sprintf('%s (%s): no runtime subject could be correlated to this assessment, so applicability cannot be determined. %s', $advisoryTitle, $cve, $safeRationale),
                    $validEvidenceIds,
                    [],
                    'Manually verify which PHP runtime(s) serve this host and re-run the audit tool with appropriate access.',
                    'None; no change is proposed.',
                    'Not applicable.',
                    'Re-run the inventory collector and confirm at least one runtime or worker subject is discovered for this host.',
                    ['Which PHP runtime, if any, actually serves this host.', sprintf('Whether this host is affected by %s at all.', $cve)],
                    false,
                    $basisReason,
                    sourceUrl: $advisory['source_url'] ?? null,
                )
                : new RemediationAction(
                    $actionId,
                    $subjectId,
                    $identity->label,
                    $cve,
                    $advisoryTitle,
                    RemediationActionKind::AwaitVendorEvidence,
                    sprintf('%s (%s): vendor or package provenance evidence is insufficient to determine patch status for this subject. %s', $advisoryTitle, $cve, $safeRationale),
                    $validEvidenceIds,
                    [
                        'Identify the exact OS distribution and release serving this subject.',
                        'Confirm whether your vendor backports security fixes independently of upstream version numbers.',
                    ],
                    'Do not assume this subject is vulnerable or fixed. Monitor official vendor and distribution security advisories for this package, and re-run the audit once new vendor evidence is available.' . $sourceNote,
                    'Treating an unknown verdict as safe could leave a real vulnerability unaddressed; treating it as vulnerable could cause an unnecessary, potentially disruptive change.',
                    'Not applicable (no change proposed).',
                    'Re-run the audit after vendor provenance evidence becomes available and confirm the verdict updates accordingly.',
                    [
                        'Vendor backport status for this exact package or version.',
                        'Whether the running worker binary matches any package evidence that does exist.',
                    ],
                    false,
                    $basisReason,
                    sourceUrl: $advisory['source_url'] ?? null,
                ),
            default => $this->recordUnsupportedVerdict($warnings, $cve),
        };
    }

    /**
     * The upstream-release basis of a package-free runtime, re-derived from cited report facts and
     * the trusted catalog: the cited basis must name it, cite the advisory's own upstream source,
     * and cite a complete package inventory holding no PHP-named package plus a plain release
     * version for this runtime. Anything else is no upstream basis.
     *
     * @phpstan-param AdvisoryDefinition|null $advisory
     * @param list<string> $citedFactIds
     * @param array<string, ReportFact> $factsById
     * @param array<string, true> $duplicateFactIds
     * @return array{runtime: string, fixed: string}|null
     */
    private function upstreamReleaseBasis(string $assessmentBasisKey, ?array $advisory, array $citedFactIds, array $factsById, array $duplicateFactIds): ?array
    {
        $cited = self::citedFactsByKey($citedFactIds, $factsById, $duplicateFactIds);
        $basis = self::upstreamBasis($assessmentBasisKey, $advisory, $cited);
        if ($advisory === null || $basis === null || ($basis['patch_basis'] ?? null) !== 'upstream_release'
            || !self::inventoryHasNoPhpPackage($cited, $basis['package_manager'] ?? null)) {
            return null;
        }
        $runtime = self::citedRuntimeVersion($basis, $citedFactIds, $factsById);
        if (!is_string($runtime) || preg_match('/\A([0-9]{1,3}\.[0-9]{1,3})\.[0-9]{1,4}\z/', $runtime, $matches) !== 1) {
            return null;
        }
        $fixed = $advisory['fixed_upstream'][$matches[1]] ?? null;

        return $fixed === null ? null : ['runtime' => $runtime, 'fixed' => $fixed];
    }

    /**
     * Whether the cited version is on a PHP branch that the trusted catalog lists as not affected, and
     * the subject's own version, where the report has one, on such a branch too. The branch alone
     * decides this, so unlike a fix it needs no proof of the package.
     *
     * @phpstan-param AdvisoryDefinition|null $advisory
     * @param list<string> $citedFactIds
     * @param array<string, ReportFact> $factsById
     * @param array<string, true> $duplicateFactIds
     */
    private function provesUnaffectedBranch(string $assessmentBasisKey, ?array $advisory, ?string $ownVersion, array $citedFactIds, array $factsById, array $duplicateFactIds): bool
    {
        $basis = self::upstreamBasis($assessmentBasisKey, $advisory, self::citedFactsByKey($citedFactIds, $factsById, $duplicateFactIds));
        $branches = $advisory['not_affected_upstream']['branches'] ?? [];

        return $basis !== null && in_array($basis['patch_basis'] ?? null, ['upstream_branch', 'upstream_release'], true)
            && in_array(self::versionBranch(self::citedRuntimeVersion($basis, $citedFactIds, $factsById)), $branches, true)
            && ($ownVersion === null || in_array(self::versionBranch($ownVersion), $branches, true));
    }

    /**
     * The cited facts by key, or none at all when one of them is ambiguous: two cited facts with one
     * key cannot both be trusted, so a repeated key proves nothing.
     *
     * @param list<string> $citedFactIds
     * @param array<string, ReportFact> $factsById
     * @param array<string, true> $duplicateFactIds
     * @return array<string, ReportFact>
     */
    private static function citedFactsByKey(array $citedFactIds, array $factsById, array $duplicateFactIds): array
    {
        $cited = [];
        foreach ($citedFactIds as $factId) {
            if (isset($duplicateFactIds[$factId]) || isset($cited[$factsById[$factId]['key']])) {
                return [];
            }
            $cited[$factsById[$factId]['key']] = $factsById[$factId];
        }

        return $cited;
    }

    /**
     * The cited assessment basis, when it rests on the advisory's own upstream source and gives a reason.
     *
     * @phpstan-param AdvisoryDefinition|null $advisory
     * @param array<string, ReportFact> $cited
     * @return array<mixed>|null
     */
    private static function upstreamBasis(string $assessmentBasisKey, ?array $advisory, array $cited): ?array
    {
        $basis = $cited[$assessmentBasisKey]['value'] ?? null;
        if ($basis instanceof \stdClass) {
            $basis = get_object_vars($basis);
        }

        return $advisory !== null && is_array($basis) && ($basis['source_url'] ?? null) === $advisory['source_url'] && self::hasVisibleText($basis['reason'] ?? null)
            ? $basis
            : null;
    }

    /**
     * @param array<mixed> $basis
     * @param list<string> $citedFactIds
     * @param array<string, ReportFact> $factsById
     */
    private static function citedRuntimeVersion(array $basis, array $citedFactIds, array $factsById): mixed
    {
        $runtimeFactId = $basis['runtime_fact_id'] ?? null;

        return is_string($runtimeFactId) && in_array($runtimeFactId, $citedFactIds, true)
            && str_ends_with($factsById[$runtimeFactId]['key'], '.version')
            ? $factsById[$runtimeFactId]['value']
            : null;
    }

    /**
     * The fixed build of the catalogued vendor rule this assessment rests on. The version always
     * comes from the loaded catalog, never from the report. The cited basis selects the rule
     * (vendor, release, source and revision), and the rule must also name the subject's cited
     * package on the same PHP branch, so an edited basis cannot point at another branch's or
     * package's build; the build must also be above the cited package version (by dpkg order on
     * Debian and Ubuntu, by upstream release elsewhere).
     * Anything ambiguous names no build.
     *
     * @param AdvisoryDefinition|null $advisory
     * @param array<string, ReportFact> $factsById
     * @param array<string, ReportFact> $factsByKey
     * @param list<string> $citedFactIds
     * @return array{version: string, vendor: string}|null
     */
    private static function vendorFixedBuild(?array $advisory, mixed $basis, array $factsById, array $factsByKey, array $citedFactIds): ?array
    {
        if ($advisory === null || !is_array($basis) || ($basis['patch_basis'] ?? null) !== 'vendor_rule') {
            return null;
        }
        $packageFactId = $basis['package_fact_id'] ?? null;
        if (!is_string($packageFactId) || !in_array($packageFactId, $citedFactIds, true)
            || preg_match('/\Apackage\.([0-9]+)\.version\z/', $factsById[$packageFactId]['key'], $matches) !== 1) {
            return null;
        }
        $packageVersion = $factsById[$packageFactId]['value'];
        $packageName = $factsByKey['package.' . $matches[1] . '.name']['value'] ?? null;
        $packageBranch = self::versionBranch($packageVersion);
        if (!is_string($packageName) || $packageBranch === null) {
            return null;
        }
        $found = null;
        foreach ($advisory['vendor_rules'] as $rule) {
            if ($rule['vendor'] !== ($basis['vendor'] ?? null)
                || $rule['release'] !== ($basis['release'] ?? null)
                || $rule['source_url'] !== ($basis['source_url'] ?? null)
                || $rule['revision'] !== ($basis['revision'] ?? null)
                || !in_array($packageName, $rule['package_names'], true)
                || self::versionBranch($rule['fixed_version']) !== $packageBranch) {
                continue;
            }
            if ($found !== null && $found['version'] !== $rule['fixed_version']) {
                return null;
            }
            $found = ['version' => $rule['fixed_version'], 'vendor' => $rule['vendor']];
        }

        // Package versions only (Debian's "~", RPM's "_"), so the text cannot carry markup or a command.
        if ($found === null || preg_match('/\A[0-9][A-Za-z0-9.+~:_-]{0,127}\z/', $found['version']) !== 1) {
            return null;
        }
        // An upgrade target must be above the package version cited in the report: a rule selected
        // by an edited basis for another release of the same branch could otherwise name a lower build.
        if (in_array($found['vendor'], ['debian', 'ubuntu'], true)) {
            if (!is_string($packageVersion) || DpkgVersion::compare($packageVersion, $found['version']) !== -1) {
                return null;
            }
        } elseif (self::upstreamVersion($packageVersion) === null || self::upstreamVersion($found['version']) === null
            || version_compare((string) self::upstreamVersion($packageVersion), (string) self::upstreamVersion($found['version']), '<') !== true) {
            // Other vendors' builds are ordered here only by their upstream release, which is
            // also all the evaluator compares for them: name the build only above the installed one.
            return null;
        }

        return $found;
    }

    /** The upstream PHP release ("8.2.35") of a package version, without epoch or vendor suffix. */
    private static function upstreamVersion(mixed $version): ?string
    {
        if (!is_string($version) || preg_match('/\A(?:[0-9]+:)?([0-9]+\.[0-9]+\.[0-9]+)/', trim($version), $matches) !== 1) {
            return null;
        }

        return $matches[1];
    }

    /** The PHP branch ("8.2") of a package version, as the evaluator matches rules to packages. */
    private static function versionBranch(mixed $version): ?string
    {
        if (!is_string($version) || preg_match('/\A(?:[0-9]+:)?([0-9]+\.[0-9]+)\./', trim($version), $matches) !== 1) {
            return null;
        }

        return $matches[1];
    }

    /**
     * Validate an advisory URL as a citation, not as proof of its contents.
     * Reject local/non-web schemes and embedded credentials in untrusted reports.
     */
    private static function hasAdvisoryUrl(mixed $value): bool
    {
        if (!is_string($value) || filter_var($value, FILTER_VALIDATE_URL) === false) {
            return false;
        }

        $parts = parse_url($value);
        if (!is_array($parts)) {
            return false;
        }

        $scheme = $parts['scheme'] ?? null;
        $host = $parts['host'] ?? null;

        return is_string($scheme)
            && in_array(strtolower($scheme), ['http', 'https'], true)
            && is_string($host)
            && $host !== ''
            && !isset($parts['user'])
            && !isset($parts['pass']);
    }

    /**
     * A syntactically valid URL is not patch provenance. Only a sourced
     * vendor-specific fixed-version rule for the assessed CVE may support a
     * fixed verdict. An upstream announcement alone is not vendor proof.
     *
     * @phpstan-param AdvisoryDefinition|null $advisory
     */
    private static function hasCveVendorAdvisoryUrl(mixed $value, ?array $advisory): bool
    {
        if ($advisory === null || !self::hasAdvisoryUrl($value)) {
            return false;
        }

        foreach ($advisory['vendor_rules'] as $rule) {
            if ($rule['source_url'] === $value) {
                return true;
            }
        }

        return false;
    }

    /**
     * Exclude whitespace, control, and invisible format characters from cited basis text.
     * Invalid UTF-8 also fails closed rather than counting as usable evidence.
     */
    private static function hasVisibleText(mixed $value): bool
    {
        return is_string($value) && preg_match('/[\p{L}\p{N}\p{P}\p{S}]/u', $value) === 1;
    }

    /**
     * @param array<string, ReportFact> $factsById
     * @param array<string, ReportFact> $factsByKey
     * @return list<string>
     */
    private function configurationEvidenceIds(string $cve, string $subjectId, array $factsById, array $factsByKey, bool $includeExposureDerivation = false): array
    {
        $basis = $factsByKey['advisory.' . $cve . '.' . $subjectId . '.assessment_basis'] ?? null;
        $basisValue = $basis['value'] ?? null;
        if ($basisValue instanceof \stdClass) {
            $basisValue = get_object_vars($basisValue);
        }
        $configurationFactIds = is_array($basisValue) ? ($basisValue['configuration_fact_ids'] ?? null) : null;
        if (!is_array($configurationFactIds) || !array_is_list($configurationFactIds)) {
            $configurationFactIds = [];
        }
        if ($includeExposureDerivation) {
            // An unpatched verdict's basis cites no configuration; the exposure fact it outranks does.
            $exposure = $factsByKey['advisory.' . $cve . '.' . $subjectId . '.configuration_exposure']['value'] ?? null;
            if ($exposure instanceof \stdClass) {
                $exposure = get_object_vars($exposure);
            }
            $derived = is_array($exposure) ? ($exposure['derived_from_fact_ids'] ?? null) : null;
            if (is_array($derived) && array_is_list($derived)) {
                $configurationFactIds = [...$configurationFactIds, ...$derived];
            }
        }

        $evidenceIds = [];
        foreach ($configurationFactIds as $factId) {
            if (!is_string($factId)) {
                continue;
            }
            $fact = $factsById[$factId] ?? null;
            if ($fact !== null && str_starts_with($fact['key'], 'configuration.')) {
                $evidenceIds[] = $factId;
            }
        }

        return array_values(array_unique($evidenceIds));
    }

    /** @param array<string, ReportFact> $factsByKey */
    private function configurationExposureState(string $cve, string $subjectId, array $factsByKey): ?string
    {
        $exposure = $factsByKey['advisory.' . $cve . '.' . $subjectId . '.configuration_exposure']['value'] ?? null;
        if ($exposure instanceof \stdClass) {
            $exposure = get_object_vars($exposure);
        }
        if (!is_array($exposure)) {
            return null;
        }
        $state = $exposure['state'] ?? null;

        // The state is echoed into the prerequisite; anything but a plain token is reported as such.
        return is_string($state) && preg_match('/\A[a-z_]{1,32}\z/', $state) === 1 ? $state : 'unrecognized';
    }

    /**
     * The catalog's own description of a configuration step that stays required after the update.
     *
     * @param array{mitigations: list<array{setting: string, value: string, effect: string, source_url: string}>}|null $advisory
     */
    private static function afterUpdateMitigation(?array $advisory): ?string
    {
        foreach ($advisory['mitigations'] ?? [] as $mitigation) {
            if ($mitigation['effect'] === 'required-for-explicit-enable') {
                return SafeText::plain($mitigation['setting'], 128) . ' ' . SafeText::plain($mitigation['value'], 256);
            }
        }

        return null;
    }

    /** @param list<string> $warnings */
    private function recordUnsupportedVerdict(array &$warnings, string $cve): null
    {
        $warnings[] = sprintf('%s has an unsupported verdict value and was skipped.', $cve);

        return null;
    }
}
