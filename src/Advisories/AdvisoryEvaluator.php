<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Advisories;

use InvalidArgumentException;
use RuntimeException;
use voku\PhpRuntimeAudit\RuntimeInventory\FpmVersionName;
use voku\PhpRuntimeAudit\RuntimeInventory\RuntimeInventoryCollector;

/**
 * Evaluates vendor evidence conservatively; missing provenance never becomes a fix claim.
 *
 * @phpstan-import-type RuntimeInventory from RuntimeInventoryCollector
 * @phpstan-import-type AdvisoryDefinition from AdvisoryCatalog
 * @phpstan-import-type VendorRule from AdvisoryCatalog
 * @phpstan-import-type RuntimeFact from RuntimeInventoryCollector
 * @phpstan-import-type RuntimeConfigSetting from RuntimeInventoryCollector
 * @phpstan-type RuntimeTarget array{id: string, subject_id: string, kind: string, runtime_path: string|null, runtime_path_fact_id: string|null, parent_pid: int|null, process_start_ticks_since_boot: int|null, fpm_configuration_path: string|null, fpm_configuration_state: 'default'|'observed'|'pool'|'unavailable', fpm_pool_name: string|null, version: string|null, package: string|null, package_version: string|null, source_fact_id: string|null, package_fact_id: string|null, package_identity_fact_ids?: list<string>, deleted: bool|null, provenance_verified: bool, provenance_fact_id: string|null, worker_namespace_verified?: bool, apache_namespace_verified?: bool}
 * @phpstan-type AdvisorySource array{source_id: string, kind: 'vendor_advisory'|'other', locator: string, captured_at: string, captured_digest: string|null, current_digest: null, freshness: 'unknown'}
 * @phpstan-type AdvisoryFact array{fact_id: string, key: string, value: mixed, source_id: string}
 * @phpstan-type AdvisoryAssessment array{record_type: 'assessment', schema_version: '1.0', record_id: string, subject_id: string, assessed_at: string, verdict: string, patch_status: string, patch_evidence_ids: list<string>, compromise_evidence: array{status: 'unknown', evidence_ids: list<string>}, rationale: string}
 * @phpstan-type AdvisoryCoverage array{check_id: string, status: 'attempted'|'blocked', evidence_ids: list<string>, gap: string|null}
 * @phpstan-type AssessmentBasis array{verdict: string, patch_status: string, reason: string, configuration_exposure: array{state: string, reason: string, derived_from_fact_ids: list<string>, observed_files: list<string>}|null}
 * @phpstan-type AdvisoryEvaluation array{sources: list<AdvisorySource>, facts: list<AdvisoryFact>, assessments: list<AdvisoryAssessment>, coverage: list<AdvisoryCoverage>, target_limit_omitted_count?: int, omitted_subject_ids?: list<string>}
 */
final class AdvisoryEvaluator
{
    /**
     * Subject of the single placeholder target added when no runtime subject was identified. It has
     * no version, so every advisory stays unknown for it.
     */
    public const UNIDENTIFIED_SUBJECT_ID = 'local-host';

    private const MAX_TARGETS = 128;
    /** PHP ini boolean spellings (case-insensitive, trimmed). */
    private const INI_TRUE_VALUES = ['1', 'on', 'true', 'yes'];
    private const INI_FALSE_VALUES = ['0', 'off', 'false', 'no', 'none', ''];
    private const WEB_SAPIS = ['fpm', 'apache2'];

    /**
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-return AdvisoryEvaluation
     */
    public function evaluate(array $inventory, AdvisoryCatalog $catalog): array
    {
        /** @var list<AdvisoryDefinition> $advisories */
        $advisories = $catalog->advisories;
        $targets = $this->runtimeTargets($inventory, $advisories);
        $observedTargetCount = count($targets);
        // Selection first: the MAX_TARGETS most relevant subjects, counting the rest. Admission
        // second: the selected subjects, in the same relevance order, within the report budget.
        $targets = $this->selectTargets($targets);
        if ($targets === []) {
            $targets[] = ['id' => 'web-runtime-unknown', 'subject_id' => self::UNIDENTIFIED_SUBJECT_ID, 'kind' => 'unknown', 'runtime_path' => null, 'runtime_path_fact_id' => null, 'parent_pid' => null, 'process_start_ticks_since_boot' => null, 'fpm_configuration_path' => null, 'fpm_configuration_state' => 'unavailable', 'fpm_pool_name' => null, 'version' => null, 'package' => null, 'package_version' => null, 'source_fact_id' => null, 'package_fact_id' => null, 'deleted' => false, 'provenance_verified' => false, 'provenance_fact_id' => null];
        }
        [$targets, $omittedSubjectIds] = $this->admitTargets($inventory, $catalog, $targets, $observedTargetCount);
        $evaluation = $this->evaluateTargets($inventory, $catalog, $targets, $observedTargetCount);
        if ($omittedSubjectIds !== []) {
            $evaluation['omitted_subject_ids'] = $omittedSubjectIds;
        }

        return $evaluation;
    }

    /**
     * Catalog facts and sources for every advisory, the target-selection limit evidence when
     * more subjects were observed than MAX_TARGETS, plus one assessment (with its facts and any
     * vendor-rule source) per advisory and given target.
     *
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-param list<RuntimeTarget> $targets
     * @phpstan-return array{sources: list<AdvisorySource>, facts: list<AdvisoryFact>, assessments: list<AdvisoryAssessment>, coverage: list<AdvisoryCoverage>, target_limit_omitted_count: int}
     */
    private function evaluateTargets(array $inventory, AdvisoryCatalog $catalog, array $targets, int $observedTargetCount): array
    {
        $observedAt = $inventory['observed_at'];
        /** @var list<AdvisoryDefinition> $advisories */
        $advisories = $catalog->advisories;
        $omittedTargetCount = max(0, $observedTargetCount - self::MAX_TARGETS);
        /** @var list<AdvisorySource> $sources */
        $sources = [[
            'source_id' => 'source.advisory-catalog',
            'kind' => 'other',
            'locator' => 'php-runtime-audit:advisory-catalog:' . $catalog->digest,
            'captured_at' => $catalog->loadedAt,
            'captured_digest' => $catalog->digest,
            'current_digest' => null,
            'freshness' => 'unknown',
        ]];
        /** @var list<AdvisoryFact> $facts */
        $facts = [];
        $catalogFactId = $this->addFact($facts, 'advisory.catalog', [
            'digest' => $catalog->digest,
            'as_of' => $catalog->asOf,
            'scope' => 'bundled rules, not captured remote advisory bodies',
        ], 'source.advisory-catalog');
        /** @var list<AdvisoryCoverage> $coverage */
        $coverage = [];
        if ($omittedTargetCount > 0) {
            $targetSourceId = 'source.advisory-target-selection';
            $sources[] = [
                'source_id' => $targetSourceId,
                'kind' => 'other',
                'locator' => 'php-runtime-audit:advisory-target-selection',
                'captured_at' => $catalog->loadedAt,
                'captured_digest' => null,
                'current_digest' => null,
                'freshness' => 'unknown',
            ];
            $targetSelectionFactId = $this->addFact($facts, 'advisory.assessment_targets.truncated', [
                'limit' => self::MAX_TARGETS,
                'observed' => $observedTargetCount,
                'included' => $observedTargetCount - $omittedTargetCount,
                'omitted' => $omittedTargetCount,
            ], $targetSourceId);
            $coverage[] = [
                'check_id' => 'advisory.assessment_targets',
                'status' => 'blocked',
                'evidence_ids' => [$targetSelectionFactId],
                'gap' => sprintf(
                    'The assessment target limit omitted %d runtime or package subject; omitted subjects have no advisory assessment.',
                    $omittedTargetCount,
                ),
            ];
        }
        /** @var list<AdvisoryAssessment> $assessments */
        $assessments = [];
        $sourceIds = [];
        foreach ($advisories as $advisory) {
            $mainSourceId = $this->addAdvisorySource($sources, $sourceIds, $advisory['source_url'], $catalog->loadedAt);
            $asOfFact = $this->addFact($facts, 'advisory.' . $advisory['cve'] . '.as_of', $catalog->asOf, $mainSourceId);
            $fixedUpstreamFact = $this->addFact(
                $facts,
                'advisory.' . $advisory['cve'] . '.fixed_upstream',
                $advisory['fixed_upstream'],
                $mainSourceId,
            );
            $unaffectedBranchesFact = $advisory['not_affected_upstream'] === null ? null : $this->addFact(
                $facts,
                'advisory.' . $advisory['cve'] . '.not_affected_upstream',
                $advisory['not_affected_upstream'],
                $mainSourceId,
            );
            foreach ($advisory['mitigations'] as $mitigationIndex => $mitigation) {
                $mitigationSourceId = $this->addAdvisorySource(
                    $sources,
                    $sourceIds,
                    $mitigation['source_url'],
                    $catalog->loadedAt,
                );
                $this->addFact(
                    $facts,
                    'advisory.' . $advisory['cve'] . '.mitigation.' . ($mitigationIndex + 1),
                    [
                        'setting' => $mitigation['setting'],
                        'value' => $mitigation['value'],
                        'effect' => $mitigation['effect'],
                        'php_since' => $mitigation['php_since'],
                        'sapis' => $mitigation['sapis'],
                        'as_of' => $catalog->asOf,
                        'revision' => $advisory['revision'],
                        'source_url' => $mitigation['source_url'],
                    ],
                    $mitigationSourceId,
                );
            }
            foreach ($targets as $target) {
                $targetId = $target['subject_id'];
                $rule = $this->matchingVendorRule($advisory, $inventory, $target);
                $sourceId = $mainSourceId;
                if ($rule !== null) {
                    $sourceId = $this->addAdvisorySource($sources, $sourceIds, $rule['source_url'], $catalog->loadedAt);
                }
                $applicability = $this->applicability($advisory, $inventory, $target, $rule);
                $applicabilityFact = $this->addFact(
                    $facts,
                    'advisory.' . $advisory['cve'] . '.' . $targetId . '.applicability',
                    $applicability,
                    $sourceId,
                );
                $vendorEvidenceIds = array_values(array_filter([
                    $this->factId($inventory['facts'], 'os.id'),
                    $this->factId($inventory['facts'], 'os.version_id'),
                    $this->factId($inventory['facts'], 'os.version_codename'),
                    $this->factId($inventory['facts'], 'packages.manager'),
                    $this->factId($inventory['facts'], 'packages.state'),
                ], static fn(?string $id): bool => $id !== null));
                $upstreamBuild = $rule === null && $this->isUpstreamBuild($inventory, $target);
                if ($upstreamBuild) {
                    // The upstream-build verdict rests on the package database being complete and empty.
                    foreach (['packages.inventory_count', 'packages.php_named_record_count', 'packages.truncated'] as $key) {
                        $id = $this->factId($inventory['facts'], $key);
                        if ($id !== null) {
                            $vendorEvidenceIds[] = $id;
                        }
                    }
                }
                $basis = $this->assess($advisory, $inventory, $target, $rule);
                $configurationFactIds = $this->configurationFactIdsForTarget($advisory['cve'], $inventory, $target, $facts);
                $basisFact = $this->addFact(
                    $facts,
                    'advisory.' . $advisory['cve'] . '.' . $targetId . '.assessment_basis',
                    [
                        'as_of' => $catalog->asOf,
                        'revision' => $rule['revision'] ?? $advisory['revision'],
                        'source_url' => $rule['source_url'] ?? $advisory['source_url'],
                        'runtime_fact_id' => $target['source_fact_id'],
                        'runtime_path_fact_id' => $target['runtime_path_fact_id'],
                        'package_fact_id' => $target['package_fact_id'],
                        'worker_package_provenance_fact_id' => $target['provenance_fact_id'],
                        'configuration_fact_ids' => $configurationFactIds,
                        'vendor_fact_ids' => $vendorEvidenceIds,
                        'vendor' => $inventory['distribution'],
                        'release' => $rule['release'] ?? $this->releaseName($inventory),
                        'package_manager' => $inventory['package_manager'],
                        'upstream_fixed_fact_id' => $fixedUpstreamFact,
                        // Which kind of evidence a patch verdict rests on: a sourced vendor
                        // fixed-build rule, the upstream release of a package-free build, or only the
                        // PHP branch, when the advisory does not affect that branch at all.
                        'patch_basis' => match (true) {
                            $rule !== null => 'vendor_rule',
                            $upstreamBuild => 'upstream_release',
                            $basis['patch_status'] === 'not_affected' => 'upstream_branch',
                            default => null,
                        },
                        'reason' => $basis['reason'],
                    ],
                    $sourceId,
                );
                if ($basis['configuration_exposure'] !== null) {
                    $this->addFact(
                        $facts,
                        'advisory.' . $advisory['cve'] . '.' . $targetId . '.configuration_exposure',
                        [
                            'state' => $basis['configuration_exposure']['state'],
                            'reason' => $basis['configuration_exposure']['reason'],
                            'independent_of' => ['patch_status', 'compromise_evidence'],
                            'derived_from_fact_ids' => $basis['configuration_exposure']['derived_from_fact_ids'],
                            'observed_files' => $basis['configuration_exposure']['observed_files'],
                        ],
                        $mainSourceId,
                    );
                }
                $evidenceIds = [];
                foreach ([
                    $target['source_fact_id'],
                    $target['runtime_path_fact_id'],
                    $target['package_fact_id'],
                    ...($target['package_identity_fact_ids'] ?? []),
                    $target['provenance_fact_id'],
                    ...$vendorEvidenceIds,
                    $catalogFactId,
                    $asOfFact,
                    $fixedUpstreamFact,
                    $basis['patch_status'] === 'not_affected' ? $unaffectedBranchesFact : null,
                    $applicabilityFact,
                    $basisFact,
                ] as $evidenceId) {
                    if ($evidenceId !== null) {
                        $evidenceIds[] = $evidenceId;
                    }
                }
                $evidenceIds = array_values(array_unique($evidenceIds));
                $assessment = [
                    'record_type' => 'assessment',
                    'schema_version' => '1.0',
                    'record_id' => 'assessment:' . $advisory['cve'] . ':' . $target['subject_id'],
                    'subject_id' => $target['subject_id'],
                    'assessed_at' => $observedAt,
                    'verdict' => $basis['verdict'],
                    'patch_status' => $basis['patch_status'],
                    'patch_evidence_ids' => $basis['patch_status'] !== 'unknown' ? $evidenceIds : [],
                    'compromise_evidence' => ['status' => 'unknown', 'evidence_ids' => []],
                    'rationale' => $this->rationale($advisory, $catalog->asOf, $target, $basis, $rule),
                ];
                $assessments[] = $assessment;
            }
        }

        return ['sources' => $sources, 'facts' => $facts, 'assessments' => $assessments, 'coverage' => $coverage, 'target_limit_omitted_count' => $omittedTargetCount];
    }

    /**
     * The MAX_TARGETS most relevant targets in relevance order, returned in observation order.
     *
     * @phpstan-param list<RuntimeTarget> $targets
     * @phpstan-return list<RuntimeTarget>
     */
    private function selectTargets(array $targets): array
    {
        $selected = [];
        foreach (array_slice($this->rankTargets($targets), 0, self::MAX_TARGETS) as [$position, $target]) {
            $selected[$position] = $target;
        }
        ksort($selected);

        return array_values($selected);
    }

    /**
     * Keep the report inside its limits instead of failing it. Targets are admitted in relevance
     * order (running web workers, then CLI runtimes, then installed packages, then further
     * identical workers of an already admitted runtime) while the catalog plus every admitted
     * target stays within the report byte limit. The first target that does not fit and every later
     * one are returned as omitted, so the report can state what was not assessed rather than imply
     * it was. When the catalog leaves no room for one target, every target is omitted. Inventory and
     * catalog-level evidence is always emitted; if it alone exceeds the byte limit, the report
     * builder still rejects the report.
     *
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-param list<RuntimeTarget> $targets
     * @phpstan-return array{list<RuntimeTarget>, list<string>}
     */
    private function admitTargets(array $inventory, AdvisoryCatalog $catalog, array $targets, int $observedTargetCount): array
    {
        // Catalog-level output includes the target-selection source, fact and coverage entry.
        $catalogOnly = $this->evaluateTargets($inventory, $catalog, [], $observedTargetCount);
        $catalogFactIds = array_fill_keys(array_column($catalogOnly['facts'], 'fact_id'), true);
        $sourceIds = array_fill_keys(array_column($inventory['sources'], 'source_id'), true)
            + array_fill_keys(array_column($catalogOnly['sources'], 'source_id'), true);
        // Without room for the inventory and catalog evidence alone, nothing is admitted.
        $bytes = $this->reportBytes($inventory, $catalogOnly) ?? RuntimeAuditReportBuilder::MAX_REPORT_BYTES + 1;

        // A cheap per-target estimate first: its new sources, facts and assessments.
        $kept = [];
        $admissionOrder = [];
        $omitted = [];
        foreach ($this->rankTargets($targets) as [$position, $target]) {
            if ($omitted !== []) {
                $omitted[] = $target['subject_id'];
                continue;
            }
            $single = $this->evaluateTargets($inventory, $catalog, [$target], $observedTargetCount);
            $newSources = array_values(array_filter(
                $single['sources'],
                static fn(array $source): bool => !isset($sourceIds[$source['source_id']]),
            ));
            $targetFacts = array_values(array_filter(
                $single['facts'],
                static fn(array $fact): bool => !isset($catalogFactIds[$fact['fact_id']]),
            ));
            // Each list element also costs one separating comma in the encoded report.
            $targetBytes = $this->encodedLength($newSources) + $this->encodedLength($targetFacts)
                + $this->encodedLength($single['assessments'])
                + count($newSources) + count($targetFacts) + count($single['assessments']);
            if ($bytes + $targetBytes > RuntimeAuditReportBuilder::MAX_REPORT_BYTES) {
                $omitted[] = $target['subject_id'];
                continue;
            }
            $bytes += $targetBytes;
            foreach ($newSources as $source) {
                $sourceIds[$source['source_id']] = true;
            }
            $kept[$position] = $target;
            $admissionOrder[] = $position;
        }
        ksort($kept);

        // The estimate cannot see the chunked layout: sources repeated in several observations,
        // the observation envelopes and the budget coverage entry. Measure the real report and
        // give back the least relevant admitted targets until it fits.
        while ($kept !== []) {
            $evaluation = $this->evaluateTargets($inventory, $catalog, array_values($kept), $observedTargetCount);
            if ($omitted !== []) {
                $evaluation['omitted_subject_ids'] = $omitted;
            }
            if (($this->reportBytes($inventory, $evaluation) ?? PHP_INT_MAX) <= RuntimeAuditReportBuilder::MAX_REPORT_BYTES) {
                break;
            }
            $position = array_pop($admissionOrder);
            if ($position === null) {
                break;
            }
            array_unshift($omitted, $kept[$position]['subject_id']);
            unset($kept[$position]);
        }

        return [array_values($kept), $omitted];
    }

    /**
     * Relevance order for the report limits. Distinct runtimes first: the FPM master, else the
     * first worker, per runtime identity ranks with web workers; further identical pool children
     * rank after packages so they cannot push out a CLI of another PHP version or a package.
     *
     * @phpstan-param list<RuntimeTarget> $targets
     * @phpstan-return list<array{int, RuntimeTarget}>
     */
    private function rankTargets(array $targets): array
    {
        // One subject stands for each runtime. Pools can differ in their result, so this is the FPM
        // master when it is known. Only a master shows its configuration file; a worker shows its pool.
        $masters = [];
        $first = [];
        foreach ($targets as $target) {
            $identity = $this->workerRuntimeIdentity($target);
            if ($identity !== null) {
                $first[$identity] ??= $target['id'];
                if ($target['kind'] === 'fpm' && in_array($target['fpm_configuration_state'], ['default', 'observed'], true)) {
                    $masters[$identity] ??= $target['id'];
                }
            }
        }
        $ordered = [];
        foreach ($targets as $position => $target) {
            $rank = match ($target['kind']) {
                'fpm', 'apache-mod-php', 'unknown' => 0,
                'cli' => 1,
                default => 2,
            };
            $identity = $rank === 0 ? $this->workerRuntimeIdentity($target) : null;
            if ($identity !== null && $target['id'] !== ($masters[$identity] ?? $first[$identity] ?? null)) {
                $rank = 3;
            }
            $ordered[] = [$rank, $position, $target];
        }
        usort($ordered, static fn(array $left, array $right): int => [$left[0], $left[1]] <=> [$right[0], $right[1]]);

        return array_map(static fn(array $entry): array => [$entry[1], $entry[2]], $ordered);
    }

    /**
     * Only demonstrably identical workers share an identity: not running a deleted binary or
     * module, the same provenance result, and either the same packaged runtime and version or,
     * for unpackaged builds (official container images), the same executable or module path and
     * version. A worker whose binary identity is not established gets none and always keeps its
     * rank.
     *
     * @phpstan-param RuntimeTarget $target
     */
    private function workerRuntimeIdentity(array $target): ?string
    {
        if ($target['deleted'] !== false) {
            return null;
        }
        $provenance = $target['provenance_verified'] ? 'verified' : 'unverified';
        if ($target['package'] !== null && $target['package_version'] !== null) {
            return implode("\0", ['package', $target['kind'], $target['package'], $target['package_version'], $target['version'] ?? '', $provenance]);
        }
        $path = $target['runtime_path'] ?? null;
        if ($target['package'] === null && is_string($path) && $path !== '' && $target['kind'] === 'fpm' && $target['version'] !== null) {
            return implode("\0", ['path', $target['kind'], $path, $target['version'], $provenance]);
        }
        if ($target['package'] === null && is_string($path) && $path !== '' && $target['kind'] === 'apache-mod-php') {
            return implode("\0", ['path', $target['kind'], $path, $provenance]);
        }

        return null;
    }

    /**
     * The encoded report size, or null when the builder would reject this evidence outright.
     *
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-param AdvisoryEvaluation $evaluation
     */
    private function reportBytes(array $inventory, array $evaluation): ?int
    {
        try {
            return RuntimeAuditReportBuilder::reportBytes($inventory, $evaluation);
        } catch (RuntimeException) {
            return null;
        }
    }

    private function encodedLength(mixed $value): int
    {
        return strlen(json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }

    /**
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-param list<AdvisoryDefinition> $advisories
     * @phpstan-return list<RuntimeTarget>
     */
    private function runtimeTargets(array $inventory, array $advisories): array
    {
        $packages = $inventory['packages'];
        $facts = $inventory['facts'];
        $targets = [];
        foreach ($inventory['workers'] as $index => $worker) {
            $workerIndex = $index + 1;
            if ($worker['kind'] === 'fpm') {
                $executablePath = $worker['executable_path'];
                $runtimePathFactId = $this->factId($facts, 'worker.' . $workerIndex . '.executable_path');
                $version = $worker['version'];
                $sourceFactId = $this->factId($facts, 'worker.' . $workerIndex . '.version');
                if ($worker['fpm_configuration_state'] === 'pool'
                    && ($executablePath === null || $version === null)) {
                    $parentRuntime = $this->fpmParentRuntime($worker, $inventory);
                    if ($parentRuntime !== null) {
                        $parentPath = $parentRuntime['worker']['executable_path'];
                        $parentVersion = $parentRuntime['worker']['version'];
                        if (is_string($parentPath)
                            && ($executablePath === null || $executablePath === $parentPath)
                            && ($version === null || $version === $parentVersion)) {
                            $executablePath = $parentPath;
                            $runtimePathFactId = $this->factId(
                                $facts,
                                'worker.' . ($parentRuntime['index'] + 1) . '.executable_path',
                            );
                            if (is_string($parentVersion)) {
                                $version = $parentVersion;
                            }
                            $sourceFactId = $this->factId(
                                $facts,
                                'worker.' . ($parentRuntime['index'] + 1) . '.version',
                            );
                        }
                    }
                }
                $packageName = $worker['worker_namespace_verified']
                    ? $this->fpmPackageName($executablePath, $inventory['distribution'] ?? '')
                    : null;
                $package = $this->findPackage($packages, $packageName);
                if ($package === null && is_string($executablePath) && str_starts_with($executablePath, '/usr/local/')) {
                    $packageName = null;
                }
                $targets[] = [
                    'provenance_verified' => $worker['package_provenance']['verified']
                        && $worker['package_provenance']['package_name'] === $packageName
                        && $worker['package_provenance']['package_version'] === ($package['version'] ?? null)
                        && $worker['package_provenance']['executable_path'] === $executablePath,
                    'provenance_fact_id' => $this->factId($facts, 'worker.' . $workerIndex . '.package_provenance'),
                    'id' => 'worker-' . $workerIndex,
                    'subject_id' => $worker['id'],
                    'kind' => 'fpm',
                    'runtime_path' => $executablePath,
                    'runtime_path_fact_id' => $runtimePathFactId,
                    'parent_pid' => $worker['parent_pid'],
                    'process_start_ticks_since_boot' => $worker['process_start_ticks_since_boot'],
                    'fpm_configuration_path' => $worker['fpm_configuration_path'],
                    'fpm_configuration_state' => $worker['fpm_configuration_state'],
                    'fpm_pool_name' => $worker['fpm_pool_name'],
                    'version' => $version,
                    'package' => $packageName,
                    'package_version' => $package['version'] ?? null,
                    'source_fact_id' => $sourceFactId,
                    'package_fact_id' => $package['fact_id'] ?? null,
                    'deleted' => $worker['executable_deleted'],
                    'worker_namespace_verified' => $worker['worker_namespace_verified'],
                ];
                continue;
            }
            if ($worker['apache_php_modules'] === null) {
                continue;
            }
            foreach ($worker['apache_php_modules'] as $moduleIndex => $modulePath) {
                $namespaceVerified = $worker['apache_namespace_verified'] ?? false;
                // The loaded module's filename does not reliably encode its version (modern
                // builds ship an unversioned libphp.so); dpkg-confirmed provenance of the exact
                // loaded path is authoritative when available, with the filename guess as a
                // fallback only when the worker's mount namespace and process root are verified.
                $moduleProvenance = $namespaceVerified
                    && $worker['package_provenance']['verified']
                    && $worker['package_provenance']['executable_path'] === $modulePath;
                $moduleName = basename($modulePath);
                $packageName = $moduleProvenance
                    ? $worker['package_provenance']['package_name']
                    : ($namespaceVerified && preg_match('/\Alibphp([0-9]+\.[0-9]+)\.so\z/', $moduleName, $matches) === 1
                        ? 'libapache2-mod-php' . $matches[1]
                        : null);
                $package = $this->findPackage($packages, $packageName);
                // Deletion is bound to the exact module path when the worker's maps list deleted
                // paths. Unknown deletion state stays null: it is not evidence of a deleted module,
                // but it also never establishes an identity shared with other workers.
                $deletedPaths = $worker['apache_php_module_deleted_paths'];
                $moduleDeleted = match (true) {
                    $deletedPaths !== null && in_array($modulePath, $deletedPaths, true) => true,
                    $worker['apache_php_module_deleted'] === false => false,
                    $worker['apache_php_module_deleted'] === true && $deletedPaths !== null && $deletedPaths !== [] => false,
                    default => null,
                };
                $targets[] = [
                    'provenance_verified' => $moduleProvenance
                        && $package !== null
                        && $package['version'] === $worker['package_provenance']['package_version'],
                    'provenance_fact_id' => $this->factId($facts, 'worker.' . $workerIndex . '.package_provenance'),
                    'id' => 'apache-' . $worker['pid'] . '-' . ($worker['process_start_ticks_since_boot'] ?? 'unknown') . '-' . ($moduleIndex + 1),
                    'subject_id' => 'apache-' . $worker['pid'] . '-' . ($worker['process_start_ticks_since_boot'] ?? 'unknown') . '-' . ($moduleIndex + 1),
                    'kind' => 'apache-mod-php',
                    // The module path binds the Debian/Ubuntu apache2 configuration root even for a
                    // deleted or unknown-state module; identity sharing is guarded by `deleted` in
                    // workerRuntimeIdentity().
                    'runtime_path' => $modulePath,
                    'runtime_path_fact_id' => $this->factId($facts, 'worker.' . $workerIndex . '.apache_php_modules'),
                    'parent_pid' => $worker['parent_pid'],
                    'process_start_ticks_since_boot' => $worker['process_start_ticks_since_boot'],
                    'fpm_configuration_path' => null,
                    'fpm_configuration_state' => 'unavailable',
                    'fpm_pool_name' => null,
                    // Package inventory is installed-state evidence. It cannot establish which
                    // mod_php binary is still mapped into an already-running Apache process.
                    'version' => null,
                    'package' => $packageName,
                    'package_version' => $package['version'] ?? null,
                    'source_fact_id' => $this->factId($facts, 'worker.' . $workerIndex . '.apache_php_modules'),
                    'package_fact_id' => $package['fact_id'] ?? null,
                    'deleted' => $moduleDeleted,
                    'apache_namespace_verified' => $worker['apache_namespace_verified'] ?? false,
                    'worker_namespace_verified' => $worker['worker_namespace_verified'],
                ];
            }
        }

        /** @var list<array{id: string, binary_path: string, version: string|null}> $fpmExecutables */
        $fpmExecutables = $inventory['fpm_executables'];
        foreach ($fpmExecutables as $index => $executable) {
            $packageName = $this->fpmPackageName($executable['binary_path'], $inventory['distribution'] ?? '');
            $package = $this->findPackage($packages, $packageName);
            $targets[] = [
                'id' => $executable['id'],
                'subject_id' => $executable['id'],
                'kind' => 'fpm-executable',
                'runtime_path' => $executable['binary_path'],
                'runtime_path_fact_id' => $this->factId($facts, 'runtime.fpm_executable.' . ($index + 1) . '.binary_path'),
                'parent_pid' => null,
                'process_start_ticks_since_boot' => null,
                'fpm_configuration_path' => null,
                'fpm_configuration_state' => 'unavailable',
                'fpm_pool_name' => null,
                'version' => $executable['version'],
                'package' => $packageName,
                'package_version' => $package['version'] ?? null,
                'source_fact_id' => $this->factId($facts, 'runtime.fpm_executable.' . ($index + 1) . '.version'),
                'package_fact_id' => $package['fact_id'] ?? null,
                'deleted' => false,
                'provenance_verified' => false,
                'provenance_fact_id' => null,
            ];
        }

        $runtimeIndex = 0;
        foreach ($inventory['runtimes'] as $runtime) {
            ++$runtimeIndex;
            $packageName = $this->cliPackageName($runtime['binary_path'], $inventory['distribution'] ?? '');
            $package = $this->findPackage($packages, $packageName);
            $targets[] = [
                'id' => $runtime['id'], 'subject_id' => $runtime['id'], 'kind' => 'cli',
                'runtime_path' => $runtime['binary_path'],
                'runtime_path_fact_id' => $this->factId($facts, 'runtime.cli.' . $runtimeIndex . '.binary_path'),
                'parent_pid' => null,
                'process_start_ticks_since_boot' => null,
                'fpm_configuration_path' => null,
                'fpm_configuration_state' => 'unavailable',
                'fpm_pool_name' => null,
                'version' => $runtime['version'], 'package' => $packageName,
                'package_version' => $package['version'] ?? null,
                'source_fact_id' => $this->factId($facts, 'runtime.cli.' . $runtimeIndex . '.version'),
                'package_fact_id' => $package['fact_id'] ?? null, 'deleted' => false,
                // The collector's dpkg proof must name this package, at the inventoried version,
                // for this exact binary; anything else leaves the CLI's patch status unknown.
                'provenance_verified' => $package !== null
                    && is_array($cliProvenance = $runtime['package_provenance'] ?? null)
                    && $cliProvenance['verified'] === true
                    && ($cliProvenance['package_name'] ?? null) === $packageName
                    && ($cliProvenance['package_version'] ?? null) === $package['version']
                    && ($cliProvenance['executable_path'] ?? null) === $runtime['binary_path'],
                'provenance_fact_id' => $this->factId($facts, 'runtime.cli.' . $runtimeIndex . '.package_provenance'),
            ];
        }

        $debianFamily = $this->isDebianFamily($inventory);
        foreach ($packages as $index => $package) {
            if (!$this->isRuntimePackageName($package['name'], $advisories, is_string($inventory['distribution'] ?? null) ? $inventory['distribution'] : null, $debianFamily)) {
                continue;
            }
            $architecture = $package['architecture'] ?? null;
            $packageIdentity = $package['name'] . "\0" . $package['version']
                . (is_string($architecture) ? "\0" . $architecture : '');
            $packageId = 'package-' . substr(hash('sha256', $packageIdentity), 0, 20);
            $packageFactId = $this->factId($facts, 'package.' . $index . '.version');
            $packageIdentityFactIds = array_values(array_filter([
                $this->factId($facts, 'package.' . $index . '.name'),
                $this->factId($facts, 'package.' . $index . '.architecture'),
            ], static fn(?string $factId): bool => $factId !== null));
            $targets[] = [
                'id' => $packageId, 'subject_id' => $packageId, 'kind' => 'package',
                'runtime_path' => null,
                'runtime_path_fact_id' => null,
                'parent_pid' => null,
                'process_start_ticks_since_boot' => null,
                'fpm_configuration_path' => null,
                'fpm_configuration_state' => 'unavailable',
                'fpm_pool_name' => null,
                'version' => $this->upstreamVersion($package['version']), 'package' => $package['name'],
                'package_version' => $package['version'], 'source_fact_id' => $packageFactId,
                'package_fact_id' => $packageFactId,
                'package_identity_fact_ids' => $packageIdentityFactIds,
                'deleted' => false,
                'provenance_verified' => $inventory['package_inventory_state'] === 'attempted' && $packageFactId !== null,
                'provenance_fact_id' => $packageFactId,
            ];
        }

        return $targets;
    }

    /** @param list<array{name: string, version: string, architecture?: string|null}> $packages
     * @return array{version: string, fact_id: string}|null
     */
    private function findPackage(array $packages, ?string $name): ?array
    {
        if ($name === null) {
            return null;
        }
        $match = null;
        foreach ($packages as $index => $package) {
            if ($package['name'] === $name) {
                if ($match !== null) {
                    return null;
                }
                $match = ['version' => $package['version'], 'fact_id' => 'fact.package.' . $index . '.version'];
            }
        }

        return $match;
    }

    private function cliPackageName(string $path, string $distribution): ?string
    {
        if (str_starts_with($path, '/usr/local/')) {
            return null;
        }
        if (preg_match('~\A/opt/remi/php([0-9]{2,3})/root/usr/bin/php\z~', $path, $matches) === 1) {
            return 'php' . $matches[1] . '-php-cli';
        }
        if ($distribution === 'alpine' && preg_match('/\Aphp(8[2-5])\z/', basename($path), $matches) === 1) {
            return 'php' . $matches[1];
        }
        if (preg_match('/\Aphp(5\.[0-9]+|7\.[0-9]+|8\.[0-9]+)\z/', basename($path), $matches) === 1) {
            return 'php' . $matches[1] . '-cli';
        }
        if (preg_match('/\Aphp([0-9]{2,3})\z/', basename($path), $matches) === 1) {
            return 'php' . $matches[1] . '-cli';
        }
        return basename($path) === 'php' ? 'php-cli' : null;
    }

    /**
     * Debian, Ubuntu, or a derivative whose os-release ID_LIKE names either (Raspbian, Linux Mint, ...).
     *
     * @phpstan-param RuntimeInventory $inventory
     */
    private function isDebianFamily(array $inventory): bool
    {
        if (in_array($inventory['distribution'] ?? null, ['debian', 'ubuntu'], true)) {
            return true;
        }
        $idLike = $this->factValue($inventory['facts'], 'os.id_like');
        if (!is_string($idLike)) {
            return false;
        }

        return array_intersect(preg_split('/\s+/', strtolower(trim($idLike))) ?: [], ['debian', 'ubuntu']) !== [];
    }

    /** @phpstan-param list<AdvisoryDefinition> $advisories */
    private function isRuntimePackageName(string $name, array $advisories, ?string $distribution, bool $debianFamily): bool
    {
        // Debian/Ubuntu's unversioned php-cli, php-fpm, php-cgi and libapache2-mod-php are dependency
        // metapackages that only pull in the versioned runtime (phpX.Y-cli, ...), which is its own subject.
        // Derivatives ship the same packaging, so ID_LIKE counts here; it never selects vendor rules.
        if ($debianFamily
            && in_array($name, ['php-cli', 'php-fpm', 'php-cgi', 'libapache2-mod-php'], true)) {
            return false;
        }

        if (preg_match('/\Aphp[0-9]{2,3}-php-(?:cli|fpm|cgi)\z/', $name) === 1
            || preg_match('/\Aphp(?:[0-9]+(?:\.[0-9]+)?|[0-9]{2,3})?-(?:cli|fpm|cgi)\z/', $name) === 1
            || preg_match('/\Alibapache2-mod-php(?:[0-9]+(?:\.[0-9]+)?)?\z/', $name) === 1
            || preg_match('/\Aphp[0-9]{2,3}\z/', $name) === 1) {
            return true;
        }

        // A rule's package names describe its own vendor's packaging: RHEL's php-common carries the
        // runtime, Debian/Ubuntu's php-common is a shared-files package. On a distribution the
        // catalog has rules for, only that vendor's rules name runtime packages; elsewhere every
        // rule still counts, so an unrecognised distribution keeps its package subjects visible.
        $ruleVendors = [];
        foreach ($advisories as $advisory) {
            foreach ($advisory['vendor_rules'] as $rule) {
                $ruleVendors[$rule['vendor']] = true;
            }
        }
        if ($distribution !== null && !isset($ruleVendors[$distribution])) {
            $distribution = null;
        }
        foreach ($advisories as $advisory) {
            foreach ($advisory['vendor_rules'] as $rule) {
                if (($distribution === null || $rule['vendor'] === $distribution)
                    && in_array($name, $rule['package_names'], true)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Select config observations only when the observed root matches this runtime's known layout.
     *
     * @phpstan-param RuntimeConfigSetting $setting
     * @phpstan-param RuntimeTarget $target
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-return RuntimeConfigSetting
     */
    private function configurationForTarget(array $setting, array $target, array $inventory): array
    {
        if ($setting['state'] === 'unknown' && $setting['observations'] === []) {
            return ['value' => null, 'state' => 'unknown', 'files' => [], 'observations' => []];
        }

        $expectedRoot = $this->boundConfigurationRoot($target, $inventory);
        if ($expectedRoot === null) {
            return ['value' => null, 'state' => 'unknown', 'files' => [], 'observations' => []];
        }
        $observations = array_values(array_filter(
            $setting['observations'],
            static fn(array $observation): bool => $observation['configuration_root'] === $expectedRoot
                && ($target['kind'] !== 'fpm'
                    || $observation['context'] === 'global'
                    || ($target['fpm_pool_name'] !== null
                        && $observation['context'] === 'pool:' . $target['fpm_pool_name'])),
        ));
        $values = array_values(array_unique(array_column($observations, 'value')));
        $state = count($values) > 1 ? 'conflict' : ($values === [] ? 'unknown' : 'observed');
        return [
            'value' => $state === 'observed' ? $values[0] : null,
            'state' => $state,
            'files' => array_values(array_unique(array_column($observations, 'file'))),
            'observations' => $observations,
        ];
    }

    /**
     * The configuration root this target's settings may be read from, or null when it is not
     * established: an unverified namespace, an unbound pool, or a symlinked FPM entrypoint.
     *
     * @phpstan-param RuntimeTarget $target
     * @phpstan-param RuntimeInventory $inventory
     */
    private function boundConfigurationRoot(array $target, array $inventory): ?string
    {
        $expectedRoot = $this->configurationRootForTarget($target, $inventory);
        if ($expectedRoot === null
            || ($target['kind'] === 'fpm' && $target['fpm_configuration_state'] === 'pool' && $target['fpm_pool_name'] === null)
            || ($target['kind'] === 'fpm' && $this->fpmEntrypointSymlinked($expectedRoot, $inventory))) {
            return null;
        }

        return $expectedRoot;
    }

    /**
     * @phpstan-param RuntimeInventory $inventory
     */
    private function fpmEntrypointSymlinked(string $configurationRoot, array $inventory): bool
    {
        foreach ($inventory['facts'] as $fact) {
            if ($fact['key'] === 'configuration.fpm_entrypoint_symlink_roots'
                && is_array($fact['value'])
                && in_array($configurationRoot, $fact['value'], true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Bind FPM settings to the worker's explicit config path, or to its captured parent when the
     * process title has discarded argv. A custom or unavailable config never falls back to the
     * executable's default config tree.
     *
     * @phpstan-param RuntimeTarget $target
     * @phpstan-param RuntimeInventory $inventory
     */
    private function configurationRootForTarget(array $target, array $inventory): ?string
    {
        if ($target['kind'] === 'fpm') {
            if (!($target['worker_namespace_verified'] ?? false)) {
                return null;
            }
            $expectedRoot = $this->defaultFpmConfigurationRoot($target, $inventory);
            if ($expectedRoot === null) {
                return null;
            }

            $configurationPath = $target['fpm_configuration_path'];
            $configurationState = $target['fpm_configuration_state'];
            if ($configurationState === 'pool') {
                $parent = $this->fpmConfigurationParent($target, $inventory);
                if ($parent === null) {
                    return null;
                }
                if (!$parent['worker_namespace_verified']) {
                    return null;
                }
                $configurationPath = $parent['fpm_configuration_path'];
                $configurationState = $parent['fpm_configuration_state'];
            }

            if ($configurationState === 'default') {
                return $expectedRoot;
            }

            return $configurationState === 'observed' && $configurationPath === $expectedRoot . '/php-fpm.conf'
                ? $expectedRoot
                : null;
        }

        if ($target['kind'] === 'apache-mod-php'
            && ($target['apache_namespace_verified'] ?? false)
            && in_array($inventory['distribution'] ?? null, ['debian', 'ubuntu'], true)
            && $target['runtime_path'] !== null) {
            if (preg_match('~\A/usr/lib/apache2/modules/libphp([0-9]+\.[0-9]+)\.so\z~', $target['runtime_path'], $matches) === 1) {
                return '/etc/php/' . $matches[1] . '/apache2';
            }

            if ($target['runtime_path'] === '/usr/lib/apache2/modules/libphp.so'
                && $target['provenance_verified']
                && is_string($target['package'])
                && preg_match('/\Alibapache2-mod-php([0-9]+\.[0-9]+)\z/', $target['package'], $matches) === 1
                && $this->versionBranch($target['package_version']) === $matches[1]) {
                return '/etc/php/' . $matches[1] . '/apache2';
            }
        }

        return null;
    }

    /**
     * Return the known compile-time/default config root for supported FPM executable layouts.
     *
     * @phpstan-param RuntimeTarget $target
     * @phpstan-param RuntimeInventory $inventory
     */
    private function defaultFpmConfigurationRoot(array $target, array $inventory): ?string
    {
        $runtimePath = $target['runtime_path'];
        if ($runtimePath === '/usr/local/sbin/php-fpm') {
            return '/usr/local/etc';
        }
        if (in_array($inventory['distribution'] ?? null, ['centos', 'fedora', 'almalinux', 'ol', 'rocky', 'rhel'], true)
            && $runtimePath === '/usr/sbin/php-fpm') {
            return '/etc';
        }
        $branch = $this->versionBranch($target['version']);
        if ($runtimePath === null || $branch === null) {
            return null;
        }
        if (preg_match('~\A/opt/remi/php([0-9]{2,3})/root/usr/sbin/php-fpm\z~', $runtimePath, $matches) === 1) {
            $pathBranch = FpmVersionName::fromCompactBranch($matches[1]);
            return $branch === $pathBranch ? '/etc/opt/remi/php' . $matches[1] : null;
        }
        if (preg_match('~\A/usr/sbin/php-fpm([0-9]+)\.([0-9]+)\z~', $runtimePath, $matches) === 1) {
            $pathBranch = $matches[1] . '.' . $matches[2];
            return $branch === $pathBranch ? '/etc/php/' . $pathBranch . '/fpm' : null;
        }
        if (($inventory['distribution'] ?? null) === 'alpine'
            && preg_match('~\A/usr/sbin/php-fpm([0-9]{2,3})\z~', $runtimePath, $matches) === 1) {
            $pathBranch = FpmVersionName::fromCompactBranch($matches[1]);
            return $branch === $pathBranch ? '/etc/php' . $matches[1] : null;
        }
        return null;
    }

    /**
     * A pool process can hide argv and deny access to its executable link. Bind it to a
     * captured FPM parent only when the process identity and start-time ordering agree.
     *
     * @phpstan-param RuntimeInventory['workers'][int] $worker
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-return array{worker: RuntimeInventory['workers'][int], index: int}|null
     */
    private function fpmParentRuntime(array $worker, array $inventory): ?array
    {
        if ($worker['parent_pid'] === null
            || $worker['process_start_ticks_since_boot'] === null
            || !$worker['worker_namespace_verified']
            || $worker['fpm_configuration_state'] !== 'pool'
            || $worker['fpm_pool_name'] === null) {
            return null;
        }

        foreach ($inventory['workers'] as $index => $candidate) {
            if ($candidate['kind'] !== 'fpm'
                || $candidate['pid'] !== $worker['parent_pid']
                || $candidate['process_start_ticks_since_boot'] === null
                || $candidate['process_start_ticks_since_boot'] >= $worker['process_start_ticks_since_boot']
                || !$candidate['worker_namespace_verified']
                || $candidate['executable_path'] === null
                || $candidate['executable_deleted'] !== false
                || $candidate['fpm_pool_name'] !== null
                || !in_array($candidate['fpm_configuration_state'], ['default', 'observed'], true)) {
                continue;
            }
            $workerVersion = FpmVersionName::fromProcessName(basename($worker['process_name'] ?? ''));
            $parentVersion = FpmVersionName::fromProcessName(basename($candidate['executable_path']));
            if ($workerVersion !== null && $workerVersion !== $parentVersion) {
                continue;
            }

            return ['worker' => $candidate, 'index' => $index];
        }

        return null;
    }

    /**
     * @phpstan-param RuntimeTarget $target
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-return RuntimeInventory['workers'][int]|null
     */
    private function fpmConfigurationParent(array $target, array $inventory): ?array
    {
        if ($target['parent_pid'] === null
            || $target['runtime_path'] === null
            || $target['process_start_ticks_since_boot'] === null) {
            return null;
        }
        foreach ($inventory['workers'] as $worker) {
            if ($worker['kind'] === 'fpm'
                && $worker['pid'] === $target['parent_pid']
                && $worker['process_start_ticks_since_boot'] !== null
                && $worker['process_start_ticks_since_boot'] < $target['process_start_ticks_since_boot']
                && $worker['executable_path'] === $target['runtime_path']
                && $worker['executable_deleted'] === false
                && $worker['fpm_pool_name'] === null
                && in_array($worker['fpm_configuration_state'], ['default', 'observed'], true)
                && $worker['version'] === $target['version']) {
                return $worker;
            }
        }

        return null;
    }

    /**
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-param RuntimeTarget $target
     * @phpstan-param list<AdvisoryFact> $facts
     * @return list<string>
     */
    private function configurationFactIdsForTarget(string $cve, array $inventory, array $target, array &$facts): array
    {
        if ($cve !== 'CVE-2026-115560') {
            return [];
        }
        $sapi = match ($target['kind']) {
            'fpm' => 'fpm',
            'apache-mod-php' => 'apache2',
            default => null,
        };
        if ($sapi === null) {
            return [];
        }

        $factIds = [];
        foreach (['session.upload_progress.enabled', 'session.serialize_handler'] as $settingName) {
            $setting = $this->configurationForTarget(
                $inventory['configuration_by_sapi'][$sapi][$settingName],
                $target,
                $inventory,
            );
            if ($setting['observations'] === []) {
                continue;
            }
            $sourceId = $this->factSourceId($inventory['facts'], 'configuration.' . $sapi . '.' . $settingName);
            if ($sourceId !== null) {
                $targetKey = substr(hash('sha256', $target['id']), 0, 16);
                $factIds[] = $this->addFact(
                    $facts,
                    'configuration.target.' . $targetKey . '.' . $sapi . '.' . $settingName,
                    $setting,
                    $sourceId,
                );
            }
        }

        return array_values(array_unique($factIds));
    }

    /**
     * @phpstan-param RuntimeConfigSetting $firstSetting
     * @phpstan-param list<string> $firstExpected
     * @phpstan-param RuntimeConfigSetting $secondSetting
     * @phpstan-param list<string> $secondExpected
     */
    private function hasCooccurringConfigurationObservations(
        array $firstSetting,
        array $firstExpected,
        array $secondSetting,
        array $secondExpected,
    ): bool {
        foreach ($firstSetting['observations'] as $firstObservation) {
            if (!in_array(strtolower(trim($firstObservation['value'])), $firstExpected, true)) {
                continue;
            }
            foreach ($secondSetting['observations'] as $secondObservation) {
                if (!in_array(strtolower(trim($secondObservation['value'])), $secondExpected, true)) {
                    continue;
                }
                if ($firstObservation['configuration_root'] === null
                    || $secondObservation['configuration_root'] === null
                    || $firstObservation['configuration_root'] !== $secondObservation['configuration_root']) {
                    continue;
                }
                if ($firstObservation['context'] === 'global'
                    || $secondObservation['context'] === 'global'
                    || $firstObservation['context'] === $secondObservation['context']) {
                    return true;
                }
            }
        }

        return false;
    }

    private function fpmPackageName(mixed $path, string $distribution): ?string
    {
        if (!is_string($path) || str_starts_with($path, '/usr/local/')) {
            return null;
        }
        if (preg_match('~\A/opt/remi/php([0-9]{2,3})/root/usr/sbin/php-fpm\z~', $path, $matches) === 1) {
            return 'php' . $matches[1] . '-php-fpm';
        }
        $basename = basename($path);
        if ($distribution === 'alpine' && preg_match('/\Aphp-fpm([0-9]{2,3})\z/', $basename, $matches) === 1) {
            return dirname($path) === '/usr/sbin' ? 'php' . $matches[1] . '-fpm' : null;
        }
        if (preg_match('/\Aphp-fpm([0-9]+\.[0-9]+)\z/', $basename, $matches) === 1) {
            return dirname($path) === '/usr/sbin' ? 'php' . $matches[1] . '-fpm' : null;
        }
        if (preg_match('/\Aphp-fpm([0-9]{2,3})\z/', $basename, $matches) === 1) {
            return dirname($path) === '/usr/sbin' ? 'php' . $matches[1] . '-fpm' : null;
        }

        if ($basename === 'php-fpm' && dirname($path) === '/usr/sbin') {
            return 'php-fpm';
        }
        return null;
    }

    /**
     * @phpstan-param AdvisoryDefinition $advisory
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-param RuntimeTarget $target
     * @phpstan-return VendorRule|null
     */
    private function matchingVendorRule(array $advisory, array $inventory, array $target): ?array
    {
        $vendor = $inventory['distribution'] ?? '';
        $expectedPackageManager = match ($vendor) {
            'debian', 'ubuntu' => 'dpkg',
            'rhel' => 'rpm',
            'alpine' => 'apk',
            default => null,
        };
        if ($expectedPackageManager === null
            || $inventory['package_manager'] !== $expectedPackageManager
            || $inventory['package_inventory_state'] !== 'attempted') {
            return null;
        }
        $releaseName = $this->releaseName($inventory);
        foreach ($advisory['vendor_rules'] as $rule) {
            if ($rule['vendor'] !== $vendor
                || $rule['release'] !== $releaseName
                || $target['package'] === null
                || !in_array($target['package'], $rule['package_names'], true)) {
                continue;
            }
            $actualBranch = $this->versionBranch($target['package_version']);
            $fixedBranch = $this->versionBranch($rule['fixed_version']);
            if ($actualBranch !== null && $actualBranch === $fixedBranch) {
                return $rule;
            }
        }

        return null;
    }

    /** @phpstan-param RuntimeInventory $inventory */
    private function releaseName(array $inventory): string
    {
        $distribution = $inventory['distribution'] ?? null;
        if ($distribution === 'alpine' && is_string($inventory['distribution_version'] ?? null)
            && preg_match('/\A([0-9]+\.[0-9]+)/', $inventory['distribution_version'], $matches) === 1) {
            return $matches[1];
        }
        $releaseMap = match ($distribution) {
            'debian' => ['bookworm' => '12', 'trixie' => '13'],
            'ubuntu' => ['noble' => '24.04', 'resolute' => '26.04', 'stonking' => '26.10'],
            default => [],
        };
        $codename = $inventory['distribution_codename'] ?? null;
        $version = $inventory['distribution_version'] ?? null;
        if (is_string($codename) && is_string($version) && ($releaseMap[$codename] ?? null) === $version) {
            return $codename;
        }
        if ($distribution === 'rhel' && is_string($version) && preg_match('/\A(10)(?:\.[0-9]+)?\z/', $version, $matches) === 1) {
            return $matches[1];
        }

        return '';
    }

    /**
     * @phpstan-param AdvisoryDefinition $advisory
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-param RuntimeTarget $target
     * @phpstan-param VendorRule|null $rule
     * @phpstan-return AssessmentBasis
     */
    private function assess(array $advisory, array $inventory, array $target, ?array $rule): array
    {
        // Patch status, configuration exposure and compromise are independent axes. The patch
        // axis always comes from the same conservative vendor/provenance path and is never changed
        // by configuration. Configuration exposure is its own fact (not patch evidence); it can only
        // turn an unknown or verified_fixed verdict into needs_investigation.
        $patch = $this->patchAssessment($inventory, $target, $rule, $advisory);

        $configurationSapi = match ($target['kind']) {
            'fpm' => 'fpm',
            'apache-mod-php' => 'apache2',
            default => null,
        };

        if ($advisory['cve'] === 'CVE-2026-126714') {
            $handlerSetting = $configurationSapi === null
                ? ['value' => null, 'state' => 'unknown', 'files' => [], 'observations' => []]
                : $this->configurationForTarget(
                    $inventory['configuration_by_sapi'][$configurationSapi]['session.save_handler'],
                    $target,
                    $inventory,
                );
            // Any observed files selection for this runtime (including a global value that pools
            // may inherit while another pool overrides it) is enough to ask for investigation.
            $filesConfigured = in_array(
                'files',
                array_map(static fn(array $observation): string => strtolower(trim($observation['value'])), $handlerSetting['observations']),
                true,
            );
            $caveat = ' Applications can register their own save handler (session_set_save_handler or framework session storage), which overrides session.save_handler, and disabling upload progress is only a partial measure because applications can store untrusted data in file-backed sessions independently.';

            return $patch + ['configuration_exposure' => [
                // Configuration can point at the affected backend but can never rule it out.
                'state' => $filesConfigured ? 'needs_investigation' : 'unknown',
                'reason' => ($filesConfigured
                    ? 'The inspected configuration selects the affected files session backend for this runtime or for some of its pools.'
                    : ($configurationSapi === null
                        ? 'No PHP web runtime was identified for this subject.'
                        : 'The inspected configuration does not establish a non-files session backend for this runtime (PHP defaults to files when session.save_handler is unset).'))
                    . $caveat,
                'derived_from_fact_ids' => $this->configurationFactIds($inventory, $configurationSapi, ['session.save_handler']),
                'observed_files' => $handlerSetting['files'],
            ]];
        }

        if ($advisory['cve'] === 'CVE-2026-115560') {
            $knownWebRuntime = $configurationSapi !== null;
            $settingsObserved = false;
            $uploadSetting = ['value' => null, 'state' => 'unknown', 'files' => [], 'observations' => []];
            $serializeSetting = ['value' => null, 'state' => 'unknown', 'files' => [], 'observations' => []];
            if ($configurationSapi !== null) {
                $uploadSetting = $this->configurationForTarget(
                    $inventory['configuration_by_sapi'][$configurationSapi]['session.upload_progress.enabled'],
                    $target,
                    $inventory,
                );
                $serializeSetting = $this->configurationForTarget(
                    $inventory['configuration_by_sapi'][$configurationSapi]['session.serialize_handler'],
                    $target,
                    $inventory,
                );
                $settingsObserved = $uploadSetting['state'] === 'observed'
                    && $serializeSetting['state'] === 'observed';
            }
            // not_observed only means the collected configuration has upload progress disabled; it
            // is not store-wide proof and never clears a verified fix into a no-action verdict.
            $uploadProgressDisabled = $settingsObserved
                && is_string($uploadSetting['value'])
                && in_array(strtolower(trim($uploadSetting['value'])), self::INI_FALSE_VALUES, true);
            $sameContextRisk = $knownWebRuntime
                && $this->hasCooccurringConfigurationObservations(
                    $uploadSetting,
                    self::INI_TRUE_VALUES,
                    $serializeSetting,
                    ['php_binary', 'php_serialize'],
                );
            $unresolvedStoreContexts = false;
            $sharedStoreMismatch = $configurationSapi === null || $sameContextRisk
                ? null
                : $this->sharedStoreSerializerMismatch($inventory, $configurationSapi, $target, $unresolvedStoreContexts);
            $riskConfiguration = $sameContextRisk || $sharedStoreMismatch !== null;
            if ($sameContextRisk) {
                $reason = 'One or more inspected web-SAPI configuration sources contain upload progress enabled and a serialization handler named in the advisory; precedence, per-pool applicability, application code, request path, and runtime handler changes remain unverified.';
            } elseif ($sharedStoreMismatch !== null) {
                $reason = $sharedStoreMismatch;
            } elseif (!$knownWebRuntime) {
                $reason = 'No PHP web runtime was identified; configuration alone cannot establish that the described path is reachable.';
            } elseif (!$settingsObserved) {
                $reason = 'Relevant configuration is missing or conflicting; .user.ini or Apache per-directory overrides and application code changes are not observed.';
            } elseif (!$uploadProgressDisabled) {
                $reason = 'Upload progress is enabled in the inspected configuration without an observed same-context or shared-store serializer mismatch, but applications can register their own save handler or store, and readers or writers outside the inspected configuration are not collected, so a cross-store serializer mismatch cannot be excluded.';
            } else {
                $reason = 'Inspected configuration has upload progress disabled, but administrative scope (php_admin_value), .user.ini or Apache per-directory overrides, other writers of the same session store, and application code are not established; applicability remains unknown.';
            }

            $exposure = [
                'state' => $riskConfiguration
                    ? 'needs_investigation'
                    // A web context with conflicting session values could share the store unseen.
                    : ($knownWebRuntime && $uploadProgressDisabled && !$unresolvedStoreContexts ? 'not_observed' : 'unknown'),
                'reason' => $reason,
                'derived_from_fact_ids' => $this->configurationFactIds(
                    $inventory,
                    $configurationSapi,
                    $sharedStoreMismatch !== null
                        ? ['session.upload_progress.enabled', 'session.serialize_handler', 'session.save_handler', 'session.save_path']
                        : ['session.upload_progress.enabled', 'session.serialize_handler'],
                ),
                'observed_files' => array_values(array_unique([...$uploadSetting['files'], ...$serializeSetting['files']])),
            ];
            if ($riskConfiguration && $patch['patch_status'] === 'potentially_affected') {
                // Keep the upgrade action: remediation is driven by the verdict, so an unpatched
                // runtime must not be downgraded to a configuration-only finding.
                return [
                    'verdict' => 'potentially_affected',
                    'patch_status' => 'potentially_affected',
                    'reason' => $patch['reason'] . ' Configuration exposure (assessed separately, also needs investigation): ' . $reason,
                    'configuration_exposure' => $exposure,
                ];
            }
            if ($riskConfiguration) {
                return [
                    'verdict' => 'needs_investigation',
                    'patch_status' => $patch['patch_status'],
                    'reason' => $reason
                        . ($patch['patch_status'] === 'verified_fixed'
                            ? ' The verified fix does not make an explicitly enabled upload-progress path safe when readers and writers of the same session store use different serialization handlers.'
                            : '')
                        . ' Patch evidence (assessed separately): ' . $patch['reason'],
                    'configuration_exposure' => $exposure,
                ];
            }

            if ($patch['verdict'] === 'verified_fixed') {
                // A verified fix never becomes a no-action result for this advisory: it requires
                // matching serializers (or upload progress administratively disabled) across every
                // writer of a shared session store even after the update. The collector cannot
                // establish php_admin_value scope, .user.ini/.htaccess overrides, or other store
                // writers, so even locally disabled upload progress is not store-wide proof.
                return [
                    'verdict' => 'needs_investigation',
                    'patch_status' => 'verified_fixed',
                    'reason' => 'The patch is verified, but the advisory requires every reader and writer of a shared session store to use the same serialization handler, or upload progress to be administratively disabled for all of them, even after the update; administrative scope, per-directory overrides and other store writers are not collected. Configuration exposure (assessed separately): ' . $reason
                        . ' Patch evidence (assessed separately): ' . $patch['reason'],
                    'configuration_exposure' => $exposure,
                ];
            }

            return [
                'verdict' => $patch['verdict'],
                'patch_status' => $patch['patch_status'],
                'reason' => $patch['reason'] . ' Configuration exposure (assessed separately): ' . $reason,
                'configuration_exposure' => $exposure,
            ];
        }

        return $patch + ['configuration_exposure' => null];
    }

    /**
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-param RuntimeTarget $target
     * @phpstan-param VendorRule|null $rule
     * @phpstan-param AdvisoryDefinition $advisory
     * @phpstan-return array{verdict: string, patch_status: string, reason: string}
     */
    private function patchAssessment(array $inventory, array $target, ?array $rule, array $advisory): array
    {
        $version = $target['version'];
        if ($version === null || $target['deleted']) {
            return [
                'verdict' => 'unknown',
                'patch_status' => 'unknown',
                'reason' => $target['deleted']
                    ? 'The active worker references a deleted executable; the installed package version does not establish the running code version.'
                    : 'The active web runtime version is unknown; CLI facts are not substituted for a web worker version.',
            ];
        }

        $runtimeUpstream = $this->upstreamVersion($version);
        $packageUpstream = $this->upstreamVersion($target['package_version']);
        if ($target['package_version'] !== null
            && ($runtimeUpstream === null || $packageUpstream === null || $runtimeUpstream !== $packageUpstream)) {
            return [
                'verdict' => 'unknown',
                'patch_status' => 'unknown',
                'reason' => 'The running worker version and installed package version do not identify the same upstream release; package status cannot prove the loaded code version.',
            ];
        }
        $unaffectedBranch = $rule === null ? $this->unaffectedBranch($advisory, $target) : null;
        if ($unaffectedBranch !== null) {
            return [
                'verdict' => 'not_affected',
                'patch_status' => 'not_affected',
                'reason' => 'PHP ' . $unaffectedBranch['branch'] . ' is outside the affected versions of this advisory. ' . $unaffectedBranch['statement'],
            ];
        }

        if ($target['package'] !== null && $target['package_version'] === null) {
            return [
                'verdict' => 'unknown',
                'patch_status' => 'unknown',
                'reason' => 'The active runtime has a package identity but its installed package version is unavailable.',
            ];
        }
        if ($rule !== null && $target['package_version'] !== null) {
            $comparison = $this->compareVendorVersions($target['package_version'], $rule['fixed_version'], $inventory['package_manager'], $advisory);
            if ($comparison === null) {
                return [
                    'verdict' => 'unknown',
                    'patch_status' => 'unknown',
                    'reason' => 'The installed vendor package version does not exactly identify the sourced fixed build and cannot be compared safely.',
                ];
            }
            if ($comparison > 0 && !$this->newerBuildCoversFix($target['package_version'], $rule['fixed_version'], $advisory)) {
                return [
                    'verdict' => 'unknown',
                    'patch_status' => 'unknown',
                    'reason' => 'The installed vendor package is newer than the sourced fixed build ' . $rule['fixed_version'] . ', but it is neither a later revision of that same vendor build line nor a release at or above the upstream fix, so it may be another vendor\'s build without the backport.',
                ];
            }
            $relation = match (true) {
                $comparison === 0 => 'matches',
                $inventory['package_manager'] !== 'dpkg' && $packageUpstream === $this->upstreamVersion($rule['fixed_version']) => 'has the same PHP release as',
                default => 'is newer than',
            };
            if ($comparison >= 0 && (!$target['provenance_verified'] || $target['provenance_fact_id'] === null)) {
                $identityGap = match ($target['kind']) {
                    'package' => 'the package subject does not prove a running runtime maps to that package',
                    'cli' => 'the CLI executable has not been proven to come from that package',
                    'fpm-executable' => 'the FPM executable has not been proven to come from that package',
                    default => 'ownership, integrity and loaded worker identity have not been established',
                };
                return [
                    'verdict' => 'unknown',
                    'patch_status' => 'unknown',
                    'reason' => 'The installed package ' . $relation . ' the sourced fixed build, but ' . $identityGap . '. Package inventory and matching upstream versions alone cannot prove a running fix.',
                ];
            }
            if ($comparison === 0) {
                return [
                    'verdict' => 'verified_fixed',
                    'patch_status' => 'verified_fixed',
                    'reason' => match ($target['kind']) {
                        'package' => 'The installed package inventory matches the exact sourced fixed vendor package build for this package subject; this does not prove a running worker maps to that package.',
                        'cli' => 'The CLI executable on disk matches the dpkg manifest of the exact sourced fixed vendor package build for the identified release; CLI processes already running are not covered.',
                        default => 'The running web worker maps to the exact sourced fixed vendor package build for the identified release.',
                    },
                ];
            }
            if ($comparison > 0) {
                return [
                    'verdict' => 'verified_fixed',
                    'patch_status' => 'verified_fixed',
                    'reason' => match ($target['kind']) {
                        'package' => 'The installed package inventory ' . $relation . ' the sourced fixed vendor package build ' . $rule['fixed_version'] . ' for this package subject; this does not prove a running worker maps to that package.',
                        'cli' => 'The CLI executable on disk matches the dpkg manifest of a vendor package build newer than the sourced fixed build ' . $rule['fixed_version'] . ' for the identified release; CLI processes already running are not covered.',
                        default => 'The running web worker maps to a vendor package build newer than the sourced fixed build ' . $rule['fixed_version'] . ' for the identified release.',
                    },
                ];
            }

            if ($target['kind'] !== 'package'
                && (!$target['provenance_verified'] || $target['provenance_fact_id'] === null)) {
                return [
                    'verdict' => 'unknown',
                    'patch_status' => 'unknown',
                    'reason' => 'The installed vendor package is below the sourced fixed build, but executable/package ownership is not established for this runtime subject.',
                ];
            }

            $affectedSubject = match ($target['kind']) {
                'cli' => 'The CLI executable reports a runtime version matching the installed vendor package below the sourced fixed build.',
                'fpm-executable' => 'The FPM executable reports a runtime version matching the installed vendor package below the sourced fixed build.',
                default => 'The running web worker maps to a vendor package below the sourced fixed build for the identified release.',
            };
            return [
                'verdict' => 'potentially_affected',
                'patch_status' => 'potentially_affected',
                'reason' => $target['kind'] === 'package'
                    ? 'The installed package inventory is below the sourced fixed build for this package subject; active worker code identity is assessed separately.'
                    : $affectedSubject,
            ];
        }

        if ($rule === null && $this->isUpstreamBuild($inventory, $target)) {
            return $this->upstreamBuildAssessment($advisory, $version);
        }

        return [
            'verdict' => 'unknown',
            'patch_status' => 'unknown',
            'reason' => 'No exact vendor fixed-version rule matches the identified distribution release and package; an upstream version label alone does not establish package provenance or patch status.',
        ];
    }

    /**
     * The branch of a runtime or package that the advisory leaves out of its affected versions. The
     * advisory counts no release of this branch as affected, so this needs no fixed build and no proof
     * of the package: every build of the branch gives the same answer. A sourced rule of the vendor
     * goes first, because a vendor can fix what upstream does not count as affected.
     *
     * Call this only after the checks for a deleted, unknown or contradictory version.
     *
     * @phpstan-param AdvisoryDefinition $advisory
     * @phpstan-param RuntimeTarget $target
     * @return array{branch: string, statement: string}|null
     */
    private function unaffectedBranch(array $advisory, array $target): ?array
    {
        $trusted = match ($target['kind']) {
            // A half-installed package makes the whole list unreliable, see provenance_verified.
            'package' => $target['provenance_verified'],
            'fpm' => ($target['worker_namespace_verified'] ?? false) === true,
            default => true,
        };
        $branch = $this->versionBranch($target['version']);
        if ($advisory['not_affected_upstream'] === null || !$trusted || $target['version'] === null
            || $branch === null || $this->upstreamVersion($target['version']) !== trim($target['version'])
            || !in_array($branch, $advisory['not_affected_upstream']['branches'], true)) {
            return null;
        }

        return ['branch' => $branch, 'statement' => $advisory['not_affected_upstream']['statement']];
    }

    /**
     * An upstream build is one no installed package can provide: the package database was read
     * completely and holds no PHP package, and the runtime itself carries no package identity.
     * No vendor backports fixes into such a build, so its PHP version is its released code version.
     *
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-param RuntimeTarget $target
     */
    private function isUpstreamBuild(array $inventory, array $target): bool
    {
        return $target['kind'] !== 'package'
            && $target['kind'] !== 'unknown'
            && ($target['kind'] !== 'fpm' || ($target['worker_namespace_verified'] ?? false) === true)
            && $target['deleted'] !== true
            && $target['package'] === null
            && $target['package_version'] === null
            // dpkg's *php* pattern and apk's full listing would show any PHP-named package; the rpm
            // query only lists php*/mod_php* names, so its silence cannot rule out other vendors.
            && in_array($inventory['package_manager'], ['dpkg', 'apk'], true)
            && $inventory['package_inventory_state'] === 'attempted'
            && $inventory['packages'] === []
            && $this->factValue($inventory['facts'], 'packages.manager') === $inventory['package_manager']
            && $this->factValue($inventory['facts'], 'packages.inventory_count') === 0
            && $this->factValue($inventory['facts'], 'packages.php_named_record_count') === 0
            && $this->factValue($inventory['facts'], 'packages.truncated') === false;
    }

    /**
     * @phpstan-param AdvisoryDefinition $advisory
     * @phpstan-return array{verdict: string, patch_status: string, reason: string}
     */
    private function upstreamBuildAssessment(array $advisory, ?string $version): array
    {
        // The cause leads each reason: REPORT.md summarises a reason by its first sentence.
        $basis = 'Basis: upstream PHP build (the package database was read completely and no installed PHP package can provide this runtime, so only the upstream release version is evidence).';
        $runtimeUpstream = $this->upstreamVersion($version);
        $branch = $this->versionBranch($version);
        if ($version === null || $runtimeUpstream === null || $branch === null || $runtimeUpstream !== trim($version)) {
            return [
                'verdict' => 'unknown',
                'patch_status' => 'unknown',
                'reason' => 'The runtime version label is not a plain upstream release version, so it is not compared with the upstream fix. ' . $basis,
            ];
        }
        $fixed = $advisory['fixed_upstream'][$branch] ?? null;
        if ($fixed === null || $this->upstreamVersion($fixed) !== $fixed) {
            return [
                'verdict' => 'unknown',
                'patch_status' => 'unknown',
                'reason' => 'This advisory revision lists upstream fixes only for PHP ' . implode(', ', array_keys($advisory['fixed_upstream'])) . ', not for the ' . $branch . ' branch, so whether that branch is affected is not encoded (the branch may be end of life, or newer than this advisory). ' . $basis,
            ];
        }
        if (version_compare($runtimeUpstream, $fixed, '<')) {
            return [
                'verdict' => 'potentially_affected',
                'patch_status' => 'potentially_affected',
                'reason' => 'PHP ' . $runtimeUpstream . ' is below the upstream fix ' . $fixed . '; upgrade to PHP ' . $fixed . ' or later. ' . $basis,
            ];
        }

        return [
            'verdict' => 'verified_fixed',
            'patch_status' => 'verified_fixed',
            'reason' => 'PHP ' . $runtimeUpstream . ' is at or above the upstream fix ' . $fixed . '; locally patched or modified source is not detected. ' . $basis,
        ];
    }

    /**
     * @phpstan-param AdvisoryDefinition $advisory
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-param RuntimeTarget $target
     * @phpstan-param VendorRule|null $rule
     * @return 'true'|'false'|'unknown'
     */
    private function applicability(array $advisory, array $inventory, array $target, ?array $rule): string
    {
        if ($target['kind'] === 'unknown' || $target['deleted'] || $target['version'] === null) {
            return 'unknown';
        }

        if ($advisory['cve'] === 'CVE-2026-115560') {
            // The collector does not inspect .user.ini/Apache directory overrides or application code.
            return 'unknown';
        }

        if ($rule === null && $this->patchAssessment($inventory, $target, null, $advisory)['patch_status'] === 'not_affected') {
            return 'false';
        }

        if ($rule === null && $this->isUpstreamBuild($inventory, $target)) {
            return match ($this->upstreamBuildAssessment($advisory, $target['version'])['patch_status']) {
                'potentially_affected' => 'true',
                'verified_fixed' => 'false',
                default => 'unknown',
            };
        }

        if ($rule === null || !$target['provenance_verified'] || $target['provenance_fact_id'] === null
            || $target['package_version'] === null || $target['package'] === null) {
            return 'unknown';
        }

        $comparison = $this->compareVendorVersions($target['package_version'], $rule['fixed_version'], $inventory['package_manager'], $advisory);
        if ($comparison === null) {
            return 'unknown';
        }

        if ($comparison > 0 && !$this->newerBuildCoversFix($target['package_version'], $rule['fixed_version'], $advisory)) {
            return 'unknown';
        }

        return $comparison < 0 ? 'true' : 'false';
    }

    /**
     * A build that sorts after the sourced fixed build carries the fix only when it continues that
     * vendor's own build line (same upstream release and revision, only the final number raised,
     * e.g. 0ubuntu0.24.04.13 -> .14 or deb12u1 -> deb12u2), or when its upstream release is at or
     * above the upstream fix. Another vendor's build of the same package name (a PPA, for example)
     * can sort later without the backport, so anything else is not proof.
     *
     * @phpstan-param AdvisoryDefinition $advisory
     */
    private function newerBuildCoversFix(string $installed, string $fixed, array $advisory): bool
    {
        $installed = trim($installed);
        $fixed = trim($fixed);
        if ($this->releaseHasUpstreamFix($installed, $advisory)) {
            return true;
        }
        if (preg_match('/\A(.*[^0-9])([0-9]+)\z/', $installed, $installedParts) !== 1
            || preg_match('/\A(.*[^0-9])([0-9]+)\z/', $fixed, $fixedParts) !== 1) {
            return false;
        }

        return $installedParts[1] === $fixedParts[1]
            && str_contains($installedParts[1], '-')
            && (int) $installedParts[2] > (int) $fixedParts[2];
    }

    /**
     * Whether the package is a plain final PHP release at or above the upstream fix of its branch. Then every build of
     * it has the fix, whoever built it.
     *
     * @phpstan-param AdvisoryDefinition $advisory
     */
    private function releaseHasUpstreamFix(string $installed, array $advisory): bool
    {
        // Only a plain final release can vouch for the upstream fix: a pre-release label (8.2.20~rc1, 8.2.20RC1,
        // 8.2.20_rc1-r0, 8.2.20-0.1.RC1.el10 or 8.2.20-0.1.20261201git.el10) is not the release, and a rollback label
        // (8.2.37+really8.2.35) ships older code. A letters-only repack suffix such as +dfsg is allowed.
        if (preg_match('/\A(?:[0-9]+:)?[0-9]+\.[0-9]+\.[0-9]+(?:\+(?!really)[a-z]+)?(?:-(?!0\.[0-9A-Za-z.+~_]*(?i:rc|alpha|beta|dev|git|snap|20[0-9]{6})|[0-9.]+(?i:rc|alpha|beta))[0-9A-Za-z.+~_]+)?\z/', $installed) !== 1) {
            return false;
        }
        $installedUpstream = $this->upstreamVersion($installed);
        $upstreamFix = $advisory['fixed_upstream'][$this->versionBranch($installed) ?? ''] ?? null;

        return $installedUpstream !== null && $upstreamFix !== null && version_compare($installedUpstream, $upstreamFix, '>=');
    }

    /**
     * Negative when the installed build is below the sourced fixed build, 0 when it is that build, positive when it is
     * above it, and null when the two cannot be ordered.
     *
     * @phpstan-param AdvisoryDefinition $advisory
     */
    private function compareVendorVersions(string $installed, string $fixed, ?string $packageManager, array $advisory): ?int
    {
        $installed = trim($installed);
        $fixed = trim($fixed);
        if ($installed === '' || $fixed === '' || strlen($installed) > 256 || strlen($fixed) > 256
            || preg_match('/\A[0-9A-Za-z.+:~_-]+\z/', $installed) !== 1
            || preg_match('/\A[0-9A-Za-z.+:~_-]+\z/', $fixed) !== 1) {
            return null;
        }
        $installedBranch = $this->versionBranch($installed);
        $fixedBranch = $this->versionBranch($fixed);
        if ($installedBranch === null || $installedBranch !== $fixedBranch) {
            return null;
        }

        $installedUpstream = $this->upstreamVersion($installed);
        $fixedUpstream = $this->upstreamVersion($fixed);
        if ($installedUpstream === null || $fixedUpstream === null) {
            return null;
        }
        if ($installedUpstream === $fixedUpstream) {
            if ($installed === $fixed) {
                return 0;
            }

            // Same upstream release, different vendor build: only dpkg's documented ordering is
            // implemented. Elsewhere the build number is not compared, but it does not matter
            // either when the PHP release itself has the upstream fix.
            if ($packageManager === 'dpkg') {
                return DpkgVersion::compare($installed, $fixed);
            }

            return $this->releaseHasUpstreamFix($installed, $advisory) ? 1 : null;
        }

        return version_compare($installedUpstream, $fixedUpstream);
    }

    private function versionBranch(mixed $version): ?string
    {
        if (!is_string($version) || preg_match('/\A(?:[0-9]+:)?([0-9]+\.[0-9]+)\./', trim($version), $matches) !== 1) {
            return null;
        }

        return $matches[1];
    }

    private function upstreamVersion(mixed $version): ?string
    {
        if (!is_string($version) || preg_match('/\A(?:[0-9]+:)?([0-9]+\.[0-9]+\.[0-9]+)/', trim($version), $matches) !== 1) {
            return null;
        }

        return $matches[1];
    }

    /**
     * @phpstan-param AdvisoryDefinition $advisory
     * @phpstan-param RuntimeTarget $target
     * @phpstan-param AssessmentBasis $basis
     * @phpstan-param VendorRule|null $rule
     */
    private function rationale(array $advisory, string $asOf, array $target, array $basis, ?array $rule): string
    {
        $version = $target['version'] !== null ? ' Runtime: ' . $target['version'] . '.' : ' Runtime version: unknown.';
        $package = $target['package'] !== null ? ' Package: ' . $target['package'] . ' ' . ($target['package_version'] ?? 'unknown') . '.' : ' Package provenance: unknown.';
        $source = ' Source: ' . ($rule['source_url'] ?? $advisory['source_url']) . ' (revision ' . ($rule['revision'] ?? $advisory['revision']) . '; pack as of ' . $asOf . ').';
        $guidance = [];
        foreach ($advisory['mitigations'] as $mitigation) {
            $limit = AdvisoryCatalog::mitigationLimit($mitigation);
            $guidance[] = $mitigation['setting'] . '=' . $mitigation['value'] . ' (' . ($limit !== '' ? 'only for ' . $limit . '; ' : '')
                . $mitigation['effect'] . '; ' . $mitigation['source_url'] . ')';
        }
        $mitigations = match (true) {
            // A PHP that is not affected needs none of the settings.
            $basis['patch_status'] === 'not_affected' => '',
            $guidance === [] => ' No mitigation guidance is encoded for this advisory revision.',
            default => ' Advisory mitigation guidance: ' . implode('; ', $guidance) . '. These measures are path-specific and do not establish a fixed patch or absence of compromise.',
        };
        $rationale = $basis['reason'] . $version . $package . $source . $mitigations;

        $rationale = substr($rationale, 0, 1999);
        // Never end inside a multibyte character: invalid UTF-8 would abort report encoding.
        for ($trim = 0; $trim < 3 && preg_match('//u', $rationale) !== 1; ++$trim) {
            $rationale = substr($rationale, 0, -1);
        }

        return preg_match('//u', $rationale) === 1 ? $rationale : (string) preg_replace('/[^\x20-\x7E]/', '?', $rationale);
    }

    /**
     * @param list<AdvisorySource> $sources
     * @param array<string, string> $sourceIds
     */
    private function addAdvisorySource(array &$sources, array &$sourceIds, string $url, string $capturedAt): string
    {
        if (isset($sourceIds[$url])) {
            return $sourceIds[$url];
        }
        $id = 'source.advisory.' . substr(hash('sha256', $url), 0, 20);
        $sources[] = [
            'source_id' => $id,
            'kind' => 'vendor_advisory',
            'locator' => $url,
            'captured_at' => $capturedAt,
            'captured_digest' => null,
            'current_digest' => null,
            'freshness' => 'unknown',
        ];
        $sourceIds[$url] = $id;

        return $id;
    }

    /** @param list<AdvisoryFact> $facts */
    private function addFact(array &$facts, string $key, mixed $value, string $sourceId): string
    {
        $id = 'fact.' . str_replace([' ', '/'], ['-', '.'], $key);
        if (strlen($id) > 128 || strlen($key) > 128) {
            throw new InvalidArgumentException('Advisory fact identifier exceeds the evidence schema bounds.');
        }
        $facts[] = ['fact_id' => $id, 'key' => $key, 'value' => $value, 'source_id' => $sourceId];

        return $id;
    }

    /**
     * Inventory facts a configuration-exposure judgment was derived from. Shared-store
     * correlation reads every web SAPI, so it cites both SAPIs' facts for those settings.
     *
     * @phpstan-param RuntimeInventory $inventory
     * @param list<string> $settings
     * @return list<string>
     */
    private function configurationFactIds(array $inventory, ?string $sapi, array $settings): array
    {
        if ($sapi === null) {
            return [];
        }
        $sapis = array_intersect($settings, ['session.save_handler', 'session.save_path']) !== [] && count($settings) > 1
            ? self::WEB_SAPIS
            : [$sapi];
        $ids = [];
        foreach ($sapis as $factSapi) {
            foreach ($settings as $setting) {
                $id = $this->factId($inventory['facts'], 'configuration.' . $factSapi . '.' . $setting);
                if ($id !== null) {
                    $ids[] = $id;
                }
            }
        }

        return $ids;
    }

    /**
     * Debian/Ubuntu PHP packages of every version and SAPI (/etc/php/X.Y/{fpm,apache2}) are built
     * with the same default session.save_path (/var/lib/php/sessions), so the default resolves to
     * that path and groups with an explicit spelling of it. Other installs (source builds,
     * containers, RHEL/Remi) keep a per-install default.
     */
    private function defaultSessionStore(string $sapi, string $root): string
    {
        if (preg_match('#\A/etc/php/[0-9]+\.[0-9]+/(?:fpm|apache2)\z#', $root) === 1) {
            return '/var/lib/php/sessions';
        }

        return "default\0" . $sapi . "\0" . $root;
    }

    private function sessionHandler(string $store): string
    {
        return explode("\0", $store, 2)[0];
    }

    private function sessionStore(string $sapi, string $root, ?string $handler, ?string $path): string
    {
        if ($path !== null && preg_match('#\A(?:[0-9]{1,3};(?:[0-7]{3,4};)?)?(/.*)\z#', $path, $matches) === 1) {
            // The files handler's "N;" / "N;MODE;" prefix does not change the directory.
            $path = rtrim($matches[1], '/') ?: '/';
        }

        // An unset save_path resolves to a build-specific default: shared within one
        // install, and across Debian/Ubuntu packages (see defaultSessionStore()).
        return strtolower($handler ?? 'files') . "\0" . ($path === null || $path === ''
            ? $this->defaultSessionStore($sapi, $root)
            : $path);
    }

    /**
     * Correlate session stores across web contexts (FPM pools, per-root globals, Apache).
     * A context's effective value is its own observation, else its root's global value, else
     * PHP's default. Contexts whose configured store matches (or that all use the default
     * location) and whose serializers differ, while at least one of them explicitly enables
     * upload progress, are reported. This is a correlation hint from configuration files only:
     * a match raises an investigation, a non-match never clears anything.
     *
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-param RuntimeTarget $target
     */
    private function sharedStoreSerializerMismatch(array $inventory, string $targetSapi, array $target, bool &$unresolved = false): ?string
    {
        $unresolved = false;
        $settings = ['session.upload_progress.enabled', 'session.serialize_handler', 'session.save_handler', 'session.save_path'];
        $targetRoots = [];
        foreach ($settings as $setting) {
            $selected = $this->configurationForTarget($inventory['configuration_by_sapi'][$targetSapi][$setting], $target, $inventory);
            foreach ($selected['observations'] as $observation) {
                if (is_string($observation['configuration_root'])) {
                    $targetRoots[$observation['configuration_root']] = true;
                }
            }
        }
        // Every pool of the target's own root is compared, so a target whose own context carries no
        // session directive (an FPM master whose pools hold them all) is still matched to its bound
        // root.
        $matchedByRootOnly = $targetRoots === [];
        $ownRoot = $matchedByRootOnly ? $this->boundConfigurationRoot($target, $inventory) : null;
        if ($ownRoot !== null) {
            $targetRoots[$ownRoot] = true;
        }
        if ($targetRoots === []) {
            return null;
        }
        // A pool is judged by its own store, but only when the collector read all that it found about
        // the pools, and under one name: PHP-FPM ignores the case, so [Www] and [www] are one pool. An
        // FPM master, an Apache module and any other pool stand for their whole root. Matched by root
        // only, such a target counts only contexts that were observed: the implicit global member
        // alone never raises a result for it. For a pool that was read and has no session directives,
        // that member is the pool itself.
        $pool = $target['kind'] === 'fpm' ? $target['fpm_pool_name'] : null;
        $names = [];
        foreach ($inventory['fpm_pools'] as $read) {
            if ($pool !== null && isset($targetRoots[$read['configuration_root']]) && strcasecmp($read['name'], $pool) === 0) {
                $names[$read['name']] = 'pool:' . $read['name'];
            }
        }
        $ownContext = count($names) === 1 ? reset($names) : null;
        $observedMembersOnly = $matchedByRootOnly && $ownContext === null;
        $ownStores = [];

        // values[sapi][root][context][setting] = list of observed values
        $values = [];
        foreach (['fpm', 'apache2'] as $sapi) {
            $sapiSettings = $inventory['configuration_by_sapi'][$sapi];
            foreach ($settings as $setting) {
                foreach ($sapiSettings[$setting]['observations'] as $observation) {
                    if (!is_string($observation['configuration_root'])) {
                        continue;
                    }
                    $values[$sapi][$observation['configuration_root']][$observation['context']][$setting][] = trim($observation['value']);
                }
            }
        }

        $groups = [];
        foreach ($values as $sapi => $roots) {
            foreach ($roots as $root => $contexts) {
                $global = $contexts['global'] ?? [];
                // The global section stays a member even when pools exist: pools without session
                // directives are not emitted by the collector but inherit exactly these values.
                // If every pool overrides them this can over-report, which only raises a result.
                $contextNames = array_keys($contexts);
                if (!in_array('global', $contextNames, true)) {
                    $contextNames[] = 'global';
                }
                $inTargetRoot = $sapi === $targetSapi && isset($targetRoots[(string) $root]);
                foreach ($contextNames as $context) {
                    $observed = [];
                    foreach ($settings as $setting) {
                        $observed[$setting] = array_values(array_unique($contexts[$context][$setting] ?? $global[$setting] ?? [])) ?: [null];
                    }
                    if ($ownContext !== null && $inTargetRoot && $context === (isset($contexts[$ownContext]) ? $ownContext : 'global')) {
                        // Also with conflicting values: the pool may use any of these stores.
                        foreach ($observed['session.save_handler'] as $handler) {
                            $default = $this->sessionStore($sapi, (string) $root, $handler, null);
                            $temporary = $this->sessionStore($sapi, (string) $root, $handler, '/tmp');
                            foreach ($observed['session.save_path'] as $path) {
                                $store = $this->sessionStore($sapi, (string) $root, $handler, $path);
                                $ownStores[$store] = true;
                                if (in_array($store, [$default, $temporary], true)
                                    && ($path === '' || !str_starts_with($this->defaultSessionStore($sapi, (string) $root), '/'))) {
                                    // Without a packaged default, PHP keeps the sessions in the temporary
                                    // folder. An empty path does the same everywhere.
                                    $ownStores[$default] = $ownStores[$temporary] = true;
                                }
                                if ($this->sessionHandler($store) !== 'files') {
                                    $ownStores[$this->sessionHandler($store)] = true;
                                }
                            }
                        }
                    }
                    if (max(array_map(count(...), $observed)) > 1) {
                        $unresolved = true; // conflicting values: this context cannot be judged.
                        continue;
                    }
                    $effective = array_map(static fn(array $values): ?string => $values[0], $observed);
                    $store = $this->sessionStore($sapi, (string) $root, $effective['session.save_handler'], $effective['session.save_path']);
                    $groups[$store][] = [
                        // Root and pool names come from the host: keep them printable ASCII and bounded.
                        'label' => substr((string) preg_replace('/[^\x20-\x7E]/', '?', $sapi . ':' . $root . ':' . ($context === 'global' && count($contexts) > 1 ? 'global (pools without overrides)' : $context)), 0, 120),
                        'is_target' => $inTargetRoot,
                        'upload_enabled' => in_array(strtolower((string) $effective['session.upload_progress.enabled']), self::INI_TRUE_VALUES, true),
                        'serializer' => strtolower($effective['session.serialize_handler'] ?? 'php'),
                        'default_location' => ($effective['session.save_path'] ?? '') === '',
                        'empty_path' => $effective['session.save_path'] === '',
                        'observed' => isset($contexts[$context]),
                    ];
                }
            }
        }

        foreach ($groups as $store => $members) {
            if ($observedMembersOnly) {
                $members = array_values(array_filter($members, static fn(array $member): bool => $member['observed']));
            }
            // The advisory requires identical serializers for every reader and writer of a
            // shared store while upload progress is enabled, so any difference is reported.
            $writers = array_filter($members, static fn(array $member): bool => $member['upload_enabled']);
            if ($writers === [] || count(array_unique(array_column($members, 'serializer'))) < 2) {
                continue;
            }
            $inTargetRoot = in_array(true, array_column($members, 'is_target'), true);
            // Two addresses can name one session server. So a pool on a server is judged by every
            // store of the same handler in its root; only folders can be told apart. An empty path
            // means the temporary folder, also where the packaged default is another one.
            $handler = $this->sessionHandler($store);
            $isOwn = isset($ownStores[$store]) || ($inTargetRoot && (isset($ownStores[$handler])
                || (isset($ownStores[$handler . "\0/tmp"]) && in_array(true, array_column($members, 'empty_path'), true))));
            if ($ownContext !== null ? !$isOwn : !$inTargetRoot) {
                // Beside an affected pool, a pool never gets the state that sounds harmless.
                $unresolved = $unresolved || $inTargetRoot;
                continue;
            }
            $labels = array_slice(array_map(
                static fn(array $member): string => $member['label'] . ' (serializer ' . $member['serializer'] . ($member['upload_enabled'] ? ', upload progress enabled' : '') . ')',
                $members,
            ), 0, 8);
            $sharing = $members[0]['default_location']
                ? 'appear to share one default session location (session.save_path unset: pools of one install share its default, and Debian/Ubuntu packages of every SAPI and version share /var/lib/php/sessions; separate pools do not imply separate storage)'
                : 'configure the same session store';

            return 'Inspected web contexts ' . $sharing . ' with different serialization handlers while upload progress is explicitly enabled in at least one of them; the advisory requires identical handlers for every reader and writer of the store: '
                . implode('; ', $labels)
                . '. This comes from configuration files only; applications can register their own save handler or store, and precedence and per-directory overrides remain unverified.';
        }

        return null;
    }

    /** @phpstan-param list<RuntimeFact> $facts */
    private function factId(array $facts, string $key): ?string
    {
        foreach ($facts as $fact) {
            if ($fact['key'] === $key) {
                return $fact['fact_id'];
            }
        }

        return null;
    }

    /** @phpstan-param list<RuntimeFact> $facts */
    private function factValue(array $facts, string $key): mixed
    {
        foreach ($facts as $fact) {
            if ($fact['key'] === $key) {
                return $fact['value'];
            }
        }

        return null;
    }

    /** @phpstan-param list<RuntimeFact> $facts */
    private function factSourceId(array $facts, string $key): ?string
    {
        foreach ($facts as $fact) {
            if ($fact['key'] === $key) {
                return $fact['source_id'];
            }
        }

        return null;
    }
}
