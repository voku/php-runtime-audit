<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Advisories;

use RuntimeException;
use voku\PhpRuntimeAudit\Evidence\EvidenceValidator;
use voku\PhpRuntimeAudit\Evidence\RecordType;
use voku\PhpRuntimeAudit\RuntimeInventory\RuntimeInventoryCollector;

/**
 * Builds and schema-validates local evidence records before output.
 *
 * @phpstan-import-type RuntimeInventory from RuntimeInventoryCollector
 * @phpstan-import-type AdvisoryEvaluation from AdvisoryEvaluator
 * @phpstan-import-type AdvisoryAssessment from AdvisoryEvaluator
 * @phpstan-import-type RuntimeCoverage from RuntimeInventoryCollector
 * @phpstan-type ReportSource array{source_id: string, kind: string, locator: string, captured_at: string, captured_digest: string|null, current_digest: string|null, freshness: string}
 * @phpstan-type ReportFact array{fact_id: string, key: string, value: mixed, source_id: string}
 * @phpstan-type ObservationChunk array{sources: list<ReportSource>, facts: list<ReportFact>}
 * @phpstan-type RuntimeAuditReport array{report_schema_version: '1.0', summary: array{observed_at: string, distribution: string|null, distribution_version: string|null, container: bool|null, web_worker_count: int, coverage_count: int, assessment_count: int, omitted_subject_count: int, verdict_counts: array<string, int>, compromise_evidence: 'unknown'}, records: list<array<string, mixed>>}
 */
final readonly class RuntimeAuditReportBuilder
{
    /** The evidence schema's per-observation limits; larger evidence is split across observations. */
    public const MAX_FACTS_PER_OBSERVATION = 1024;
    public const MAX_SOURCES_PER_OBSERVATION = 256;
    public const MAX_REPORT_RECORDS = 16_384;
    public const MAX_REPORT_FACTS = 32_768;
    /**
     * Room for about 50 runtime subjects with 34 advisories each. Every single record of the report
     * still has to fit into the validator's smaller limit, so observations are split by size too.
     */
    public const MAX_REPORT_BYTES = 4_194_304;

    public function __construct(private EvidenceValidator $validator = new EvidenceValidator()) {}

    /**
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-param AdvisoryEvaluation $evaluation
     * @phpstan-return RuntimeAuditReport
     */
    public function build(array $inventory, array $evaluation): array
    {
        $report = self::unvalidatedReport($inventory, $evaluation);
        $bytes = self::encodedLength($report);
        if ($bytes > self::MAX_REPORT_BYTES) {
            throw self::oversizedEvidence($inventory, $evaluation, sprintf('the %d-byte report limit (%d bytes)', self::MAX_REPORT_BYTES, $bytes));
        }

        $records = [];
        foreach ($report['records'] as $record) {
            $type = is_string($record['record_type'] ?? null) ? RecordType::tryFrom($record['record_type']) : null;
            if ($type === null) {
                throw new RuntimeException('Generated evidence record has no known record type.');
            }
            $records[] = $this->validateRecord($record, $type);
        }
        $report['records'] = $records;
        if (self::encodedLength($report) > self::MAX_REPORT_BYTES) {
            throw self::oversizedEvidence($inventory, $evaluation, sprintf('the %d-byte report limit after validation', self::MAX_REPORT_BYTES));
        }

        return $report;
    }

    /**
     * Encoded size of the report that build() would emit for this evidence, so the evaluator can
     * budget against the real chunked layout, including sources repeated across observations.
     *
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-param AdvisoryEvaluation $evaluation
     */
    public static function reportBytes(array $inventory, array $evaluation): int
    {
        return self::encodedLength(self::unvalidatedReport($inventory, $evaluation));
    }

    /**
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-param AdvisoryEvaluation $evaluation
     * @phpstan-return RuntimeAuditReport
     */
    private static function unvalidatedReport(array $inventory, array $evaluation): array
    {
        /** @var array<string, ReportSource> $sourcesById */
        $sourcesById = [];
        foreach (array_merge($inventory['sources'], $evaluation['sources']) as $source) {
            $sourcesById[$source['source_id']] = $source;
        }
        /** @var list<ReportFact> $facts */
        $facts = array_merge($inventory['facts'], $evaluation['facts']);
        if (count($facts) > self::MAX_REPORT_FACTS) {
            throw self::oversizedEvidence($inventory, $evaluation, sprintf('the %d-fact report limit', self::MAX_REPORT_FACTS));
        }
        $assessments = $evaluation['assessments'];

        $timestamp = strtotime($inventory['observed_at']);
        $records = [];
        $observation = static fn(array $sources, array $facts): array => [
            'record_type' => 'observation',
            'schema_version' => '1.0',
            'observation_id' => 'observation.runtime-inventory.'
                . gmdate('YmdHis', $timestamp === false ? 0 : $timestamp)
                . '.' . bin2hex(random_bytes(6)),
            'collector_id' => 'php-runtime-audit.local-inventory',
            'asset_id' => $inventory['asset_id'],
            'observed_at' => $inventory['observed_at'],
            'redaction_status' => 'complete',
            'sources' => $sources,
            'facts' => $facts,
        ];
        $chunkByteLimit = EvidenceValidator::MAX_INPUT_BYTES - self::encodedLength($observation([], []));
        foreach (self::observationChunks($sourcesById, $facts, $chunkByteLimit) as $chunk) {
            $records[] = $observation($chunk['sources'], $chunk['facts']);
        }

        $coverageEntries = [];
        foreach ([...$inventory['coverage'], ...$evaluation['coverage']] as $entry) {
            $coverageEntries[] = [
                'subject_id' => $inventory['asset_id'],
                'check_id' => $entry['check_id'],
                'status' => $entry['status'],
                'evidence_ids' => array_values(array_unique($entry['evidence_ids'])),
                'gap' => $entry['gap'],
            ];
        }
        $omitted = $evaluation['omitted_subject_ids'] ?? [];
        if ($omitted !== []) {
            // Never imply full coverage: subjects beyond the assessment budget are reported as not assessed.
            $listed = implode(', ', array_slice($omitted, 0, 12)) . (count($omitted) > 12 ? ', ...' : '');
            $gap = sprintf(
                'The report budget of %d bytes was reached, so %d runtime subject(s) were not assessed. Running web workers were assessed first, then CLI runtimes, then packages, then further identical workers of an already assessed runtime. Not assessed: %s.',
                self::MAX_REPORT_BYTES,
                count($omitted),
                $listed,
            );
            $coverageEntries[] = [
                'subject_id' => $inventory['asset_id'],
                'check_id' => 'advisory.assessment-budget',
                'status' => 'blocked',
                'evidence_ids' => [],
                'gap' => strlen($gap) > 1000 ? substr($gap, 0, 997) . '...' : $gap,
            ];
        }
        $records[] = [
            'record_type' => 'coverage',
            'schema_version' => '1.0',
            'record_id' => 'coverage.runtime-inventory.'
                . gmdate('YmdHis', $timestamp === false ? 0 : $timestamp)
                . '.' . bin2hex(random_bytes(6)),
            'recorded_at' => $inventory['observed_at'],
            'entries' => $coverageEntries,
        ];
        foreach ($assessments as $assessment) {
            $records[] = $assessment;
        }
        if (count($records) > self::MAX_REPORT_RECORDS) {
            throw new RuntimeException('Generated local evidence exceeds the bounded report record limit.');
        }
        $summary = [
            'observed_at' => $inventory['observed_at'],
            'distribution' => $inventory['distribution'],
            'distribution_version' => $inventory['distribution_version'],
            'container' => $inventory['container'],
            'web_worker_count' => count($inventory['workers']),
            'coverage_count' => count($coverageEntries),
            'assessment_count' => count($assessments),
            // Two disjoint groups: subjects beyond the target limit were never candidates for the budget.
            'omitted_subject_count' => ($evaluation['target_limit_omitted_count'] ?? 0) + count($omitted),
            'verdict_counts' => self::verdictCounts($assessments),
            'compromise_evidence' => 'unknown',
        ];

        return ['report_schema_version' => '1.0', 'summary' => $summary, 'records' => $records];
    }

    /**
     * Name the inventory and advisory parts, so an oversized inventory is recognisable as such:
     * the evaluator keeps assessments within the limit, but inventory and catalog-level evidence
     * is always emitted.
     *
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-param AdvisoryEvaluation $evaluation
     */
    private static function oversizedEvidence(array $inventory, array $evaluation, string $limit): RuntimeException
    {
        return new RuntimeException(sprintf(
            'Generated local evidence exceeds %s: inventory evidence (%d facts, %d sources, %d bytes) plus advisory evidence (%d facts, %d sources, %d assessments, %d bytes).',
            $limit,
            count($inventory['facts']),
            count($inventory['sources']),
            self::encodedLength([$inventory['facts'], $inventory['sources']]),
            count($evaluation['facts']),
            count($evaluation['sources']),
            count($evaluation['assessments']),
            self::encodedLength([$evaluation['facts'], $evaluation['sources'], $evaluation['assessments']]),
        ));
    }

    private static function encodedLength(mixed $value): int
    {
        return strlen(json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }

    /**
     * Splits the evidence into observations within the schema's fact and source limits. The byte
     * limit is what the validator accepts for one record, less the observation's other fields.
     *
     * @phpstan-param array<string, ReportSource> $sourcesById
     * @phpstan-param list<ReportFact> $facts
     * @phpstan-return list<ObservationChunk>
     */
    private static function observationChunks(array $sourcesById, array $facts, int $byteLimit): array
    {
        if ($facts === []) {
            throw new RuntimeException('Generated local evidence contains no facts.');
        }

        /** @var array<string, string> $sourceIdsByLocator */
        $sourceIdsByLocator = [];
        foreach ($sourcesById as $sourceId => $source) {
            $sourceIdsByLocator[$source['locator']] = $sourceId;
        }

        // Each list element also costs one separating comma in the encoded observation.
        $sourceBytes = array_map(static fn(array $source): int => self::encodedLength($source) + 1, $sourcesById);
        $chunks = [];
        $bytes = 0;
        $chunkFacts = [];
        /** @var array<string, ReportSource> $chunkSources */
        $chunkSources = [];
        /** @var array<string, true> $retainedSourceIds */
        $retainedSourceIds = [];
        foreach ($facts as $fact) {
            $factSourceIds = self::sourceIdsForFact($fact, $sourceIdsByLocator, $sourcesById);
            if (count($factSourceIds) > self::MAX_SOURCES_PER_OBSERVATION) {
                throw new RuntimeException('Generated local evidence fact exceeds the bounded source limit.');
            }

            $newSourceIds = array_values(array_filter(
                $factSourceIds,
                static fn(string $sourceId): bool => !isset($chunkSources[$sourceId]),
            ));
            $factBytes = self::encodedLength($fact) + 1;
            $addedBytes = $factBytes + array_sum(array_intersect_key($sourceBytes, array_flip($newSourceIds)));
            if ($chunkFacts !== []
                && (count($chunkFacts) >= self::MAX_FACTS_PER_OBSERVATION
                    || count($chunkSources) + count($newSourceIds) > self::MAX_SOURCES_PER_OBSERVATION
                    || $bytes + $addedBytes > $byteLimit)) {
                $chunks[] = ['sources' => array_values($chunkSources), 'facts' => $chunkFacts];
                $chunkFacts = [];
                $chunkSources = [];
                $bytes = 0;
                $addedBytes = $factBytes + array_sum(array_intersect_key($sourceBytes, array_flip($factSourceIds)));
            }

            $bytes += $addedBytes;
            $chunkFacts[] = $fact;
            foreach ($factSourceIds as $sourceId) {
                $chunkSources[$sourceId] = $sourcesById[$sourceId];
                $retainedSourceIds[$sourceId] = true;
            }
        }

        $chunks[] = ['sources' => array_values($chunkSources), 'facts' => $chunkFacts];

        $chunkBytes = array_map(self::chunkBytes(...), $chunks);
        foreach ($sourcesById as $sourceId => $source) {
            if (isset($retainedSourceIds[$sourceId])) {
                continue;
            }

            $placed = false;
            foreach ($chunks as $index => $chunk) {
                if (count($chunk['sources']) < self::MAX_SOURCES_PER_OBSERVATION
                    && $chunkBytes[$index] + $sourceBytes[$sourceId] <= $byteLimit) {
                    $chunks[$index]['sources'][] = $source;
                    $chunkBytes[$index] += $sourceBytes[$sourceId];
                    $retainedSourceIds[$sourceId] = true;
                    $placed = true;
                    break;
                }
            }

            if (!$placed) {
                $observation = self::splitOffObservation($chunks, $sourceIdsByLocator, $sourcesById, $byteLimit - $sourceBytes[$sourceId]);
                $observation['sources'][] = $source;
                $chunks[] = $observation;
                $chunkBytes = array_map(self::chunkBytes(...), $chunks);
            }
        }

        return $chunks;
    }

    /** @phpstan-param ObservationChunk $chunk */
    private static function chunkBytes(array $chunk): int
    {
        return self::encodedLength($chunk['sources']) + self::encodedLength($chunk['facts']);
    }

    /**
     * Makes room when every observation is full. An observation needs at least one fact, so facts
     * move, together with their sources, out of an existing observation into the returned one.
     * Preferred is a group of facts that shares no source with the facts left behind, so nothing is
     * stored twice. If all facts of every observation are linked through their sources, one fact
     * moves and the sources it shares are repeated, as in any split. What moves stays within the
     * byte limit.
     *
     * @phpstan-param non-empty-list<ObservationChunk> $chunks
     * @phpstan-param array<string, string> $sourceIdsByLocator
     * @phpstan-param array<string, ReportSource> $sourcesById
     * @phpstan-param-out non-empty-list<ObservationChunk> $chunks
     * @phpstan-return ObservationChunk
     */
    private static function splitOffObservation(array &$chunks, array $sourceIdsByLocator, array $sourcesById, int $byteLimit): array
    {
        foreach ([true, false] as $wholeGroup) {
            for ($index = count($chunks) - 1; $index >= 0; --$index) {
                $facts = $chunks[$index]['facts'];
                $factSourceIds = array_map(
                    static fn(array $fact): array => self::sourceIdsForFact($fact, $sourceIdsByLocator, $sourcesById),
                    $facts,
                );
                // The fact with the fewest sources leaves the most room for the sources to be placed.
                $first = 0;
                foreach ($factSourceIds as $position => $sourceIds) {
                    $first = count($sourceIds) < count($factSourceIds[$first]) ? $position : $first;
                }
                $moved = [$first => true];
                $movedSourceIds = array_fill_keys($factSourceIds[$first], true);
                do {
                    $grown = false;
                    foreach ($wholeGroup ? $factSourceIds : [] as $position => $sourceIds) {
                        if (!isset($moved[$position]) && array_intersect_key($movedSourceIds, array_flip($sourceIds)) !== []) {
                            $moved[$position] = true;
                            $movedSourceIds += array_fill_keys($sourceIds, true);
                            $grown = true;
                        }
                    }
                } while ($grown);
                $observation = [
                    'sources' => array_values(array_intersect_key($sourcesById, $movedSourceIds)),
                    'facts' => array_values(array_intersect_key($facts, $moved)),
                ];
                if (count($moved) === count($facts) || count($movedSourceIds) >= self::MAX_SOURCES_PER_OBSERVATION
                    || self::chunkBytes($observation) > $byteLimit) {
                    continue;
                }

                $keptSourceIds = array_fill_keys(array_merge(...array_values(array_diff_key($factSourceIds, $moved))), true);
                $chunks[$index] = [
                    // Sources that no fact names stay where they are.
                    'sources' => array_values(array_filter(
                        $chunks[$index]['sources'],
                        static fn(array $source): bool => isset($keptSourceIds[$source['source_id']]) || !isset($movedSourceIds[$source['source_id']]),
                    )),
                    'facts' => array_values(array_diff_key($facts, $moved)),
                ];

                return $observation;
            }
        }

        throw new RuntimeException('Generated local evidence sources exceed the bounded report capacity.');
    }

    /**
     * @param ReportFact $fact
     * @param array<string, string> $sourceIdsByLocator
     * @param array<string, ReportSource> $sourcesById
     * @return list<string>
     */
    private static function sourceIdsForFact(array $fact, array $sourceIdsByLocator, array $sourcesById): array
    {
        $sourceIds = [$fact['source_id']];
        $pendingValues = [$fact['value']];
        while ($pendingValues !== []) {
            $value = array_pop($pendingValues);
            if (!is_array($value)) {
                continue;
            }

            foreach ($value as $key => $nested) {
                if ($key === 'evidence_source_ids' && is_array($nested)) {
                    foreach ($nested as $sourceId) {
                        if (is_string($sourceId)) {
                            $sourceIds[] = $sourceId;
                        }
                    }
                    continue;
                }

                if ($key === 'source_id' && is_string($nested)) {
                    $sourceIds[] = $nested;
                    continue;
                }

                if ($key === 'file' && is_string($nested)) {
                    if (isset($sourceIdsByLocator[$nested])) {
                        $sourceIds[] = $sourceIdsByLocator[$nested];
                    }
                    continue;
                }

                if ($key === 'files') {
                    $files = is_string($nested) ? [$nested] : $nested;
                    if (is_array($files)) {
                        foreach ($files as $file) {
                            if (is_string($file) && isset($sourceIdsByLocator[$file])) {
                                $sourceIds[] = $sourceIdsByLocator[$file];
                            }
                        }
                    }
                    continue;
                }

                if (is_array($nested)) {
                    $pendingValues[] = $nested;
                }
            }
        }

        $sourceIds = array_values(array_unique($sourceIds));
        foreach ($sourceIds as $sourceId) {
            if (!isset($sourcesById[$sourceId])) {
                throw new RuntimeException('Generated local evidence refers to an unknown fact source.');
            }
        }

        return $sourceIds;
    }

    /**
     * @param array<string, mixed> $record
     * @return array<string, mixed>
     */
    private function validateRecord(array $record, RecordType $expectedType): array
    {
        $json = json_encode($record, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $result = $this->validator->validate($json);
        if (!$result->valid || $result->recordType !== $expectedType || $result->record === null) {
            throw new RuntimeException('Generated evidence failed schema validation: ' . implode(' ', $result->errors));
        }

        return $result->record->toArray();
    }

    /**
     * @phpstan-param list<AdvisoryAssessment> $assessments
     * @phpstan-return array<string, int>
     */
    private static function verdictCounts(array $assessments): array
    {
        $counts = ['verified_fixed' => 0, 'not_affected' => 0, 'potentially_affected' => 0, 'unknown' => 0, 'needs_investigation' => 0];
        foreach ($assessments as $assessment) {
            $verdict = $assessment['verdict'];
            if (!array_key_exists($verdict, $counts)) {
                continue;
            }
            ++$counts[$verdict];
        }

        return $counts;
    }
}
