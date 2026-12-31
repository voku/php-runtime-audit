<?php

declare(strict_types=1);

/*
 * Shared by the disposable-runtime assertions. The official PHP images are built from source on a
 * Debian or Alpine base whose package database holds no PHP package, so every patch verdict they produce
 * must rest on the upstream-release basis and agree with comparing the runtime's own version with
 * the catalogued upstream fix. A comparable version on a listed branch must not stay unknown, and
 * neither must a version on a branch that the advisory leaves out of its affected versions.
 */

/**
 * @param array<string, mixed> $factsByKey
 * @param array<string, mixed> $factValuesById
 * @param list<array<mixed>> $assessments
 * @return array{upstream: int, not_affected: int, unknown: int} counts of upstream verdicts, unaffected branches and unknowns checked
 */
function assertUpstreamReleaseVerdicts(array $factsByKey, array $factValuesById, array $assessments): array
{
    if (($factsByKey['packages.state'] ?? null) !== 'attempted'
        || ($factsByKey['packages.php_named_record_count'] ?? null) !== 0
        || ($factsByKey['packages.truncated'] ?? null) !== false) {
        throw new RuntimeException('Expected a complete package inventory without any PHP-named package for a source-built image.');
    }
    $counts = ['upstream' => 0, 'not_affected' => 0, 'unknown' => 0];
    foreach ($assessments as $assessment) {
        $recordId = $assessment['record_id'] ?? null;
        $subjectId = $assessment['subject_id'] ?? null;
        $patchStatus = $assessment['patch_status'] ?? null;
        if (!is_string($recordId) || !is_string($subjectId) || preg_match('/\Aassessment:(CVE-[0-9]{4}-[0-9]+):/', $recordId, $matches) !== 1) {
            throw new RuntimeException('Malformed assessment record.');
        }
        $cve = $matches[1];
        $basis = $factsByKey['advisory.' . $cve . '.' . $subjectId . '.assessment_basis'] ?? null;
        $fixedUpstream = $factsByKey['advisory.' . $cve . '.fixed_upstream'] ?? null;
        if (!is_array($basis) || !is_array($fixedUpstream)) {
            throw new RuntimeException('Missing assessment basis or upstream fix facts for ' . $recordId . '.');
        }
        $runtimeFactId = $basis['runtime_fact_id'] ?? null;
        $version = is_string($runtimeFactId) ? ($factValuesById[$runtimeFactId] ?? null) : null;
        $branch = is_string($version) && preg_match('/\A([0-9]+\.[0-9]+)\.[0-9]+\z/', $version, $parts) === 1 ? $parts[1] : null;
        $fixed = $branch !== null && is_string($fixedUpstream[$branch] ?? null) ? $fixedUpstream[$branch] : null;

        if (in_array($patchStatus, ['verified_fixed', 'potentially_affected'], true)) {
            if (($basis['patch_basis'] ?? null) !== 'upstream_release' || !is_string($version) || $fixed === null) {
                throw new RuntimeException(sprintf('%s claims %s without an upstream-release basis.', $recordId, $patchStatus));
            }
            $expected = version_compare($version, $fixed, '<') ? 'potentially_affected' : 'verified_fixed';
            if ($patchStatus !== $expected) {
                throw new RuntimeException(sprintf('%s: PHP %s against upstream fix %s must be %s, got %s.', $recordId, $version, $fixed, $expected, $patchStatus));
            }
            ++$counts['upstream'];
            continue;
        }
        $unaffected = $factsByKey['advisory.' . $cve . '.not_affected_upstream'] ?? null;
        $leftOut = $branch !== null && is_array($unaffected) && is_array($unaffected['branches'] ?? null) && in_array($branch, $unaffected['branches'], true);
        if ($leftOut !== ($patchStatus === 'not_affected')) {
            throw new RuntimeException(sprintf('%s: PHP %s got %s, which does not match the branches that the advisory leaves out.', $recordId, json_encode($version), json_encode($patchStatus)));
        }
        if ($leftOut) {
            ++$counts['not_affected'];
            continue;
        }
        if (($basis['patch_basis'] ?? null) === 'upstream_release' && $fixed !== null) {
            throw new RuntimeException(sprintf('%s stayed %s although PHP %s is comparable with upstream fix %s.', $recordId, json_encode($patchStatus), (string) $version, $fixed));
        }
        ++$counts['unknown'];
    }

    return $counts;
}
