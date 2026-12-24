<?php

declare(strict_types=1);

/*
 * Asserts the session-store results of one disposable real-worker scenario (issue #38 slice 4).
 *
 * Usage: php assert-disposable-session-report.php <report.json> <scenario> [<remediation-plan.json>]
 *
 * Expectations are deliberately conservative: configuration evidence may raise an investigation,
 * patch verdicts may only come from comparing the source-built runtime's own release with the
 * upstream fix (these images have no PHP package), compromise stays unknown, and the fixture
 * credential must never appear in any output.
 */

require __DIR__ . '/upstream-verdicts.php';

const FIXTURE_SECRETS = ['PRA-FIXTURE-SECRET', '10.9.8.7', 'auth='];

/**
 * scenario => [runtime kind, CVE-2026-115560 verdict while its patch axis is not potentially_affected
 * or verified_fixed (such a runtime has its own fixed verdict; the exposure column still applies),
 * 115560 exposure, 126714 exposure, rationale needle|null, redacted save_path scheme|null]
 *
 * @var array<string, array{string, string, string, string, string|null, string|null}>
 */
const SCENARIOS = [
    // Writer pool enables upload progress with php, reader pool decodes the same explicit store
    // with php_serialize: only the shared-store correlation can see this.
    'fpm-shared-store-mismatch' => ['fpm', 'needs_investigation', 'needs_investigation', 'unknown', 'configure the same session store', null],
    // Same serializer split, but each pool has its own store.
    'fpm-isolated-stores' => ['fpm', 'unknown', 'unknown', 'unknown', null, null],
    // Shared store, identical serializers: no mismatch to report.
    'fpm-shared-store-same-serializer' => ['fpm', 'unknown', 'unknown', 'unknown', null, null],
    // Missing evidence stays unknown; PHP's implicit defaults are never treated as observations.
    'fpm-no-session-config' => ['fpm', 'unknown', 'unknown', 'unknown', null, null],
    // Administratively disabled upload progress is a mitigation, not a patch claim.
    'fpm-upload-progress-disabled' => ['fpm', 'unknown', 'not_observed', 'unknown', null, null],
    // The affected files backend is configured: investigate CVE-2026-126714 exposure.
    'fpm-files-backend' => ['fpm', 'unknown', 'not_observed', 'needs_investigation', null, null],
    // A non-files backend can never rule CVE-2026-126714 out (applications may register their
    // own handler), and the credential-bearing DSN is only kept as a redacted store identity.
    'fpm-redis-dsn' => ['fpm', 'unknown', 'unknown', 'unknown', null, 'tcp'],
    // The ini file read by both runtimes is harmless; only the FPM pool sets the risky values.
    'fpm-cli-settings-differ' => ['fpm', 'needs_investigation', 'needs_investigation', 'unknown', null, null],
    // One pool sets the same directive twice, once as php_admin_value and once as php_value. The
    // audit does not resolve which one wins, so "disabled" must not count as observed.
    'fpm-admin-and-plain-directives' => ['fpm', 'unknown', 'unknown', 'unknown', null, null],
    // Only the ini file that FPM loads instead of the php.ini sets the risky values.
    'fpm-own-ini-risky' => ['fpm', 'needs_investigation', 'needs_investigation', 'unknown', null, null],
    // Only the php.ini sets them, which FPM does not load here.
    'fpm-own-ini-harmless' => ['fpm', 'unknown', 'not_observed', 'unknown', null, null],
    // The official Apache image loads an unversioned libphp.so without package provenance, so
    // the loaded module cannot be tied to a configuration root: exposure stays unknown even with
    // the files backend configured, and the DSN is still redacted.
    'apache-files-backend-redacted-dsn' => ['apache', 'unknown', 'unknown', 'unknown', null, 'tcp'],
];

/** @return array<mixed> */
function readJsonFile(string $path): array
{
    // The inventory ends its bounded JSON body with one line feed, which does not count.
    $json = file_get_contents($path, false, null, 0, 1_048_578);
    if (!is_string($json) || strlen($json) - (int) str_ends_with($json, "\n") > 1_048_576) {
        throw new RuntimeException('Disposable JSON output is unreadable or oversized: ' . $path);
    }
    foreach (FIXTURE_SECRETS as $secret) {
        if (str_contains($json, $secret)) {
            throw new RuntimeException('A fixture credential or backend host leaked into ' . basename($path) . '.');
        }
    }
    $data = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
    if (!is_array($data)) {
        throw new RuntimeException('Disposable JSON output is not an object: ' . $path);
    }

    return $data;
}

/** @param array<string, mixed> $exposure */
function exposureState(array $exposure): string
{
    return is_string($exposure['state'] ?? null) ? $exposure['state'] : '';
}

try {
    if (!isset($argv[1], $argv[2]) || !array_key_exists($argv[2], SCENARIOS)) {
        throw new RuntimeException('Expected a disposable report path and a known session scenario.');
    }
    [$kind, $expectedVerdict, $expected115560Exposure, $expected126714Exposure, $rationaleNeedle, $redactedScheme] = SCENARIOS[$argv[2]];
    $report = readJsonFile($argv[1]);
    if (($report['report_schema_version'] ?? null) !== '1.0' || !is_array($report['records'] ?? null)
        || !is_array($report['summary'] ?? null) || ($report['summary']['container'] ?? null) !== true
        || ($report['summary']['compromise_evidence'] ?? null) !== 'unknown') {
        throw new RuntimeException('Expected a bounded container report with separate compromise uncertainty.');
    }

    /** @var array<string, mixed> $facts */
    $facts = [];
    /** @var array<string, true> $factIds */
    $factIds = [];
    /** @var array<string, mixed> $factValuesById */
    $factValuesById = [];
    /** @var list<array<mixed>> $assessments */
    $assessments = [];
    foreach ($report['records'] as $record) {
        if (!is_array($record)) {
            throw new RuntimeException('Invalid disposable record.');
        }
        foreach (is_array($record['facts'] ?? null) ? $record['facts'] : [] as $fact) {
            if (is_array($fact) && is_string($fact['key'] ?? null)) {
                $facts[$fact['key']] = $fact['value'] ?? null;
                if (is_string($fact['fact_id'] ?? null)) {
                    $factIds[$fact['fact_id']] = true;
                    $factValuesById[$fact['fact_id']] = $fact['value'] ?? null;
                }
            }
        }
        if (($record['record_type'] ?? null) === 'assessment') {
            if (!is_array($record['compromise_evidence'] ?? null)
                || ($record['compromise_evidence']['status'] ?? null) !== 'unknown') {
                throw new RuntimeException('Compromise must stay unknown, independent of patch status.');
            }
            $assessments[] = $record;
        }
    }

    assertUpstreamReleaseVerdicts($facts, $factValuesById, $assessments);

    // The audited web target: the versioned FPM master, or the first Apache module target.
    $targetId = null;
    $subjectPrefix = null;
    foreach ($facts as $key => $value) {
        if ($kind === 'fpm' && preg_match('/^worker\.([0-9]+)\.kind$/D', $key, $matches) === 1 && $value === 'fpm'
            && is_string($facts['worker.' . $matches[1] . '.version'] ?? null)
            && is_string($facts['worker.' . $matches[1] . '.id'] ?? null)) {
            // Advisory facts are keyed by the runtime subject (the inventory worker id), not by the
            // evaluator's internal worker-N target id.
            $targetId = $facts['worker.' . $matches[1] . '.id'];
            $subjectPrefix = $facts['worker.' . $matches[1] . '.id'];
            break;
        }
        if ($kind === 'apache' && preg_match('/^advisory\.CVE-2026-115560\.(apache-[0-9]+-[0-9a-z]+-1)\.configuration_exposure$/D', $key, $matches) === 1) {
            $targetId = $matches[1];
            $subjectPrefix = $matches[1];
            break;
        }
    }
    if ($targetId === null || $subjectPrefix === null) {
        throw new RuntimeException('No audited ' . $kind . ' web target was found in the report.');
    }

    $assessmentFor = static function (string $cve, string $subjectPrefix) use ($assessments): array {
        foreach ($assessments as $assessment) {
            if (is_string($assessment['record_id'] ?? null) && str_starts_with($assessment['record_id'], 'assessment:' . $cve . ':')
                && is_string($assessment['subject_id'] ?? null) && $assessment['subject_id'] === $subjectPrefix) {
                return $assessment;
            }
        }
        throw new RuntimeException('Missing ' . $cve . ' assessment for ' . $subjectPrefix . '.');
    };
    $exposureFor = static function (string $cve, string $targetId) use ($facts): array {
        $value = $facts['advisory.' . $cve . '.' . $targetId . '.configuration_exposure'] ?? null;
        if (!is_array($value) || !is_array($value['independent_of'] ?? null)) {
            throw new RuntimeException('Missing ' . $cve . ' configuration_exposure fact for ' . $targetId . '.');
        }
        /** @var array<string, mixed> $value */
        return $value;
    };

    $assessment = $assessmentFor('CVE-2026-115560', $subjectPrefix);
    if (($assessment['patch_status'] ?? null) === 'potentially_affected') {
        $expectedVerdict = 'potentially_affected';
    }
    // A patched runtime always asks for a check of the session settings; the exposure below tells
    // whether the configuration itself is the reason.
    if (($assessment['patch_status'] ?? null) === 'verified_fixed') {
        $expectedVerdict = 'needs_investigation';
    }
    if (($assessment['verdict'] ?? null) !== $expectedVerdict) {
        throw new RuntimeException(sprintf('CVE-2026-115560 verdict for %s: expected %s, got %s.', $argv[2], $expectedVerdict, json_encode($assessment['verdict'] ?? null)));
    }
    if ($rationaleNeedle !== null
        && (!is_string($assessment['rationale'] ?? null) || !str_contains($assessment['rationale'], $rationaleNeedle))) {
        throw new RuntimeException('CVE-2026-115560 rationale does not explain the scenario: ' . $argv[2]);
    }
    foreach ([['CVE-2026-115560', $expected115560Exposure], ['CVE-2026-126714', $expected126714Exposure]] as [$cve, $expectedState]) {
        $state = exposureState($exposureFor($cve, $targetId));
        if ($state !== $expectedState) {
            throw new RuntimeException(sprintf('%s exposure for %s: expected %s, got %s.', $cve, $argv[2], $expectedState, $state));
        }
    }
    // CVE-2026-126714's verdict is patch-driven only: configuration never changes it.
    $assessment126714 = $assessmentFor('CVE-2026-126714', $subjectPrefix);
    if (($assessment126714['verdict'] ?? null) !== ($assessment126714['patch_status'] ?? false)) {
        throw new RuntimeException('CVE-2026-126714 verdict must stay patch-driven for ' . $argv[2] . '.');
    }
    // Mixed CLI/web settings: the CLI subject never inherits a web pool's configuration risk.
    foreach ($assessments as $candidate) {
        if (!is_string($candidate['subject_id'] ?? null) || !str_starts_with($candidate['subject_id'], 'cli-')) {
            continue;
        }
        $patchedSessionAdvisory = ($candidate['patch_status'] ?? null) === 'verified_fixed'
            && is_string($candidate['record_id'] ?? null) && str_starts_with($candidate['record_id'], 'assessment:CVE-2026-115560:');
        if ((($candidate['verdict'] ?? null) === 'needs_investigation' && !$patchedSessionAdvisory)
            || ($patchedSessionAdvisory && exposureState($exposureFor('CVE-2026-115560', $candidate['subject_id'])) !== 'unknown')) {
            throw new RuntimeException('A CLI subject inherited web configuration risk in ' . $argv[2] . '.');
        }
    }
    if ($redactedScheme !== null) {
        $sapi = $kind === 'fpm' ? 'fpm' : 'apache2';
        $savePath = $facts['configuration.' . $sapi . '.session.save_path'] ?? null;
        $observed = is_array($savePath) && is_array($savePath['observations'] ?? null) ? $savePath['observations'] : [];
        $redacted = array_filter(
            $observed,
            static fn(mixed $observation): bool => is_array($observation) && is_string($observation['value'] ?? null)
                && preg_match('/\Aredacted:' . preg_quote($redactedScheme, '/') . ':[0-9a-f]{16}\z/', $observation['value']) === 1,
        );
        if ($redacted === []) {
            throw new RuntimeException('The credential-bearing save_path was not kept as a redacted store identity in ' . $argv[2] . '.');
        }
    }

    if (isset($argv[3])) {
        // inventory -> report -> remediation: the raised finding becomes a human-gated
        // configuration investigation whose evidence ids all exist in the report.
        $plan = readJsonFile($argv[3]);
        $found = false;
        foreach (is_array($plan['actions'] ?? null) ? $plan['actions'] : [] as $action) {
            if (!is_array($action) || ($action['cve'] ?? null) !== 'CVE-2026-115560' || ($action['subject_id'] ?? null) !== $subjectPrefix) {
                continue;
            }
            // A configuration investigation, or an upgrade that carries the configuration finding
            // along because upgrading alone does not resolve it.
            $configurationAction = ($action['kind'] ?? null) === 'investigate_configuration'
                || (in_array($action['kind'] ?? null, ['upgrade_php_release', 'upgrade_package'], true)
                    && ($action['configuration_review_required'] ?? null) === true);
            if (!$configurationAction || ($action['requires_human_approval'] ?? null) !== true
                || !is_array($action['evidence_ids'] ?? null)
                || array_filter($action['evidence_ids'], static fn(mixed $id): bool => is_string($id) && str_starts_with($id, 'fact.configuration.')) === []) {
                throw new RuntimeException(sprintf(
                    'The remediation action is not a human-gated configuration review citing configuration evidence (kind %s, configuration_review_required %s, %d evidence ids).',
                    json_encode($action['kind'] ?? null),
                    json_encode($action['configuration_review_required'] ?? null),
                    is_array($action['evidence_ids'] ?? null) ? count($action['evidence_ids']) : 0,
                ));
            }
            foreach ($action['evidence_ids'] as $evidenceId) {
                if (!is_string($evidenceId) || !isset($factIds[$evidenceId])) {
                    throw new RuntimeException('Remediation evidence id is not present in the report: ' . json_encode($evidenceId));
                }
            }
            $found = true;
        }
        if (!$found || ($plan['automatic_apply'] ?? null) !== false) {
            throw new RuntimeException('Expected a non-automatic remediation action for the audited worker.');
        }
    }

    echo $argv[2], ' (', $kind, '): session-store verdicts, exposure facts, redaction and compromise uncertainty verified',
    isset($argv[3]) ? '; remediation plan cross-checked' : '', ".\n";
} catch (Throwable $error) {
    fwrite(STDERR, 'Disposable session check failed: ' . $error->getMessage() . "\n");
    exit(1);
}
