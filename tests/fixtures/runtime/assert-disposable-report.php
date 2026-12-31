<?php

declare(strict_types=1);

require __DIR__ . '/upstream-verdicts.php';

try {
    if (!isset($argv[1], $argv[2]) || !in_array($argv[2], ['fpm', 'apache'], true)) {
        throw new RuntimeException('Expected a disposable report path and runtime kind.');
    }
    // The inventory ends its bounded JSON body with one line feed, which does not count.
    $json = file_get_contents($argv[1], false, null, 0, 4_194_306);
    if (!is_string($json) || strlen($json) - (int) str_ends_with($json, "\n") > 4_194_304) {
        throw new RuntimeException('Disposable report is unreadable or oversized.');
    }
    $report = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
    if (!is_array($report) || ($report['report_schema_version'] ?? null) !== '1.0'
        || !is_array($report['summary'] ?? null) || !is_array($report['records'] ?? null)
        || ($report['summary']['container'] ?? null) !== true
        || !is_int($report['summary']['web_worker_count'] ?? null)
        || $report['summary']['web_worker_count'] < 1
        || ($report['summary']['compromise_evidence'] ?? null) !== 'unknown') {
        throw new RuntimeException('Expected a bounded container report with real web workers and separate compromise uncertainty.');
    }
    $expectedVersionPrefix = isset($argv[3]) && $argv[3] !== '' ? $argv[3] : null;
    // "files": the container refuses the command sandbox, so the audit must have read only files.
    $readFromFiles = ($argv[4] ?? '') === 'files';
    $noCommandRan = false;
    $facts = [];
    $factValuesById = [];
    $assessments = [];
    foreach ($report['records'] as $record) {
        if (!is_array($record)) {
            throw new RuntimeException('Invalid disposable record.');
        }
        if (($record['record_type'] ?? null) === 'observation' && is_array($record['facts'] ?? null)) {
            foreach ($record['facts'] as $fact) {
                if (is_array($fact) && is_string($fact['key'] ?? null)) {
                    $facts[$fact['key']] = $fact['value'] ?? null;
                    if (is_string($fact['fact_id'] ?? null)) {
                        $factValuesById[$fact['fact_id']] = $fact['value'] ?? null;
                    }
                }
            }
        }
        if (($record['record_type'] ?? null) === 'coverage' && is_array($record['entries'] ?? null)) {
            $noCommandRan = $noCommandRan || in_array('runtime.command_isolation', array_column($record['entries'], 'check_id'), true);
        }
        if (($record['record_type'] ?? null) === 'assessment') {
            if (!is_array($record['compromise_evidence'] ?? null)
                || ($record['compromise_evidence']['status'] ?? null) !== 'unknown') {
                throw new RuntimeException('Compromise evidence must stay unknown, independent of patch status.');
            }
            $assessments[] = $record;
        }
    }
    if ($noCommandRan !== $readFromFiles) {
        throw new RuntimeException($readFromFiles ? 'Expected a container that refuses the command sandbox.' : 'Expected the audit to run its commands.');
    }
    $workerSeen = false;
    $fpmWorkerVersionMatches = $expectedVersionPrefix === null || $argv[2] !== 'fpm';
    $cliVersionMatches = $expectedVersionPrefix === null;
    $cliSeen = false;
    $moduleSeen = false;
    foreach ($facts as $key => $value) {
        if (preg_match('/^worker\.([0-9]+)\.kind$/D', $key, $matches) === 1 && $value === $argv[2]) {
            $workerSeen = true;
            $fromFile = ($facts['worker.' . $matches[1] . '.version_origin'] ?? null) === 'read_from_file';
            if ($fromFile !== ($readFromFiles && is_string($facts['worker.' . $matches[1] . '.version'] ?? null))) {
                throw new RuntimeException('The origin of a worker version is wrong.');
            }
            if ($expectedVersionPrefix !== null && $argv[2] === 'fpm') {
                // FPM's own binary is invoked directly, so the collector records a full
                // dotted version (e.g. "8.2.35") in worker.N.version.
                $version = $facts['worker.' . $matches[1] . '.version'] ?? null;
                $fpmWorkerVersionMatches = $fpmWorkerVersionMatches
                    || (is_string($version) && str_starts_with($version, $expectedVersionPrefix));
            }
        }
        if (preg_match('/^runtime\.cli\.[0-9]+\.version$/D', $key) === 1 && is_string($value)) {
            $cliSeen = true;
            $prefix = substr($key, 0, -strlen('version'));
            if ((($facts[$prefix . 'version_origin'] ?? null) === 'read_from_file') !== $readFromFiles) {
                throw new RuntimeException('The origin of the version of the real PHP CLI ' . $value . ' is wrong.');
            }
            $extensions = $facts[$prefix . 'extensions'] ?? null;
            if (!$readFromFiles && (!is_array($extensions) || $extensions === [])) {
                throw new RuntimeException('Expected the extension list of the real PHP CLI ' . $value . '.');
            }
            if ($expectedVersionPrefix !== null) {
                // A live Apache process cannot be asked its own PHP version the way FPM's binary
                // can (worker.N.version is intentionally left null for apache workers), and recent
                // official PHP images load an unversioned libphp.so with no version in the path at
                // all. Each container image has exactly one PHP installed, so the isolated CLI
                // probe's own dotted version is reliable evidence of which image actually ran,
                // for both kinds -- it's the primary check for apache, and corroborates the FPM
                // worker.N.version check above for fpm.
                $cliVersionMatches = $cliVersionMatches || str_starts_with($value, $expectedVersionPrefix);
            }
        }
        $moduleSeen = $moduleSeen || (str_ends_with($key, '.apache_php_modules') && is_array($value) && $value !== []);
    }
    if (!$workerSeen || !$cliSeen || ($argv[2] === 'apache' && !$moduleSeen) || $assessments === []) {
        throw new RuntimeException('Real worker, isolated CLI probe, or Apache module evidence is missing.');
    }
    if (($facts['runtime.discovery.cli_probe_incomplete'] ?? null) !== false) {
        throw new RuntimeException('Expected usable data from every PHP CLI probe of this official image.');
    }
    if (!$fpmWorkerVersionMatches || !$cliVersionMatches) {
        throw new RuntimeException(sprintf(
            'Expected the audited %s container to report version evidence for %s; the inventory recorded something else. '
            . 'A passing disposable check must prove the pinned image version was actually audited, not merely that some worker ran.',
            $argv[2],
            $expectedVersionPrefix,
        ));
    }
    // Source-built images: every patch verdict rests on the upstream release, and the runtime's
    // own version is compared with the catalogued upstream fix instead of staying unknown.
    $verdictCounts = assertUpstreamReleaseVerdicts($facts, $factValuesById, $assessments);
    if ($verdictCounts['upstream'] === 0) {
        throw new RuntimeException('Expected upstream-release patch verdicts for this source-built image, but every assessment stayed unknown.');
    }
    if ($argv[2] === 'fpm') {
        $setting = $facts['configuration.fpm.session.serialize_handler'] ?? null;
        $poolSeen = is_array($setting) && is_array($setting['files'] ?? null)
            && in_array('/usr/local/etc/php-fpm.d/zz-pra-fixture.conf', $setting['files'], true);
        // One advisory of each 2026 release round from November on, with a fix listed for every branch
        // audited here: without its catalog entry the verdict would silently fall back to unknown.
        foreach (['CVE-2026-129496', 'CVE-2026-150739'] as $cve) {
            $decided = array_filter($assessments, static fn(array $assessment): bool => is_string($assessment['record_id'] ?? null)
                && str_starts_with($assessment['record_id'], 'assessment:' . $cve . ':')
                && is_string($assessment['subject_id'] ?? null) && str_starts_with($assessment['subject_id'], 'worker-')
                && in_array($assessment['patch_status'] ?? null, ['verified_fixed', 'potentially_affected'], true));
            if ($decided === []) {
                throw new RuntimeException('Expected a patch verdict for an FPM worker on ' . $cve . '.');
            }
        }
        $investigationSeen = false;
        foreach ($assessments as $assessment) {
            if (!is_string($assessment['record_id'] ?? null) || !str_contains($assessment['record_id'], 'CVE-2026-115560')
                || !is_string($assessment['subject_id'] ?? null) || !str_starts_with($assessment['subject_id'], 'worker-')) {
                continue;
            }
            // The configuration finding is its own axis: it is reported as the verdict only while
            // the patch axis is unknown or fixed; an unpatched runtime keeps potentially_affected.
            $exposure = $facts['advisory.CVE-2026-115560.' . $assessment['subject_id'] . '.configuration_exposure'] ?? null;
            $patchStatus = $assessment['patch_status'] ?? null;
            $expectedVerdict = $patchStatus === 'potentially_affected' ? 'potentially_affected' : 'needs_investigation';
            $investigationSeen = $investigationSeen || (is_array($exposure)
                && ($exposure['state'] ?? null) === 'needs_investigation'
                && ($assessment['verdict'] ?? null) === $expectedVerdict);
        }
        if (!$poolSeen || !$investigationSeen) {
            throw new RuntimeException('Official FPM pool override was omitted or its operational risk was conflated with patch status.');
        }
    }
    echo $argv[2], ' (audited-runtime-version ', $expectedVersionPrefix ?? 'unpinned', '*): ',
    'real worker/CLI evidence verified; ', (string) $verdictCounts['upstream'], ' upstream-release verdicts, ',
    (string) $verdictCounts['not_affected'], ' not affected, ', (string) $verdictCounts['unknown'], ' unknown; ', (string) $report['summary']['web_worker_count'], " workers.\n";
} catch (Throwable $error) {
    fwrite(STDERR, 'Disposable runtime check failed: ' . $error->getMessage() . "\n");
    exit(1);
}
