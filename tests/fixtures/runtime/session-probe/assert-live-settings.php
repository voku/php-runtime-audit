<?php

declare(strict_types=1);

/*
 * Validates the audit's configuration evidence against the values that PHP really uses, for a
 * disposable scenario whose CLI and FPM settings differ or conflict (issue #38).
 *
 * Usage: php assert-live-settings.php <report.json> <scenario> <cli.json> <fpm.json>
 *
 * The live values come from the CLI binary and from a real request to the FPM pool. A setting the
 * audit calls observed must have the live value, and a setting it calls conflicting must list the
 * live value among its observations. The CLI must never carry an observation from an FPM pool.
 */

/** scenario => [runtime => [setting => expected state and live value]] */
const EXPECTED_SETTINGS = [
    'fpm-cli-settings-differ' => [
        'cli' => ['upload_progress' => ['observed', '0'], 'serializer' => ['observed', 'php']],
        'fpm' => ['upload_progress' => ['conflict', '1'], 'serializer' => ['conflict', 'php_serialize']],
    ],
    'fpm-admin-and-plain-directives' => [
        'cli' => ['upload_progress' => ['unknown', '1'], 'serializer' => ['unknown', 'php']],
        'fpm' => ['upload_progress' => ['conflict', '1'], 'serializer' => ['observed', 'php']],
    ],
    'fpm-own-ini-risky' => [
        'cli' => ['upload_progress' => ['observed', '0'], 'serializer' => ['observed', 'php']],
        'fpm' => ['upload_progress' => ['observed', '1'], 'serializer' => ['observed', 'php_serialize']],
    ],
    'fpm-own-ini-harmless' => [
        'cli' => ['upload_progress' => ['observed', '1'], 'serializer' => ['observed', 'php_serialize']],
        'fpm' => ['upload_progress' => ['observed', '0'], 'serializer' => ['observed', 'php']],
    ],
];
const DIRECTIVES = ['upload_progress' => 'session.upload_progress.enabled', 'serializer' => 'session.serialize_handler'];

/** @return array<mixed> */
function readLiveJson(string $path): array
{
    // The inventory ends its bounded JSON body with one line feed, which does not count.
    $json = file_get_contents($path, false, null, 0, 1_048_578);
    if (!is_string($json) || strlen($json) - (int) str_ends_with($json, "\n") > 1_048_576) {
        throw new RuntimeException('Unreadable or oversized JSON: ' . $path);
    }
    $data = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
    if (!is_array($data)) {
        throw new RuntimeException('Expected a JSON object: ' . $path);
    }

    return $data;
}

try {
    if (!isset($argv[1], $argv[2], $argv[3], $argv[4]) || !array_key_exists($argv[2], EXPECTED_SETTINGS)) {
        throw new RuntimeException('Expected a report path, a known scenario and two paths with live settings.');
    }
    $report = readLiveJson($argv[1]);
    $live = ['cli' => readLiveJson($argv[3]), 'fpm' => readLiveJson($argv[4])];
    $facts = [];
    foreach (is_array($report['records'] ?? null) ? $report['records'] : [] as $record) {
        foreach (is_array($record) && is_array($record['facts'] ?? null) ? $record['facts'] : [] as $fact) {
            if (is_array($fact) && is_string($fact['key'] ?? null)) {
                $facts[$fact['key']] = $fact['value'] ?? null;
            }
        }
    }
    foreach (EXPECTED_SETTINGS[$argv[2]] as $runtime => $settings) {
        foreach ($settings as $name => [$expectedState, $expectedLive]) {
            $label = $runtime . ' ' . DIRECTIVES[$name];
            $liveValue = $live[$runtime][$name] ?? null;
            if ($liveValue !== $expectedLive) {
                throw new RuntimeException(sprintf('PHP itself uses %s for %s, expected %s.', json_encode($liveValue), $label, $expectedLive));
            }
            $setting = $facts['configuration.' . $runtime . '.' . DIRECTIVES[$name]] ?? null;
            if (!is_array($setting) || ($setting['state'] ?? null) !== $expectedState || !is_array($setting['observations'] ?? null)) {
                throw new RuntimeException(sprintf('Expected state %s for %s, got %s.', $expectedState, $label, json_encode($setting)));
            }
            if ($expectedState === 'observed' && ($setting['value'] ?? null) !== $liveValue) {
                throw new RuntimeException(sprintf('The audit reports %s for %s, but PHP uses %s.', json_encode($setting['value'] ?? null), $label, $liveValue));
            }
            if ($expectedState === 'conflict' && !in_array($liveValue, array_column($setting['observations'], 'value'), true)) {
                throw new RuntimeException('The live value is missing from the conflicting observations for ' . $label . '.');
            }
            foreach ($setting['observations'] as $observation) {
                $context = is_array($observation) ? ($observation['context'] ?? null) : null;
                if ($runtime === 'cli' && $context !== 'global') {
                    throw new RuntimeException('The CLI took over a setting from ' . json_encode($context) . ' for ' . $label . '.');
                }
            }
        }
    }

    echo $argv[2], ": audit evidence agrees with the settings that the CLI and the FPM pool really use.\n";
} catch (Throwable $error) {
    fwrite(STDERR, 'Live settings check failed: ' . $error->getMessage() . "\n");
    exit(1);
}
