<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Remediation;

use InvalidArgumentException;
use voku\PhpRuntimeAudit\RuntimeInventory\DiscoveredPhpCommand;
use voku\PhpRuntimeAudit\RuntimeInventory\ProcessCommand;
use voku\PhpRuntimeAudit\RuntimeInventory\ProcessCommandSpec;

/**
 * Names each PHP binary the audit found but whose version it could not read, with the cause.
 *
 * The facts come from an untrusted report. A path is only ever taken from the fixed command list,
 * or from a discovered path that passes the collector's allowlist and hashes to its command id;
 * every other word is fixed text, so an edited report cannot put its own text into a warning.
 *
 * @phpstan-import-type ReportFact from RemediationPlanBuilder
 */
final class PhpProbeWarnings
{
    /** REPORT.md cuts a warning at this length; the check command at its end must stay visible. */
    private const MAX_WARNING_LENGTH = 256;
    private const MAX_NAMED_BINARIES = 5;

    /**
     * @param array<string, ReportFact> $factsByKey a numeric key arrives as int, so read the fact's own key
     *
     * @return list<string>
     */
    public static function fromFacts(array $factsByKey): array
    {
        $warnings = [];
        foreach ($factsByKey as $fact) {
            // A report built in this process holds objects; one decoded from JSON holds arrays.
            $result = $fact['value'] instanceof \stdClass ? (array) $fact['value'] : $fact['value'];
            if (!is_array($result) || preg_match('/\Acommand\.(.+)\.result\z/', $fact['key'], $matches) !== 1) {
                continue;
            }
            $command = self::phpCommand($matches[1], $factsByKey);
            if ($command === null) {
                continue;
            }
            $cause = self::cause($command, $result, $factsByKey);
            if ($cause !== null) {
                $warnings[] = self::warning($command, $cause);
            }
        }

        $unnamed = count($warnings) - self::MAX_NAMED_BINARIES;
        if ($unnamed <= 0) {
            return $warnings;
        }

        return [
            ...array_slice($warnings, 0, self::MAX_NAMED_BINARIES),
            sprintf('The version of %d more PHP %s could not be read; see the command.*.result facts in the audit JSON.', $unnamed, $unnamed === 1 ? 'binary' : 'binaries'),
        ];
    }

    /** @param array<string, ReportFact> $factsByKey */
    private static function phpCommand(string $id, array $factsByKey): ?ProcessCommandSpec
    {
        $command = ProcessCommand::tryFrom($id);
        if ($command !== null) {
            return $command->isPhpCli() || $command->isFpm() ? $command : null;
        }
        $path = $factsByKey['command.' . $id . '.path']['value'] ?? null;
        if (!is_string($path)) {
            return null;
        }
        try {
            $command = DiscoveredPhpCommand::fromPath($path, str_starts_with($id, 'discovered-fpm-') ? 'fpm' : 'cli');
        } catch (InvalidArgumentException) {
            return null;
        }

        return $command->id() === $id ? $command : null;
    }

    /**
     * @param array<mixed> $result
     * @param array<string, ReportFact> $factsByKey
     */
    private static function cause(ProcessCommandSpec $command, array $result, array $factsByKey): ?string
    {
        $succeeded = $result['succeeded'] ?? null;
        if ($succeeded === true) {
            return self::versionWasUnreadable($command, $factsByKey) ? 'it gave no usable version data when the audit ran it' : null;
        }
        if ($succeeded !== false) {
            return null;
        }
        // A withheld command never ran; the runtime.command_isolation warning already says why.
        if (($result['error_category'] ?? null) === 'network_isolation_unavailable') {
            return self::recordedVersion($command, $factsByKey) === null ? 'the audit did not run it and could not find out its version' : null;
        }
        $exitCode = $result['exit_code'] ?? null;

        // Inside the command sandbox every failure shares one error_category, so read the plain fields.
        return match (true) {
            ($result['timed_out'] ?? null) === true => 'running it for the audit timed out, so its version could not be read',
            ($result['truncated'] ?? null) === true => 'it printed too much output when the audit ran it, so its version could not be read',
            is_int($exitCode) && $exitCode !== 0 => sprintf('running it for the audit failed with exit code %d, so its version could not be read', $exitCode),
            // The runner records no exit code when the start failed and when a signal, such as a segfault, ended PHP.
            $exitCode === null => 'the audit could not start it or it crashed, so its version could not be read',
            default => 'running it for the audit failed, so its version could not be read',
        };
    }

    /** @param array<string, ReportFact> $factsByKey */
    private static function versionWasUnreadable(ProcessCommandSpec $command, array $factsByKey): bool
    {
        $kind = $command->isFpm() ? 'fpm' : 'cli';
        if (($factsByKey['runtime.discovery.' . $kind . '_probe_incomplete']['value'] ?? null) !== true) {
            return false;
        }

        return self::recordedVersion($command, $factsByKey) === null;
    }

    /**
     * The collector records a CLI runtime only once its version was read.
     *
     * @param array<string, ReportFact> $factsByKey
     */
    private static function recordedVersion(ProcessCommandSpec $command, array $factsByKey): mixed
    {
        $pattern = $command->isFpm() ? '/\Aruntime\.fpm_executable\.\d+\.binary_path\z/' : '/\Aruntime\.cli\.\d+\.binary_path\z/';
        foreach ($factsByKey as $fact) {
            if ($fact['value'] === $command->executablePath() && preg_match($pattern, $fact['key']) === 1) {
                return $factsByKey[substr($fact['key'], 0, -strlen('binary_path')) . 'version']['value'] ?? null;
            }
        }

        return null;
    }

    private static function warning(ProcessCommandSpec $command, string $cause): string
    {
        $path = $command->executablePath();
        $warning = sprintf('PHP was found at %1$s, but %2$s. Check it with: %1$s -v', $path, $cause);
        if (strlen($warning) <= self::MAX_WARNING_LENGTH) {
            return $warning;
        }

        return sprintf('PHP was found, but %s. Its path is too long to show here: see command.%s.path in the audit JSON.', $cause, $command->id());
    }
}
