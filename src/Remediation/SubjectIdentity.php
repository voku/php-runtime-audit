<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Remediation;

use voku\PhpRuntimeAudit\Advisories\AdvisoryEvaluator;

/**
 * Resolves an assessment's subject_id back to a human-readable label and the specific fact_ids
 * that identify it, purely from the report's own observation facts. This never trusts the
 * subject_id's shape to imply anything by itself; every label is only built from fact values
 * that are actually present, and a subject that cannot be correlated stays explicitly unknown
 * rather than guessed.
 *
 * @phpstan-type ReportFact array{fact_id: string, key: string, value: mixed, source_id: string}
 */
final readonly class SubjectIdentity
{
    private function __construct(
        public string $kind,
        public string $label,
        /** @var list<string> */
        public array $evidenceIds,
        /** The PHP or package version the report states for this subject, unchecked. */
        public ?string $version = null,
        /** @var list<string>|null the kinds of PHP it is or contains (cli, fpm, apache, cgi), null if the report does not tell */
        public ?array $sapis = null,
    ) {}

    /** @phpstan-param array<string, ReportFact> $byKey */
    public static function resolveIndexed(array $byKey, string $subjectId): self
    {
        if ($subjectId === AdvisoryEvaluator::UNIDENTIFIED_SUBJECT_ID) {
            return new self('unknown', 'No runtime subject was identified on this host.', []);
        }

        if (str_starts_with($subjectId, 'cli-')) {
            return self::resolveById($byKey, $subjectId, 'runtime.cli.', 'cli', static fn(string $p, array $f): string => sprintf(
                'CLI binary %s (PHP %s%s)',
                self::value($f, $p . '.binary_path'),
                self::value($f, $p . '.version'),
                self::origin($f, $p),
            ), ['.version', '.binary_path'], ['cli']);
        }

        if (str_starts_with($subjectId, 'fpm-executable-')) {
            return self::resolveById($byKey, $subjectId, 'runtime.fpm_executable.', 'fpm-executable', static fn(string $p, array $f): string => sprintf(
                'PHP-FPM executable %s (PHP %s%s)',
                self::value($f, $p . '.binary_path'),
                self::value($f, $p . '.version'),
                self::origin($f, $p),
            ), ['.binary_path', '.version'], ['fpm']);
        }

        if (str_starts_with($subjectId, 'package-')) {
            return self::resolvePackage($byKey, $subjectId);
        }

        if (str_starts_with($subjectId, 'apache-')) {
            return self::resolveApacheModule($byKey, $subjectId);
        }

        if (str_starts_with($subjectId, 'worker-')) {
            return self::resolveById($byKey, $subjectId, 'worker.', 'worker', static fn(string $p, array $f): string => sprintf(
                '%s worker (pid evidence; version %s%s)',
                strtoupper(self::value($f, $p . '.kind')),
                self::value($f, $p . '.version'),
                self::origin($f, $p),
            ), ['.kind', '.version', '.executable_path']);
        }

        return new self('unknown', 'Unrecognized runtime subject.', []);
    }

    /**
     * @phpstan-param array<string, ReportFact> $byKey
     * @phpstan-param callable(string, array<string, ReportFact>): string $label
     * @param list<string> $evidenceSuffixes
     * @param list<string>|null $sapis null to read it from the kind of the worker
     */
    private static function resolveById(array $byKey, string $subjectId, string $prefix, string $kind, callable $label, array $evidenceSuffixes, ?array $sapis = null): self
    {
        foreach ($byKey as $key => $fact) {
            $key = (string) $key; // PHP turns a numeric array key into an integer.
            if (!str_starts_with($key, $prefix) || !str_ends_with($key, '.id') || ($fact['value'] ?? null) !== $subjectId) {
                continue;
            }
            $itemPrefix = substr($key, 0, -strlen('.id'));
            $evidenceIds = [];
            foreach ($evidenceSuffixes as $suffix) {
                $sibling = $byKey[$itemPrefix . $suffix] ?? null;
                if ($sibling !== null) {
                    $evidenceIds[] = $sibling['fact_id'];
                }
            }

            $version = $byKey[$itemPrefix . '.version']['value'] ?? null;
            if ($sapis === null && ($byKey[$itemPrefix . '.kind']['value'] ?? null) === 'fpm') {
                $sapis = ['fpm'];
            }

            return new self($kind, SafeText::plain($label($itemPrefix, $byKey)), $evidenceIds, is_string($version) ? $version : null, $sapis);
        }

        return new self('unknown', 'No matching runtime fact was found for this subject.', []);
    }

    /** @phpstan-param array<string, ReportFact> $byKey */
    private static function resolvePackage(array $byKey, string $subjectId): self
    {
        for ($index = 0; $index < 512; ++$index) {
            $nameFact = $byKey['package.' . $index . '.name'] ?? null;
            $versionFact = $byKey['package.' . $index . '.version'] ?? null;
            if (!is_array($nameFact) || !is_array($versionFact)
                || !is_string($nameFact['value'] ?? null) || !is_string($versionFact['value'] ?? null)) {
                continue;
            }
            $architectureFact = $byKey['package.' . $index . '.architecture'] ?? null;
            $architecture = is_array($architectureFact) && is_string($architectureFact['value'] ?? null)
                ? $architectureFact['value']
                : null;
            $identity = $nameFact['value'] . "\0" . $versionFact['value']
                . ($architecture !== null ? "\0" . $architecture : '');
            $candidateId = 'package-' . substr(hash('sha256', $identity), 0, 20);
            if ($candidateId !== $subjectId) {
                continue;
            }

            $evidenceIds = [$nameFact['fact_id'], $versionFact['fact_id']];
            if (is_array($architectureFact)) {
                $evidenceIds[] = $architectureFact['fact_id'];
            }

            return new self(
                'package',
                SafeText::plain(sprintf(
                    'Installed package %s %s%s',
                    $nameFact['value'],
                    $versionFact['value'],
                    $architecture !== null ? ' (' . $architecture . ')' : '',
                )),
                $evidenceIds,
                $versionFact['value'],
                self::packageSapis($nameFact['value'], $byKey['packages.manager']['value'] ?? null),
            );
        }

        return new self('unknown', 'No matching installed package was found for this subject.', []);
    }

    /** @phpstan-param array<string, ReportFact> $byKey */
    private static function resolveApacheModule(array $byKey, string $subjectId): self
    {
        if (preg_match('/\Aapache-([0-9]+-(?:[0-9]+|unknown))-([0-9]+)\z/D', $subjectId, $matches) !== 1) {
            return new self('unknown', 'Unrecognized Apache module subject.', []);
        }
        $workerId = 'worker-' . $matches[1];
        $moduleIndex = ((int) $matches[2]) - 1;
        foreach ($byKey as $key => $fact) {
            $key = (string) $key;
            if (!str_starts_with($key, 'worker.') || !str_ends_with($key, '.id') || ($fact['value'] ?? null) !== $workerId) {
                continue;
            }
            $itemPrefix = substr($key, 0, -strlen('.id'));
            $modulesFact = $byKey[$itemPrefix . '.apache_php_modules'] ?? null;
            $modules = $modulesFact !== null && is_array($modulesFact['value']) ? $modulesFact['value'] : [];
            $modulePath = is_string($modules[$moduleIndex] ?? null) ? $modules[$moduleIndex] : null;
            $evidenceIds = $modulesFact !== null ? [$modulesFact['fact_id']] : [];

            return new self(
                'apache-module',
                SafeText::plain($modulePath !== null
                    ? sprintf('Apache PHP module %s', $modulePath)
                    : 'An Apache worker\'s loaded PHP module (path not recorded).'),
                $evidenceIds,
                sapis: ['apache'],
            );
        }

        return new self('unknown', 'No matching Apache worker was found for this subject.', []);
    }

    /**
     * The kinds of PHP that a package contains, read from its name. Red Hat and Remi put php-cgi into
     * the package of the command line; Debian and Ubuntu have a package of its own for it. A name such
     * as php84 is the command line only on Alpine; elsewhere such a package can have the Apache module.
     *
     * @return list<string>|null
     */
    private static function packageSapis(string $name, mixed $manager): ?array
    {
        return match (true) {
            str_starts_with($name, 'libapache2-mod-php') => ['apache'],
            preg_match('/\Aphp[0-9.]*-(?:php-)?fpm\z/', $name) === 1 => ['fpm'],
            preg_match('/\Aphp[0-9.]*-(?:php-)?cgi\z/', $name) === 1 => ['cgi'],
            preg_match('/\Aphp[0-9.]*-(?:php-)?cli\z/', $name) === 1 => $manager === 'dpkg' ? ['cli'] : ['cli', 'cgi'],
            $manager === 'apk' && preg_match('/\Aphp[0-9]{2,3}\z/', $name) === 1 => ['cli'],
            default => null,
        };
    }

    /** @phpstan-param array<string, ReportFact> $facts */
    private static function origin(array $facts, string $prefix): string
    {
        return ($facts[$prefix . '.version_origin']['value'] ?? null) === 'read_from_file' ? ', read from the file' : '';
    }

    /** @phpstan-param array<string, ReportFact> $facts */
    private static function value(array $facts, string $key): string
    {
        $value = $facts[$key]['value'] ?? null;

        return is_string($value) ? $value : 'unknown';
    }
}
