<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests\Advisories;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpRuntimeAudit\Advisories\AdvisoryCatalog;
use voku\PhpRuntimeAudit\Advisories\AdvisoryEvaluator;
use voku\PhpRuntimeAudit\Advisories\RuntimeAuditReportBuilder;
use voku\PhpRuntimeAudit\Evidence\EvidenceValidator;
use voku\PhpRuntimeAudit\Remediation\RemediationPlanBuilder;
use voku\PhpRuntimeAudit\RuntimeInventory\DiscoveredPhpCommand;
use voku\PhpRuntimeAudit\RuntimeInventory\FixtureProcessRunner;
use voku\PhpRuntimeAudit\RuntimeInventory\RuntimeInventoryCollector;

/**
 * @phpstan-import-type RuntimeInventory from RuntimeInventoryCollector
 * @phpstan-import-type AdvisoryEvaluation from AdvisoryEvaluator
 * @phpstan-import-type AdvisoryAssessment from AdvisoryEvaluator
 * @phpstan-import-type RuntimeAuditReport from RuntimeAuditReportBuilder
 */
final class AdvisoryEvaluatorTest extends TestCase
{
    public function test_installed_debian_fixed_build_without_worker_integrity_stays_unknown(): void
    {
        [$inventory, $evaluation] = $this->evaluate('debian-fpm');
        $assessment = $this->assessmentMap($evaluation);

        self::assertSame('unknown', $assessment['CVE-2026-109618']['patch_status']);
        self::assertSame('unknown', $assessment['CVE-2026-109619']['patch_status']);
        self::assertSame('unknown', $assessment['CVE-2026-115560']['patch_status']);
        self::assertSame('unknown', $assessment['CVE-2026-115560']['verdict']);
        self::assertSame('unknown', $assessment['CVE-2026-109618']['compromise_evidence']['status']);
        // The 2026-12-17 advisories have a bookworm rule (8.2.37-1~deb12u1), but this worker's executable
        // is not proven to come from its package, so it stays unknown; the 8.2.35 package subjects, which
        // need no worker proof, are ordered below that rule.
        foreach (AdvisoryCatalog::load()->advisories as $advisory) {
            if ($advisory['revision'] === '2026-12-17') {
                self::assertSame('unknown', $assessment[$advisory['cve']]['patch_status'], $advisory['cve']);
                $packageAssessments = array_values(array_filter(
                    $evaluation['assessments'],
                    static fn(array $record): bool => str_starts_with($record['subject_id'], 'package-')
                        && str_starts_with($record['record_id'], 'assessment:' . $advisory['cve'] . ':'),
                ));
                self::assertCount(2, $packageAssessments, $advisory['cve']);
                foreach ($packageAssessments as $packageAssessment) {
                    self::assertSame('potentially_affected', $packageAssessment['patch_status'], $advisory['cve']);
                }
            }
        }

        /** @var RuntimeAuditReport $report */
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);
        // 5 runtime targets (including the inactive FPM executable) x 34 bundled advisories.
        self::assertSame(170, $report['summary']['assessment_count']);
        self::assertSame(5, $report['summary']['coverage_count']);
        self::assertSame('unknown', $report['summary']['compromise_evidence']);
        self::assertSame('coverage', $report['records'][1]['record_type']);
    }

    public function test_cli_coverage_uses_one_evidence_fact_per_runtime(): void
    {
        $root = sys_get_temp_dir() . '/pra-many-cli-runtimes-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/bin', 0777, true);
        $commands = [];
        for ($index = 0; $index < 103; ++$index) {
            $binaryPath = '/usr/bin/php7.' . $index;
            file_put_contents($root . $binaryPath, 'fixture PHP executable');
            $command = DiscoveredPhpCommand::fromPath($binaryPath, 'cli');
            $commands[$command->id()] = [
                'exit_code' => 0,
                'stdout' => json_encode([
                    'version' => '7.' . $index . '.0',
                    'sapi' => 'cli',
                    'extensions' => [],
                ], JSON_THROW_ON_ERROR),
            ];
        }
        file_put_contents($root . '/commands.json', json_encode(['commands' => $commands], JSON_THROW_ON_ERROR));

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-10-27T00:00:00Z',
                '/usr/bin',
            ))->collect();

            self::assertCount(103, $inventory['runtimes']);
            self::assertCount(103, $inventory['coverage'][0]['evidence_ids']);
            self::assertSame('attempted', $inventory['coverage'][0]['status']);

            [, $evaluation] = $this->evaluateInventory($inventory);
            /** @var RuntimeAuditReport $report */
            $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);
            self::assertGreaterThan(0, $report['summary']['assessment_count']);
            self::assertSame(618, $this->countReportFactsWithPrefix($report, 'runtime.cli.'));
        } finally {
            $this->removeDirectory($root);
        }
    }

    public function test_many_untrusted_path_candidates_keep_discovery_coverage_bounded(): void
    {
        $root = sys_get_temp_dir() . '/pra-many-path-candidates-' . bin2hex(random_bytes(6));
        $candidateDirectory = $root . '/opt/php/bin';
        mkdir($candidateDirectory, 0777, true);
        for ($index = 0; $index < 600; ++$index) {
            file_put_contents($candidateDirectory . '/php7.' . $index, 'untrusted fixture executable');
        }
        file_put_contents($root . '/commands.json', '{"commands":{}}');

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-10-27T00:00:00Z',
                '/opt/php/bin',
            ))->collect();
            $candidateFacts = array_values(array_filter(
                $inventory['facts'],
                static fn(array $fact): bool => str_starts_with($fact['key'], 'runtime.discovery.path_candidate.'),
            ));

            self::assertCount(600, $candidateFacts);
            self::assertCount(6, $inventory['coverage'][4]['evidence_ids']);
            self::assertSame('blocked', $inventory['coverage'][4]['status']);

            [, $evaluation] = $this->evaluateInventory($inventory);
            /** @var RuntimeAuditReport $report */
            $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);
            self::assertGreaterThan(0, $report['summary']['coverage_count']);
            self::assertSame(600, $this->countReportFactsWithPrefix($report, 'runtime.discovery.path_candidate.'));
        } finally {
            $this->removeDirectory($root);
        }
    }

    public function test_inactive_fpm_executable_receives_an_independent_assessment(): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        $executableId = $inventory['fpm_executables'][0]['id'];
        $inventory['workers'] = [];

        [, $evaluation] = $this->evaluateInventory($inventory);
        $assessmentsBySubject = [];
        foreach ($evaluation['assessments'] as $assessment) {
            $assessmentsBySubject[$assessment['subject_id']] = $assessment;
        }

        self::assertArrayHasKey($executableId, $assessmentsBySubject);
        self::assertSame($executableId, $assessmentsBySubject[$executableId]['subject_id']);
        self::assertSame('unknown', $assessmentsBySubject[$executableId]['patch_status']);
    }

    public function test_vendor_catalog_package_names_are_recognised_as_package_subjects(): void
    {
        $inventory = $this->collectInventory('rhel10-fpm');
        $packageSourceId = null;
        foreach ($inventory['facts'] as $fact) {
            if ($fact['key'] === 'package.0.version') {
                $packageSourceId = $fact['source_id'];
                break;
            }
        }
        self::assertIsString($packageSourceId);

        foreach ([
            ['name' => 'php-common', 'version' => '8.3.36-1.el10_2', 'architecture' => 'x86_64'],
            ['name' => 'php8.4', 'version' => '8.4.27-1.el10_2', 'architecture' => 'x86_64'],
            ['name' => 'php8.4-common', 'version' => '8.4.27-1.el10_2', 'architecture' => 'x86_64'],
        ] as $package) {
            $index = count($inventory['packages']);
            $inventory['packages'][] = $package;
            $inventory['facts'][] = [
                'fact_id' => 'fact.package.' . $index . '.version',
                'key' => 'package.' . $index . '.version',
                'value' => $package['version'],
                'source_id' => $packageSourceId,
            ];
            $inventory['facts'][] = [
                'fact_id' => 'fact.package.' . $index . '.architecture',
                'key' => 'package.' . $index . '.architecture',
                'value' => $package['architecture'],
                'source_id' => $packageSourceId,
            ];
        }

        // Pinned to 19 advisories so all subjects fit the assessment budget: this test covers
        // package-name recognition; budget omission is covered by the budget tests.
        [, $evaluation] = $this->evaluateInventory($inventory, self::syntheticCatalogWithAdvisoryCount(19));
        $assessmentsBySubject = [];
        foreach ($evaluation['assessments'] as $assessment) {
            $assessmentsBySubject[$assessment['subject_id']] = $assessment;
        }

        foreach ([
            ['name' => 'php', 'version' => '8.3.36-1.el10_2', 'architecture' => 'x86_64'],
            ['name' => 'php-common', 'version' => '8.3.36-1.el10_2', 'architecture' => 'x86_64'],
            ['name' => 'php8.4', 'version' => '8.4.27-1.el10_2', 'architecture' => 'x86_64'],
            ['name' => 'php8.4-common', 'version' => '8.4.27-1.el10_2', 'architecture' => 'x86_64'],
        ] as $package) {
            $subjectId = 'package-' . substr(hash(
                'sha256',
                $package['name'] . "\0" . $package['version'] . "\0" . $package['architecture'],
            ), 0, 20);
            self::assertArrayHasKey($subjectId, $assessmentsBySubject, $package['name'] . ' gets a package assessment subject.');
        }
    }

    /** @return iterable<string, array{string, string|null, bool}> */
    public static function sharedFilesPackageDistributions(): iterable
    {
        yield 'Debian, whose php-common holds only shared files' => ['debian-fpm', null, false];
        yield 'Ubuntu, packaged the Debian way' => ['debian-fpm', 'ubuntu', false];
        yield 'RHEL, whose php-common carries the runtime' => ['rhel10-fpm', null, true];
        yield 'a distribution no rule covers keeps every rule name' => ['debian-fpm', 'gentoo', true];
    }

    #[DataProvider('sharedFilesPackageDistributions')]
    public function test_a_vendor_rule_package_name_is_a_subject_only_on_that_vendors_distribution(string $fixture, ?string $distribution, bool $isSubject): void
    {
        $inventory = $this->collectInventory($fixture);
        $packageSourceId = null;
        foreach ($inventory['facts'] as $fact) {
            if ($fact['key'] === 'package.0.version') {
                $packageSourceId = $fact['source_id'];
                break;
            }
        }
        self::assertIsString($packageSourceId);
        if ($distribution !== null) {
            $inventory['distribution'] = $distribution;
        }
        $package = ['name' => 'php-common', 'version' => '2:93', 'architecture' => 'all'];
        $index = count($inventory['packages']);
        $inventory['packages'][] = $package;
        foreach (['version', 'architecture'] as $field) {
            $inventory['facts'][] = [
                'fact_id' => 'fact.package.' . $index . '.' . $field,
                'key' => 'package.' . $index . '.' . $field,
                'value' => $package[$field],
                'source_id' => $packageSourceId,
            ];
        }

        [, $evaluation] = $this->evaluateInventory($inventory, self::syntheticCatalogWithAdvisoryCount(19));
        $subjectId = 'package-' . substr(hash('sha256', "php-common\0" . '2:93' . "\0" . 'all'), 0, 20);

        self::assertSame($isSubject, in_array($subjectId, array_column($evaluation['assessments'], 'subject_id'), true));
    }

    /** @return iterable<string, array{string, string|null, string, string, string, bool}> */
    public static function dependencyMetapackages(): iterable
    {
        foreach (['php-cli', 'php-fpm', 'php-cgi', 'libapache2-mod-php'] as $name) {
            yield 'Debian ' . $name . ' only pulls in the versioned runtime' => ['debian-fpm', null, $name, '2:8.2+93', 'all', false];
        }
        yield 'Ubuntu php-cli, packaged the Debian way' => ['debian-fpm', 'ubuntu', 'php-cli', '2:8.3+93ubuntu2', 'all', false];
        yield 'the versioned Debian CLI package stays a subject' => ['debian-fpm', null, 'php8.2-cli', '8.2.37-1~deb12u1', 'amd64', true];
        yield 'the versioned Debian Apache module stays a subject' => ['debian-fpm', null, 'libapache2-mod-php8.2', '8.2.37-1~deb12u1', 'amd64', true];
        yield 'RHEL php-cli carries the runtime' => ['rhel10-fpm', null, 'php-cli', '8.3.36-1.el10_2', 'x86_64', true];
        yield 'a distribution no rule covers keeps php-cli' => ['debian-fpm', 'gentoo', 'php-cli', '8.2.37', 'amd64', true];
        yield 'a Debian derivative (ID_LIKE=debian) packages php-cli the Debian way' => ['debian-fpm', 'raspbian', 'php-cli', '2:8.2+93', 'all', false, 'debian'];
        yield 'an Ubuntu derivative (ID_LIKE="ubuntu debian") packages php-fpm the Debian way' => ['debian-fpm', 'linuxmint', 'php-fpm', '2:8.3+93ubuntu2', 'all', false, 'ubuntu debian'];
        yield 'a Debian derivative keeps its versioned CLI package as a subject' => ['debian-fpm', 'raspbian', 'php8.2-cli', '8.2.37-1~deb12u1', 'armhf', true, 'debian'];
        yield 'a RHEL derivative (ID_LIKE="rhel centos fedora") keeps php-cli' => ['debian-fpm', 'almalinux', 'php-cli', '8.3.36-1.el10_2', 'x86_64', true, 'rhel centos fedora'];
        yield 'an ID_LIKE that only contains "debian" as part of a word is not Debian' => ['debian-fpm', 'gentoo', 'php-cli', '8.2.37', 'amd64', true, 'notdebian'];
    }

    #[DataProvider('dependencyMetapackages')]
    public function test_debian_dependency_metapackages_are_not_runtime_subjects(string $fixture, ?string $distribution, string $name, string $version, string $architecture, bool $isSubject, ?string $idLike = null): void
    {
        $inventory = $this->collectInventory($fixture);
        if ($idLike !== null) {
            self::assertContains('os.id_like', array_column($inventory['facts'], 'key'), 'the collector always records os.id_like');
            $inventory['facts'] = array_map(
                static fn(array $fact): array => $fact['key'] === 'os.id_like' ? ['value' => $idLike] + $fact : $fact,
                $inventory['facts'],
            );
        }
        $packageSourceId = null;
        foreach ($inventory['facts'] as $fact) {
            if ($fact['key'] === 'package.0.version') {
                $packageSourceId = $fact['source_id'];
                break;
            }
        }
        self::assertIsString($packageSourceId);
        if ($distribution !== null) {
            $inventory['distribution'] = $distribution;
        }
        $package = ['name' => $name, 'version' => $version, 'architecture' => $architecture];
        $index = count($inventory['packages']);
        $inventory['packages'][] = $package;
        foreach (['version', 'architecture'] as $field) {
            $inventory['facts'][] = [
                'fact_id' => 'fact.package.' . $index . '.' . $field,
                'key' => 'package.' . $index . '.' . $field,
                'value' => $package[$field],
                'source_id' => $packageSourceId,
            ];
        }

        [, $evaluation] = $this->evaluateInventory($inventory, self::syntheticCatalogWithAdvisoryCount(19));
        $subjectId = 'package-' . substr(hash('sha256', $name . "\0" . $version . "\0" . $architecture), 0, 20);

        self::assertSame($isSubject, in_array($subjectId, array_column($evaluation['assessments'], 'subject_id'), true));
    }

    public function test_dpkg_multiarch_packages_keep_distinct_assessment_subjects(): void
    {
        $fixtureRoot = dirname(__DIR__) . '/fixtures/runtime/debian-fpm';
        $temporaryRoot = sys_get_temp_dir() . '/pra-dpkg-multiarch-' . bin2hex(random_bytes(8));
        $this->copyDirectory($fixtureRoot, $temporaryRoot);
        $commandsPath = $temporaryRoot . '/commands.json';
        $commandsJson = file_get_contents($commandsPath);
        self::assertIsString($commandsJson);
        $commands = json_decode($commandsJson, true, 32, JSON_THROW_ON_ERROR);
        if (!is_array($commands)
            || !is_array($commands['commands'] ?? null)
            || !is_array($commands['commands']['dpkg-packages'] ?? null)
            || !is_string($commands['commands']['dpkg-packages']['stdout'] ?? null)) {
            self::fail('Fixture package query data is malformed.');
        }
        $commands['commands']['dpkg-packages']['stdout']
            = "php8.2-cli\t8.2.35-1~deb12u1\tinstall ok installed\tamd64\n"
            . "php8.2-cli\t8.2.35-1~deb12u1\tinstall ok installed\ti386\n"
            . "php8.2-fpm\t8.2.35-1~deb12u1\tinstall ok installed\tamd64\n";
        file_put_contents($commandsPath, json_encode($commands, JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR) . "\n");
        $statusPath = $temporaryRoot . '/var/lib/dpkg/status';
        $status = file_get_contents($statusPath);
        self::assertIsString($status);
        file_put_contents(
            $statusPath,
            $status . "\nPackage: php8.2-cli\nStatus: install ok installed\nArchitecture: i386\nVersion: 8.2.35-1~deb12u1\n",
        );

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($temporaryRoot),
                $temporaryRoot,
                '2026-10-25T00:00:00Z',
            ))->collect();
            self::assertSame('attempted', $inventory['package_inventory_state']);
            self::assertSame('amd64', $inventory['packages'][0]['architecture'] ?? null);
            self::assertSame('i386', $inventory['packages'][1]['architecture'] ?? null);

            [, $evaluation] = $this->evaluateInventory($inventory);
            $subjectIds = array_values(array_unique(array_column($evaluation['assessments'], 'subject_id')));
            $amd64Id = 'package-' . substr(hash(
                'sha256',
                "php8.2-cli\0" . '8.2.35-1~deb12u1' . "\0" . 'amd64',
            ), 0, 20);
            $i386Id = 'package-' . substr(hash(
                'sha256',
                "php8.2-cli\0" . '8.2.35-1~deb12u1' . "\0" . 'i386',
            ), 0, 20);
            self::assertContains($amd64Id, $subjectIds);
            self::assertContains($i386Id, $subjectIds);
            self::assertNotSame($amd64Id, $i386Id);

            $amd64Assessment = $this->assessmentForSubject($evaluation, 'CVE-2026-109618', $amd64Id);
            self::assertIsArray($amd64Assessment);
            self::assertContains('fact.package.0.name', $amd64Assessment['patch_evidence_ids']);
            self::assertContains('fact.package.0.version', $amd64Assessment['patch_evidence_ids']);
            self::assertContains('fact.package.0.architecture', $amd64Assessment['patch_evidence_ids']);
        } finally {
            $this->removeDirectory($temporaryRoot);
        }
    }

    public function test_cli_assessment_basis_uses_its_matching_runtime_version_fact(): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        $firstRuntimeId = $inventory['runtimes'][0]['id'];
        $secondRuntimeId = $this->appendCliRuntime($inventory, '/usr/local/bin/php-secondary', '8.4.27', 2);

        [, $evaluation] = $this->evaluateInventory($inventory);
        $basisBySubject = [];
        foreach ($evaluation['facts'] as $fact) {
            $prefix = 'advisory.CVE-2026-109618.';
            if (!str_starts_with($fact['key'], $prefix) || !str_ends_with($fact['key'], '.assessment_basis')) {
                continue;
            }
            $subjectId = substr($fact['key'], strlen($prefix), -strlen('.assessment_basis'));
            $basisBySubject[$subjectId] = $fact['value'];
        }

        self::assertIsArray($basisBySubject[$firstRuntimeId]);
        self::assertIsArray($basisBySubject[$secondRuntimeId]);
        self::assertSame('fact.runtime.cli.1.version', $basisBySubject[$firstRuntimeId]['runtime_fact_id']);
        self::assertSame('fact.runtime.cli.2.version', $basisBySubject[$secondRuntimeId]['runtime_fact_id']);
    }

    public function test_unowned_local_cli_does_not_inherit_a_vendor_package_verdict(): void
    {
        $inventory = $this->collectInventory('rhel10-fpm');
        $packageSourceId = null;
        foreach ($inventory['facts'] as $fact) {
            if ($fact['key'] === 'package.0.version') {
                $packageSourceId = $fact['source_id'];
                break;
            }
        }
        self::assertIsString($packageSourceId);

        $packageIndex = count($inventory['packages']);
        $inventory['packages'][] = ['name' => 'php-cli', 'version' => '8.3.35-1.el10_1'];
        $inventory['facts'][] = [
            'fact_id' => 'fact.package.' . $packageIndex . '.version',
            'key' => 'package.' . $packageIndex . '.version',
            'value' => '8.3.35-1.el10_1',
            'source_id' => $packageSourceId,
        ];
        $localCliId = $this->appendCliRuntime($inventory, '/usr/local/bin/php', '8.3.35', count($inventory['runtimes']) + 1);

        [, $evaluation] = $this->evaluateInventory($inventory);
        $assessmentsBySubject = [];
        foreach ($evaluation['assessments'] as $assessment) {
            if (str_starts_with($assessment['record_id'], 'assessment:CVE-2026-109618:')) {
                $assessmentsBySubject[$assessment['subject_id']] = $assessment;
            }
        }
        $packageId = 'package-' . substr(hash('sha256', "php-cli\0" . '8.3.35-1.el10_1'), 0, 20);

        self::assertSame('unknown', $assessmentsBySubject[$localCliId]['patch_status']);
        self::assertSame('potentially_affected', $assessmentsBySubject[$packageId]['patch_status']);
    }

    public function test_unowned_standard_cli_and_inactive_fpm_executable_do_not_inherit_vendor_verdicts(): void
    {
        $inventory = $this->collectInventory('debian-fpm-vulnerable');
        $inventory['workers'] = [];
        $cliId = $this->appendCliRuntime($inventory, '/usr/bin/php8.2', '8.2.34', 2);
        $fpmExecutableId = $inventory['fpm_executables'][0]['id'];

        [, $evaluation] = $this->evaluateInventory($inventory);
        $assessmentsBySubject = [];
        foreach ($evaluation['assessments'] as $assessment) {
            if (str_starts_with($assessment['record_id'], 'assessment:CVE-2026-109618:')) {
                $assessmentsBySubject[$assessment['subject_id']] = $assessment;
            }
        }
        $cliPackageId = 'package-' . substr(hash('sha256', "php8.2-cli\0" . '8.2.34-1~deb12u1' . "\0" . 'amd64'), 0, 20);
        $fpmPackageId = 'package-' . substr(hash('sha256', "php8.2-fpm\0" . '8.2.34-1~deb12u1' . "\0" . 'amd64'), 0, 20);

        self::assertSame('unknown', $assessmentsBySubject[$cliId]['patch_status']);
        self::assertSame('unknown', $assessmentsBySubject[$fpmExecutableId]['patch_status']);
        self::assertSame('potentially_affected', $assessmentsBySubject[$cliPackageId]['patch_status']);
        self::assertSame('potentially_affected', $assessmentsBySubject[$fpmPackageId]['patch_status']);
    }

    public function test_report_accepts_172_assessments_within_runtime_target_limit(): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        for ($runtimeIndex = 2; $runtimeIndex <= 39; ++$runtimeIndex) {
            $this->appendCliRuntime(
                $inventory,
                '/usr/local/bin/php-candidate-' . $runtimeIndex,
                '8.3.35',
                $runtimeIndex,
            );
        }

        [, $evaluation] = $this->evaluateInventory($inventory, $this->catalogFromTemplate(4, static fn(int $index): array => []));
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);

        // 43 runtime targets x 4 advisories.
        self::assertSame(172, $report['summary']['assessment_count']);
        self::assertArrayNotHasKey('omitted_subject_ids', $evaluation);
        self::assertLessThan(1_048_576, strlen(json_encode($report, JSON_THROW_ON_ERROR)));
    }

    public function test_report_chunks_large_evidence_and_reports_omitted_assessment_targets(): void
    {
        $catalogJson = file_get_contents(AdvisoryCatalog::defaultPath());
        self::assertIsString($catalogJson);
        $catalogData = json_decode($catalogJson, true, 32, JSON_THROW_ON_ERROR);
        self::assertIsArray($catalogData);
        self::assertIsArray($catalogData['advisories'] ?? null);
        $catalogData['advisories'] = array_slice($catalogData['advisories'], 0, 1);
        $catalogPath = sys_get_temp_dir() . '/pra-one-advisory-' . bin2hex(random_bytes(6)) . '.json';
        $catalogJson = json_encode($catalogData, JSON_THROW_ON_ERROR);
        file_put_contents($catalogPath, $catalogJson);

        try {
            $catalog = AdvisoryCatalog::load($catalogPath);
            $inventory = $this->collectInventory('debian-fpm');
            for ($runtimeIndex = 2; $runtimeIndex <= 251; ++$runtimeIndex) {
                $this->appendCliRuntime(
                    $inventory,
                    '/usr/local/bin/php-candidate-' . $runtimeIndex,
                    '8.3.35',
                    $runtimeIndex,
                );
            }

            [, $evaluation] = $this->evaluateInventory($inventory, $catalog);
            self::assertCount(1, $evaluation['coverage']);
            self::assertSame('blocked', $evaluation['coverage'][0]['status']);
            $selectionFacts = array_values(array_filter(
                $evaluation['facts'],
                static fn(array $fact): bool => $fact['key'] === 'advisory.assessment_targets.truncated',
            ));
            self::assertCount(1, $selectionFacts);
            self::assertSame([
                'limit' => 128,
                'observed' => 255,
                'included' => 128,
                'omitted' => 127,
            ], $selectionFacts[0]['value']);

            $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);
            $observationRecords = array_values(array_filter(
                $report['records'],
                static fn(array $record): bool => ($record['record_type'] ?? null) === 'observation',
            ));
            self::assertGreaterThan(1, count($observationRecords));
            $includedFactCount = 0;
            foreach ($observationRecords as $record) {
                self::assertIsArray($record['sources'] ?? null);
                self::assertIsArray($record['facts'] ?? null);
                /** @var list<array<string, mixed>> $sources */
                $sources = $record['sources'];
                /** @var list<array<string, mixed>> $facts */
                $facts = $record['facts'];
                self::assertLessThanOrEqual(256, count($sources));
                self::assertLessThanOrEqual(1024, count($facts));
                $includedFactCount += count($facts);
                $sourceIds = array_column($sources, 'source_id');
                foreach ($facts as $fact) {
                    self::assertContains($fact['source_id'], $sourceIds);
                }
            }
            self::assertSame(count($inventory['facts']) + count($evaluation['facts']), $includedFactCount);
            self::assertSame(128, $report['summary']['assessment_count']);
            self::assertSame(6, $report['summary']['coverage_count']);
            self::assertArrayNotHasKey('omitted_subject_ids', $evaluation);
            self::assertSame(127, $report['summary']['omitted_subject_count']);

            $coverageRecords = array_values(array_filter(
                $report['records'],
                static fn(array $record): bool => ($record['record_type'] ?? null) === 'coverage',
            ));
            self::assertCount(1, $coverageRecords);
            self::assertIsArray($coverageRecords[0]['entries'] ?? null);
            /** @var list<array<string, mixed>> $coverageEntries */
            $coverageEntries = $coverageRecords[0]['entries'];
            $targetCoverage = array_values(array_filter(
                $coverageEntries,
                static fn(array $entry): bool => $entry['check_id'] === 'advisory.assessment_targets',
            ));
            self::assertCount(1, $targetCoverage);
            self::assertSame('blocked', $targetCoverage[0]['status']);
            self::assertIsString($targetCoverage[0]['gap']);
            self::assertStringContainsString('omitted 127', $targetCoverage[0]['gap']);
            self::assertLessThan(1_048_576, strlen(json_encode($report, JSON_THROW_ON_ERROR)));
        } finally {
            if (is_file($catalogPath)) {
                unlink($catalogPath);
            }
        }
    }

    public function test_apache_module_target_limit_caps_expansion_and_counts_omitted_targets(): void
    {
        $inventory = $this->collectInventory('synthetic-debian-apache-integrity');
        $modulePaths = [];
        for ($moduleIndex = 0; $moduleIndex < 200; ++$moduleIndex) {
            $modulePaths[] = '/usr/lib/apache2/modules/libphp8.2-' . $moduleIndex . '.so';
        }
        $worker = $inventory['workers'][0];
        $worker['apache_php_modules'] = $modulePaths;
        $inventory['workers'][0] = $worker;
        foreach ($inventory['facts'] as &$fact) {
            if ($fact['key'] === 'worker.1.apache_php_modules') {
                $fact['value'] = $modulePaths;
            }
        }
        unset($fact);
        $inventory = $this->withRoomForSubjects($inventory, AdvisoryCatalog::load(), 7);

        [, $evaluation] = $this->evaluateInventory($inventory);
        $selectionFacts = array_values(array_filter(
            $evaluation['facts'],
            static fn(array $fact): bool => $fact['key'] === 'advisory.assessment_targets.truncated',
        ));

        self::assertNotEmpty($selectionFacts);
        foreach ($selectionFacts as $selectionFact) {
            self::assertIsArray($selectionFact['value']);
            self::assertSame(128, $selectionFact['value']['limit']);
            self::assertSame(128, $selectionFact['value']['included']);
            self::assertSame(201, $selectionFact['value']['observed']);
            self::assertSame(73, $selectionFact['value']['omitted']);
        }

        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);
        // Of the 128 selected targets, 7 fit into the report, so both omissions are reported and added up.
        self::assertSame(7 * 34, $report['summary']['assessment_count']);
        self::assertSame(201 - 7, $report['summary']['omitted_subject_count']);
        self::assertCount(128 - 7, $evaluation['omitted_subject_ids'] ?? []);
        $coverageGaps = [];
        foreach ($report['records'] as $record) {
            foreach (is_array($record['entries'] ?? null) ? $record['entries'] : [] as $entry) {
                if (is_array($entry) && is_string($entry['check_id'] ?? null) && ($entry['status'] ?? null) === 'blocked') {
                    $coverageGaps[$entry['check_id']] = $entry['gap'] ?? null;
                }
            }
        }
        self::assertIsString($coverageGaps['advisory.assessment_targets'] ?? null);
        self::assertStringContainsString('omitted 73', $coverageGaps['advisory.assessment_targets']);
        self::assertIsString($coverageGaps['advisory.assessment-budget'] ?? null);
        self::assertStringContainsString('121 runtime subject(s) were not assessed', $coverageGaps['advisory.assessment-budget']);
    }

    public function test_report_supports_the_catalog_and_runtime_assessment_limits_together(): void
    {
        $catalogJson = file_get_contents(AdvisoryCatalog::defaultPath());
        self::assertIsString($catalogJson);
        $catalogData = json_decode($catalogJson, true, 32, JSON_THROW_ON_ERROR);
        self::assertIsArray($catalogData);
        self::assertIsArray($catalogData['advisories'] ?? null);
        $template = $catalogData['advisories'][0] ?? null;
        self::assertIsArray($template);
        self::assertIsArray($template['vendor_rules'] ?? null);
        // Only the rules this Debian host can match: 63 copies of all rules are more than the catalog file may hold.
        $template['vendor_rules'] = array_values(array_filter($template['vendor_rules'], static fn(mixed $rule): bool => is_array($rule) && ($rule['vendor'] ?? null) === 'debian'));
        self::assertNotSame([], $template['vendor_rules']);
        $catalogData['advisories'] = [];
        // 63 copies of the two-mitigation template: 253 catalog facts, the most the catalog accepts.
        for ($index = 0; $index < 63; ++$index) {
            $advisory = $template;
            $advisory['cve'] = sprintf('CVE-2030-%04d', 1000 + $index);
            $catalogData['advisories'][] = $advisory;
        }
        $catalogPath = sys_get_temp_dir() . '/pra-max-advisory-catalog-' . bin2hex(random_bytes(6)) . '.json';
        file_put_contents($catalogPath, json_encode($catalogData, JSON_THROW_ON_ERROR));

        try {
            $catalog = AdvisoryCatalog::load($catalogPath);
            $inventory = $this->collectInventory('debian-fpm');
            for ($runtimeIndex = 2; $runtimeIndex <= 124; ++$runtimeIndex) {
                $this->appendCliRuntime(
                    $inventory,
                    '/usr/local/bin/php-candidate-' . $runtimeIndex,
                    '8.3.35',
                    $runtimeIndex,
                );
            }

            [, $evaluation] = $this->evaluateInventory($inventory, $catalog);
            // 128 targets x 63 advisories would exceed 4 MiB: the report budget admits what fits.
            $assessmentCount = count($evaluation['assessments']);
            self::assertGreaterThan(0, $assessmentCount);
            self::assertNotSame([], $evaluation['omitted_subject_ids'] ?? []);

            $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);
            self::assertSame($assessmentCount, $report['summary']['assessment_count']);
            $observedFactCount = 0;
            foreach ($report['records'] as $record) {
                if (($record['record_type'] ?? null) === 'observation' && is_array($record['facts'] ?? null)) {
                    $observedFactCount += count($record['facts']);
                }
            }
            self::assertGreaterThan(RuntimeAuditReportBuilder::MAX_FACTS_PER_OBSERVATION, $observedFactCount);

            $plan = (new RemediationPlanBuilder())->build($report);
            self::assertCount($assessmentCount, $plan->actions);
            self::assertNotEmpty($plan->actions[count($plan->actions) - 1]->evidenceIds);

            $reportJson = json_encode($report, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
            $jsonBytes = strlen($reportJson) - 1;
            self::assertLessThanOrEqual(RuntimeAuditReportBuilder::MAX_REPORT_BYTES, $jsonBytes);
            // The report is nearly full, and PHP's default memory limit is enough to read it.
            self::assertGreaterThan(0.95 * RuntimeAuditReportBuilder::MAX_REPORT_BYTES, $jsonBytes);
            $cliResult = $this->runCli(
                [PHP_BINARY, '-d', 'memory_limit=128M', dirname(__DIR__, 2) . '/bin/php-runtime-audit-report'],
                $reportJson,
            );
            self::assertSame(0, $cliResult['exit'], $cliResult['stderr']);
            $cliPlan = json_decode($cliResult['stdout'], true, 512, JSON_THROW_ON_ERROR);
            self::assertIsArray($cliPlan);
            self::assertSame('remediation_plan', $cliPlan['record_type'] ?? null);
            $cliActions = $cliPlan['actions'] ?? null;
            self::assertIsArray($cliActions);
            self::assertCount($assessmentCount, $cliActions);
            $lastAction = $cliActions[$assessmentCount - 1] ?? null;
            self::assertIsArray($lastAction);
            $lastActionEvidence = $lastAction['evidence_ids'] ?? null;
            self::assertIsArray($lastActionEvidence);
            self::assertNotEmpty($lastActionEvidence);
        } finally {
            if (is_file($catalogPath)) {
                unlink($catalogPath);
            }
        }
    }

    public function test_cli_fixed_version_does_not_verify_unowned_running_fpm(): void
    {
        [, $evaluation] = $this->evaluate('debian-fpm-vulnerable');
        $assessment = $this->assessmentMap($evaluation);
        $fpmPackageId = 'package-' . substr(hash('sha256', "php8.2-fpm\0" . '8.2.34-1~deb12u1' . "\0" . 'amd64'), 0, 20);
        $fpmPackageAssessment = null;
        foreach ($evaluation['assessments'] as $candidateAssessment) {
            if ($candidateAssessment['subject_id'] === $fpmPackageId
                && str_starts_with($candidateAssessment['record_id'], 'assessment:CVE-2026-109618:')) {
                $fpmPackageAssessment = $candidateAssessment;
                break;
            }
        }

        self::assertSame('unknown', $assessment['CVE-2026-109618']['patch_status']);
        self::assertSame('unknown', $assessment['CVE-2026-109619']['patch_status']);
        self::assertStringContainsString('Runtime: 8.2.34.', $assessment['CVE-2026-109618']['rationale']);
        self::assertIsArray($fpmPackageAssessment);
        self::assertSame('potentially_affected', $fpmPackageAssessment['patch_status']);
    }

    public function test_cli_target_evidence_cites_its_own_runtime_fact_not_a_neighboring_one(): void
    {
        [$inventory, $evaluation] = $this->evaluate('debian-fpm');
        $cliRuntime = $inventory['runtimes'][0];
        self::assertSame('cli', $cliRuntime['kind']);

        $ownVersionFact = null;
        foreach ($inventory['facts'] as $fact) {
            if ($fact['key'] === 'runtime.cli.1.version') {
                $ownVersionFact = $fact;
            }
        }
        self::assertNotNull($ownVersionFact, 'The collector must record a runtime.cli.1.version fact for the single discovered CLI runtime.');
        self::assertSame($cliRuntime['version'], $ownVersionFact['value']);

        $basisFact = null;
        foreach ($evaluation['facts'] as $fact) {
            if (str_starts_with($fact['key'], 'advisory.')
                && str_ends_with($fact['key'], '.' . $cliRuntime['id'] . '.assessment_basis')) {
                $basisFact = $fact;
                break;
            }
        }
        self::assertNotNull($basisFact, 'The CLI target must have an assessment_basis fact.');
        self::assertIsArray($basisFact['value']);
        self::assertSame(
            $ownVersionFact['fact_id'],
            $basisFact['value']['runtime_fact_id'],
            'A CLI target must cite its own runtime.cli.N.version fact as evidence, not a neighboring runtime index.',
        );
    }

    public function test_unknown_rhel_family_backport_status_stays_unknown(): void
    {
        [, $evaluation] = $this->evaluate('rocky9-fpm');
        $assessment = $this->assessmentMap($evaluation);

        self::assertSame('unknown', $assessment['CVE-2026-109618']['patch_status']);
        self::assertSame('unknown', $assessment['CVE-2026-109619']['patch_status']);
    }

    public function test_remi_cli_and_fpm_packages_keep_distinct_runtime_subjects_with_unknown_vendor_status(): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        $cliPath = '/opt/remi/php74/root/usr/bin/php';
        $cliId = 'cli-' . substr(hash('sha256', $cliPath), 0, 20);
        $fpmPath = '/opt/remi/php74/root/usr/sbin/php-fpm';
        $workerId = $inventory['workers'][0]['id'];

        $runtime = $inventory['runtimes'][0];
        $runtime['id'] = $cliId;
        $runtime['binary_path'] = $cliPath;
        $runtime['version'] = '7.4.33';
        $inventory['runtimes'][0] = $runtime;
        $worker = $inventory['workers'][0];
        $worker['executable_path'] = $fpmPath;
        $worker['version'] = '7.4.33';
        $worker['package_provenance'] = \voku\PhpRuntimeAudit\RuntimeInventory\RuntimePackageProvenance::unknown('unsupported_package_integrity');
        $inventory['workers'][0] = $worker;
        $inventory['packages'] = [
            ['name' => 'php74-php-cli', 'version' => '7.4.33-1.el9.remi'],
            ['name' => 'php74-php-fpm', 'version' => '7.4.33-1.el9.remi'],
        ];
        foreach ($inventory['facts'] as &$fact) {
            if ($fact['key'] === 'runtime.cli.1.id') {
                $fact['value'] = $cliId;
            } elseif ($fact['key'] === 'runtime.cli.1.binary_path') {
                $fact['value'] = $cliPath;
            } elseif ($fact['key'] === 'runtime.cli.1.version') {
                $fact['value'] = '7.4.33';
            } elseif ($fact['key'] === 'worker.1.executable_path') {
                $fact['value'] = $fpmPath;
            } elseif ($fact['key'] === 'worker.1.version') {
                $fact['value'] = '7.4.33';
            }
        }
        unset($fact);

        [, $evaluation] = $this->evaluateInventory($inventory);
        $bySubject = [];
        foreach ($evaluation['assessments'] as $assessment) {
            $bySubject[$assessment['subject_id']] = $assessment;
        }
        $cliPackageId = 'package-' . substr(hash('sha256', "php74-php-cli\0" . '7.4.33-1.el9.remi'), 0, 20);
        $fpmPackageId = 'package-' . substr(hash('sha256', "php74-php-fpm\0" . '7.4.33-1.el9.remi'), 0, 20);

        foreach ([$cliId, $workerId, $cliPackageId, $fpmPackageId] as $subjectId) {
            self::assertArrayHasKey($subjectId, $bySubject);
            self::assertSame('unknown', $bySubject[$subjectId]['patch_status']);
        }
        self::assertStringContainsString('Package: php74-php-cli 7.4.33-1.el9.remi.', $bySubject[$cliId]['rationale']);
        self::assertStringContainsString('Package: php74-php-fpm 7.4.33-1.el9.remi.', $bySubject[$workerId]['rationale']);
    }

    public function test_exact_alpine_vendor_build_without_worker_integrity_stays_unknown(): void
    {
        [, $evaluation] = $this->evaluate('alpine-fpm');
        $assessment = $this->assessmentMap($evaluation);

        self::assertSame('unknown', $assessment['CVE-2026-109618']['patch_status']);
        self::assertSame('unknown', $assessment['CVE-2026-109619']['patch_status']);
    }

    public function test_inconsistent_proc_identity_keeps_alpine_worker_patch_status_unknown(): void
    {
        [, $evaluation] = $this->evaluate('alpine-fpm-mismatched-process');
        $assessment = $this->assessmentMap($evaluation);

        self::assertSame('unknown', $assessment['CVE-2026-109618']['patch_status']);
        self::assertSame('unknown', $assessment['CVE-2026-109619']['patch_status']);
    }

    public function test_process_version_disagreement_with_fpm_executable_cannot_be_verified_fixed(): void
    {
        [, $evaluation] = $this->evaluate('debian-fpm-process-executable-mismatch');
        $assessment = $this->assessmentMap($evaluation);

        self::assertSame('unknown', $assessment['CVE-2026-109618']['patch_status']);
        self::assertSame('unknown', $assessment['CVE-2026-109619']['patch_status']);
    }

    public function test_exact_rhel10_errata_build_without_worker_integrity_stays_unknown(): void
    {
        [, $evaluation] = $this->evaluate('rhel10-fpm');
        $assessment = $this->assessmentMap($evaluation);

        self::assertSame('unknown', $assessment['CVE-2026-109618']['patch_status']);
        self::assertSame('unknown', $assessment['CVE-2026-109619']['patch_status']);
    }

    public function test_rhel_fpm_pool_override_requires_investigation_but_does_not_change_patch_status(): void
    {
        [$inventory, $evaluation] = $this->evaluate('rhel10-fpm-pool-override');
        $poolWorker = $this->fpmPoolWorker($inventory, 'www');
        $assessment = $this->assessmentForSubject($evaluation, 'CVE-2026-115560', $poolWorker['id']);

        self::assertIsArray($assessment);
        self::assertSame('needs_investigation', $assessment['verdict']);
        self::assertSame('unknown', $assessment['patch_status']);
        self::assertSame('unknown', $assessment['compromise_evidence']['status']);
        self::assertStringContainsString('precedence', $assessment['rationale']);
    }

    public function test_unverified_source_container_version_stays_unknown_without_package_provenance(): void
    {
        [, $evaluation] = $this->evaluate('container-fpm');
        $assessment = $this->assessmentMap($evaluation);

        self::assertSame('unknown', $assessment['CVE-2026-109618']['patch_status']);
        self::assertSame('unknown', $assessment['CVE-2026-109619']['patch_status']);
        self::assertStringContainsString('does not establish package provenance', $assessment['CVE-2026-109618']['rationale']);
        self::assertSame('unknown', $assessment['CVE-2026-115560']['verdict']);
    }

    public function test_duplicate_package_versions_and_conflicting_distribution_identity_stay_unknown(): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        $inventory['packages'][] = ['name' => 'php8.2-fpm', 'version' => '8.2.34-1~deb12u1'];
        [, $duplicateEvaluation] = $this->evaluateInventory($inventory);
        $duplicate = $this->assessmentMap($duplicateEvaluation);

        $inventory = $this->collectInventory('debian-fpm');
        $inventory['distribution_version'] = '13';
        foreach ($inventory['facts'] as &$fact) {
            if ($fact['key'] === 'os.version_id') {
                $fact['value'] = '13';
            }
        }
        unset($fact);
        [, $releaseConflictEvaluation] = $this->evaluateInventory($inventory);
        $releaseConflict = $this->assessmentMap($releaseConflictEvaluation);

        $inventory = $this->collectInventory('debian-fpm');
        $inventory['package_manager'] = 'rpm';
        [, $managerConflictEvaluation] = $this->evaluateInventory($inventory);
        $managerConflict = $this->assessmentMap($managerConflictEvaluation);

        self::assertSame('unknown', $duplicate['CVE-2026-109618']['patch_status']);
        self::assertSame('unknown', $releaseConflict['CVE-2026-109618']['patch_status']);
        self::assertSame('unknown', $managerConflict['CVE-2026-109618']['patch_status']);
    }

    public function test_newer_vendor_package_without_an_exact_catalog_rule_stays_unknown(): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        foreach ($inventory['workers'] as &$worker) {
            if ($worker['kind'] === 'fpm') {
                $worker['version'] = '8.2.36';
            }
        }
        unset($worker);
        /** @var list<array{name: string, version: string}> $packages */
        $packages = $inventory['packages'];
        foreach ($packages as &$package) {
            if ($package['name'] === 'php8.2-fpm') {
                $package['version'] = '8.2.36-1~deb12u1';
            }
        }
        unset($package);
        $inventory['packages'] = $packages;
        /** @var list<array{fact_id: string, key: string, value: mixed, source_id: string}> $facts */
        $facts = $inventory['facts'];
        foreach ($facts as &$fact) {
            if ($fact['key'] === 'worker.1.version') {
                $fact['value'] = '8.2.36';
            }
            if ($fact['key'] === 'package.1.version') {
                $fact['value'] = '8.2.36-1~deb12u1';
            }
        }
        unset($fact);
        $inventory['facts'] = $facts;
        [, $evaluation] = $this->evaluateInventory($inventory);

        self::assertSame('unknown', $this->assessmentMap($evaluation)['CVE-2026-109618']['patch_status']);
    }

    /** @return iterable<string, array{0: string, 1: string, 2: string, 3?: string}> */
    public static function vendorBuildsRelativeToTheSourcedFix(): iterable
    {
        yield 'newer dpkg revision of the fixed upstream release' => ['8.2.35-1~deb12u0', 'verified_fixed', 'newer than the sourced fixed build 8.2.35-1~deb12u0'];
        yield 'newer upstream release than the fixed build, at the upstream fix' => ['8.2.34-1~deb12u1', 'verified_fixed', 'newer than the sourced fixed build 8.2.34-1~deb12u1'];
        yield 'newer upstream release still below the upstream fix' => ['8.2.34-1~deb12u1', 'unknown', 'neither a later revision of that same vendor build line', '8.2.36'];
        yield 'another vendor line sorting later, below the upstream fix' => ['8.2.35-0+deb12u9', 'unknown', 'may be another vendor', '8.2.36'];
        yield 'later revision of the same vendor line, below the upstream fix' => ['8.2.35-1~deb12u0', 'verified_fixed', 'newer than the sourced fixed build 8.2.35-1~deb12u0', '8.2.36'];
        yield 'exact fixed build' => ['8.2.35-1~deb12u1', 'verified_fixed', 'exact sourced fixed vendor package build'];
        yield 'older dpkg revision than the fixed build' => ['8.2.35-1~deb12u2', 'potentially_affected', 'below the sourced fixed build'];
    }

    #[DataProvider('vendorBuildsRelativeToTheSourcedFix')]
    public function test_installed_vendor_build_is_ordered_against_the_sourced_fixed_build(string $fixedVersion, string $patchStatus, string $reason, ?string $upstreamFix = null): void
    {
        $inventory = $this->collectInventory('synthetic-debian-integrity');
        [, $evaluation] = $this->evaluateInventory($inventory, $this->catalogWithBookwormFixedVersion('CVE-2026-109618', $fixedVersion, $upstreamFix));
        $assessment = $this->assessmentMap($evaluation)['CVE-2026-109618'];

        self::assertSame($patchStatus, $assessment['patch_status']);
        self::assertStringContainsString($reason, $assessment['rationale']);
        if ($patchStatus === 'unknown') {
            self::assertSame('unknown', $this->factMap($evaluation)['advisory.CVE-2026-109618.' . $assessment['subject_id'] . '.applicability'] ?? null);

            return;
        }
        self::assertContains('fact.worker.1.package_provenance', $assessment['patch_evidence_ids']);
    }

    /** @return iterable<string, array{string, string, bool}> */
    public static function newerVendorBuilds(): iterable
    {
        yield 'final release at the upstream fix' => ['8.2.36-1', '8.2.7-1ubuntu0.1', true];
        yield 'epoch-prefixed final release at the upstream fix' => ['1:8.2.36-1', '8.2.7-1ubuntu0.1', true];
        yield 'tilde release candidate of the upstream fix' => ['8.2.36~rc1-1', '8.2.7-1ubuntu0.1', false];
        yield 'uppercase release candidate of the upstream fix' => ['8.2.36RC1-1', '8.2.7-1ubuntu0.1', false];
        yield 'another vendor line below the upstream fix' => ['8.2.10-1ppa1', '8.2.7-1ubuntu0.1', false];
        yield 'later revision of the same vendor line' => ['8.2.7-1ubuntu0.2', '8.2.7-1ubuntu0.1', true];
        yield 'later Debian security revision' => ['8.2.35-1~deb12u2', '8.2.35-1~deb12u1', true];
        yield 'version without a revision below the upstream fix' => ['8.2.10', '8.2.7', false];
        yield 'Debian rollback label naming the upstream fix' => ['8.2.37+really8.2.35-1~deb12u2', '8.2.35-1~deb12u1', false];
        yield 'letters-only repack suffix at the upstream fix' => ['8.2.36+dfsg-1', '8.2.7-1ubuntu0.1', true];
        yield 'version-bearing suffix at the upstream fix' => ['8.2.36+8.2.30-1', '8.2.7-1ubuntu0.1', false];
        yield 'RPM build at the upstream fix, with an underscore in its release' => ['8.2.36-1.el10_3', '8.2.7-1.el10_2', true];
        yield 'Alpine build at the upstream fix' => ['8.2.36-r0', '8.2.35-r0', true];
        yield 'Alpine release candidate of the upstream fix' => ['8.2.36_rc1-r0', '8.2.35-r0', false];
        yield 'RPM release candidate of the upstream fix' => ['8.2.36-0.1.RC1.el10_3', '8.2.35-1.el10_2', false];
        yield 'RPM snapshot before the upstream fix' => ['8.2.36-0.1.20261201git.el10', '8.2.35-1.el10_2', false];
        yield 'RPM release candidate without a leading zero' => ['8.2.36-1.RC1.el10_3', '8.2.35-1.el10_2', false];
        yield 'RPM build below the upstream fix' => ['8.2.35-1.el10_3', '8.2.34-1.el10_2', false];
    }

    #[DataProvider('newerVendorBuilds')]
    public function test_a_newer_vendor_build_covers_the_fix_only_on_its_own_line_or_a_final_upstream_fix(string $installed, string $fixed, bool $covers): void
    {
        $advisory = AdvisoryCatalog::load()->advisories[0];
        $advisory['fixed_upstream'] = ['8.2' => '8.2.36'];
        $method = new \ReflectionMethod(AdvisoryEvaluator::class, 'newerBuildCoversFix');

        self::assertSame($covers, $method->invoke(new AdvisoryEvaluator(), $installed, $fixed, $advisory));
    }

    /** @return iterable<string, array{string, string, string, string, array<string, array<string, int>>, 5?: string}> fixture, OS version, package, version, revision => patch status => advisories, reason */
    public static function rhelAndAlpinePackages(): iterable
    {
        $fixed = ['verified_fixed' => 2];
        $samePhp = 'has the same PHP release as the sourced fixed vendor package build ';
        yield 'RHEL 10 php with the December erratum' => ['rhel10-fpm', '10.3', 'php', '8.3.38-1.el10_3', ['2026-10-21' => $fixed, '2026-11-19' => ['verified_fixed' => 13, 'not_affected' => 4], '2026-12-17' => ['verified_fixed' => 11, 'unknown' => 4]], 'matches the exact sourced fixed vendor package build'];
        yield 'RHEL 10 php with the November erratum' => ['rhel10-fpm', '10.3', 'php', '8.3.37-1.el10_3', ['2026-10-21' => $fixed, '2026-11-19' => ['verified_fixed' => 13, 'not_affected' => 4], '2026-12-17' => ['potentially_affected' => 11, 'unknown' => 4]]];
        yield 'RHEL 10 php8.4 with the December erratum' => ['rhel10-fpm', '10.3', 'php8.4', '8.4.29-1.el10_3', ['2026-10-21' => $fixed, '2026-11-19' => ['verified_fixed' => 14, 'not_affected' => 3], '2026-12-17' => ['verified_fixed' => 11, 'unknown' => 4]]];
        yield 'RHEL 10 build of extended support with the same PHP release' => ['rhel10-fpm', '10.2', 'php', '8.3.38-1.el10_2', ['2026-10-21' => $fixed, '2026-11-19' => ['verified_fixed' => 13, 'not_affected' => 4], '2026-12-17' => ['verified_fixed' => 11, 'unknown' => 4]], $samePhp . '8.3.38-1.el10_3'];
        yield 'RHEL 10 rebuild of the same PHP release' => ['rhel10-fpm', '10.3', 'php-cli', '8.3.38-2.el10_3', ['2026-10-21' => $fixed, '2026-11-19' => ['verified_fixed' => 13, 'not_affected' => 4], '2026-12-17' => ['verified_fixed' => 11, 'unknown' => 4]], $samePhp . '8.3.38-1.el10_3'];
        yield 'RHEL 10 backport under an older PHP release' => ['rhel10-fpm', '10.0', 'php', '8.3.19-1.el10_0.2', ['2026-10-21' => ['potentially_affected' => 2], '2026-11-19' => ['potentially_affected' => 13, 'not_affected' => 4], '2026-12-17' => ['potentially_affected' => 11, 'unknown' => 4]]];
        yield 'RHEL 10 release candidate' => ['rhel10-fpm', '10.3', 'php', '8.3.38-0.1.RC1.el10_3', ['2026-10-21' => ['unknown' => 2], '2026-11-19' => ['unknown' => 13, 'not_affected' => 4], '2026-12-17' => ['unknown' => 15]]];
        yield 'RHEL 9 has no rule' => ['rhel10-fpm', '9.8', 'php', '8.3.38-1.el9', ['2026-10-21' => ['unknown' => 2], '2026-11-19' => ['unknown' => 13, 'not_affected' => 4], '2026-12-17' => ['unknown' => 15]]];
        yield 'Alpine 3.25 php83 with the December fixes' => ['alpine-fpm', '3.25.1', 'php83', '8.3.38-r0', ['2026-10-21' => $fixed, '2026-11-19' => ['verified_fixed' => 13, 'not_affected' => 4], '2026-12-17' => ['verified_fixed' => 15]]];
        yield 'Alpine 3.25 php84 with the December fixes' => ['alpine-fpm', '3.25.1', 'php84', '8.4.29-r0', ['2026-10-21' => $fixed, '2026-11-19' => ['verified_fixed' => 14, 'not_affected' => 3], '2026-12-17' => ['verified_fixed' => 15]]];
        // Alpine does not name the three advisories that affect only PHP 8.5 and later.
        yield 'Alpine 3.25 php85 with the November fixes' => ['alpine-fpm', '3.25.1', 'php85', '8.5.13-r0', ['2026-10-21' => $fixed, '2026-11-19' => ['verified_fixed' => 14, 'unknown' => 3], '2026-12-17' => ['potentially_affected' => 15]]];
        yield 'Alpine 3.24 php84 with the December fixes' => ['alpine-fpm', '3.24.2', 'php84', '8.4.29-r0', ['2026-10-21' => $fixed, '2026-11-19' => ['verified_fixed' => 14, 'not_affected' => 3], '2026-12-17' => ['verified_fixed' => 15]]];
        yield 'Alpine 3.24 php84 rebuild' => ['alpine-fpm', '3.24.2', 'php84-fpm', '8.4.29-r1', ['2026-10-21' => $fixed, '2026-11-19' => ['verified_fixed' => 14, 'not_affected' => 3], '2026-12-17' => ['verified_fixed' => 15]], $samePhp . '8.4.29-r0'];
        yield 'Alpine 3.24 php84 with the November fixes' => ['alpine-fpm', '3.24.2', 'php84', '8.4.28-r0', ['2026-10-21' => $fixed, '2026-11-19' => ['verified_fixed' => 14, 'not_affected' => 3], '2026-12-17' => ['potentially_affected' => 15]]];
        yield 'Alpine 3.24 php84 release candidate' => ['alpine-fpm', '3.24.2', 'php84', '8.4.29_rc1-r0', ['2026-10-21' => ['unknown' => 2], '2026-11-19' => ['unknown' => 14, 'not_affected' => 3], '2026-12-17' => ['unknown' => 15]]];
        yield 'Alpine 3.24 php83, no December fix published' => ['alpine-fpm', '3.24.2', 'php83', '8.3.37-r0', ['2026-10-21' => $fixed, '2026-11-19' => ['verified_fixed' => 13, 'not_affected' => 4], '2026-12-17' => ['unknown' => 15]]];
        yield 'Alpine 3.23 php84, only October fixes published' => ['alpine-fpm', '3.23.4', 'php84', '8.4.27-r0', ['2026-10-21' => $fixed, '2026-11-19' => ['unknown' => 14, 'not_affected' => 3], '2026-12-17' => ['unknown' => 15]]];
        yield 'Alpine 3.23 php84 below the October fixes' => ['alpine-fpm', '3.23.4', 'php84', '8.4.26-r0', ['2026-10-21' => ['potentially_affected' => 2], '2026-11-19' => ['unknown' => 14, 'not_affected' => 3], '2026-12-17' => ['unknown' => 15]]];
    }

    /** @return iterable<string, array{string, string, string}> package, fixed build, advisory */
    public static function buildsNamedByRedHatErrata(): iterable
    {
        // Every erratum of RHEL 10 for the listed advisories, extended support included, with one of its advisories.
        // Without RHSA-2026:88561: 8.3.19-1.el10_0.2 has the October fixes under an older PHP release.
        yield 'RHSA-2026:87070' => ['php', '8.3.36-1.el10_2', 'CVE-2026-109618'];
        yield 'RHSA-2026:87071' => ['php8.4', '8.4.27-1.el10_2', 'CVE-2026-109618'];
        yield 'RHSA-2026:98609' => ['php8.4', '8.4.27-2.el10_3.1', 'CVE-2026-109619'];
        yield 'RHSA-2026:100821' => ['php8.4', '8.4.28-1.el10_3', 'CVE-2026-129501'];
        yield 'RHSA-2026:101251' => ['php8.4', '8.4.28-1.el10_2', 'CVE-2026-129501'];
        yield 'RHSA-2026:102300' => ['php', '8.3.37-1.el10_3', 'CVE-2026-115560'];
        yield 'RHSA-2026:102302' => ['php', '8.3.37-1.el10_2', 'CVE-2026-115560'];
        yield 'RHSA-2026:102934' => ['php', '8.3.37-1.el10_0', 'CVE-2026-115560'];
        yield 'RHSA-2026:118123' => ['php', '8.3.38-1.el10_3', 'CVE-2026-150690'];
        yield 'RHSA-2026:118126' => ['php8.4', '8.4.29-1.el10_3', 'CVE-2026-150690'];
        yield 'RHSA-2026:118858' => ['php8.4', '8.4.29-1.el10_2', 'CVE-2026-150690'];
        yield 'RHSA-2026:118859' => ['php', '8.3.38-1.el10_2', 'CVE-2026-150690'];
        yield 'RHSA-2026:119021' => ['php', '8.3.38-1.el10_0', 'CVE-2026-150690'];
    }

    #[DataProvider('buildsNamedByRedHatErrata')]
    public function test_every_fixed_build_that_red_hat_names_counts_as_fixed(string $package, string $build, string $cve): void
    {
        $evaluator = new AdvisoryEvaluator();
        $advisory = array_column(AdvisoryCatalog::load()->advisories, null, 'cve')[$cve];
        $rules = array_values(array_filter(
            $advisory['vendor_rules'],
            static fn(array $rule): bool => $rule['vendor'] === 'rhel' && in_array($package, $rule['package_names'], true),
        ));
        self::assertCount(1, $rules);
        $comparison = (new \ReflectionMethod($evaluator, 'compareVendorVersions'))->invoke($evaluator, $build, $rules[0]['fixed_version'], 'rpm', $advisory);

        self::assertContains($comparison, [0, 1]);
        self::assertTrue($comparison === 0 || (new \ReflectionMethod($evaluator, 'newerBuildCoversFix'))->invoke($evaluator, $build, $rules[0]['fixed_version'], $advisory));
    }

    /** @param array<string, array<string, int>> $expected */
    #[DataProvider('rhelAndAlpinePackages')]
    public function test_packages_of_rhel_and_alpine_are_compared_with_the_sourced_builds(string $fixture, string $osVersion, string $name, string $version, array $expected, string $reason = ''): void
    {
        $inventory = $this->collectInventory($fixture);
        $inventory['distribution_version'] = $osVersion;
        $sourceId = null;
        foreach ($inventory['facts'] as $position => $fact) {
            if ($fact['key'] === 'os.version_id') {
                $inventory['facts'][$position]['value'] = $osVersion;
            }
            if ($fact['key'] === 'package.0.version') {
                $sourceId = $fact['source_id'];
            }
        }
        self::assertIsString($sourceId);
        $package = ['name' => $name, 'version' => $version, 'architecture' => 'x86_64'];
        $index = count($inventory['packages']);
        $inventory['packages'][] = $package;
        foreach ($package as $field => $value) {
            $inventory['facts'][] = [
                'fact_id' => 'fact.package.' . $index . '.' . $field,
                'key' => 'package.' . $index . '.' . $field,
                'value' => $value,
                'source_id' => $sourceId,
            ];
        }

        [, $evaluation] = $this->evaluateInventory($inventory);

        $subjectId = 'package-' . substr(hash('sha256', $name . "\0" . $version . "\0" . 'x86_64'), 0, 20);
        $revisions = array_column(AdvisoryCatalog::load()->advisories, 'revision', 'cve');
        $actual = [];
        $reasons = '';
        foreach ($evaluation['assessments'] as $assessment) {
            if ($assessment['subject_id'] === $subjectId) {
                $revision = $revisions[explode(':', $assessment['record_id'])[1]];
                $actual[$revision][$assessment['patch_status']] = ($actual[$revision][$assessment['patch_status']] ?? 0) + 1;
                $reasons .= $assessment['rationale'] . "\n";
            }
        }

        self::assertEquals($expected, $actual);
        if ($reason !== '') {
            self::assertStringContainsString($reason, $reasons);
        }
    }

    public function test_upstream_build_on_a_package_database_without_php_is_compared_with_the_upstream_fix(): void
    {
        [, $evaluation] = $this->evaluate('container-fpm-upstream');
        $worker = $evaluation['assessments'][0]['subject_id'];
        self::assertStringStartsWith('worker-', $worker);

        $affected = $this->assessmentForSubject($evaluation, 'CVE-2024-8928', $worker);
        self::assertNotNull($affected);
        self::assertSame('potentially_affected', $affected['patch_status']);
        self::assertStringStartsWith('PHP 8.3.36 is below the upstream fix 8.3.38; upgrade to PHP 8.3.38 or later.', $affected['rationale']);
        foreach (['fact.packages.inventory_count', 'fact.packages.php_named_record_count', 'fact.packages.truncated', 'fact.packages.state'] as $factId) {
            self::assertContains($factId, $affected['patch_evidence_ids']);
        }

        $fixed = $this->assessmentForSubject($evaluation, 'CVE-2026-109618', $worker);
        self::assertNotNull($fixed);
        self::assertSame('verified_fixed', $fixed['patch_status']);
        self::assertStringContainsString('PHP 8.3.36 is at or above the upstream fix 8.3.36; locally patched or modified source is not detected. Basis: upstream PHP build', $fixed['rationale']);

        $otherBranch = $this->assessmentForSubject($evaluation, 'CVE-2026-129474', $worker);
        self::assertNotNull($otherBranch);
        self::assertSame('not_affected', $otherBranch['patch_status']);
        self::assertStringStartsWith('PHP 8.3 is outside the affected versions of this advisory. PHP 8.2 to 8.4 contain the underlying error', $otherBranch['rationale']);

        $facts = $this->factMap($evaluation);
        self::assertSame('true', $facts['advisory.CVE-2024-8928.' . $worker . '.applicability'] ?? null);
        self::assertSame('false', $facts['advisory.CVE-2026-109618.' . $worker . '.applicability'] ?? null);
    }

    /** @return iterable<string, array{string, array<string, string>}> revision => patch status */
    public static function upstreamBuildsOfPhp86(): iterable
    {
        yield 'the first release' => ['8.6.0', ['2026-10-21' => 'unknown', '2026-11-19' => 'verified_fixed', '2026-12-17' => 'potentially_affected']];
        yield 'the December release' => ['8.6.1', ['2026-10-21' => 'unknown', '2026-11-19' => 'verified_fixed', '2026-12-17' => 'verified_fixed']];
        yield 'a release candidate of the first release' => ['8.6.0RC1', ['2026-10-21' => 'unknown', '2026-11-19' => 'unknown', '2026-12-17' => 'unknown']];
        yield 'a release candidate of the December release' => ['8.6.1RC1', ['2026-10-21' => 'unknown', '2026-11-19' => 'unknown', '2026-12-17' => 'unknown']];
    }

    /** @param array<string, string> $expected */
    #[DataProvider('upstreamBuildsOfPhp86')]
    public function test_upstream_builds_of_php_8_6_are_compared_with_its_first_releases(string $version, array $expected): void
    {
        $inventory = $this->collectInventory('container-fpm-upstream');
        foreach ($inventory['facts'] as $index => $fact) {
            if ($fact['value'] === '8.3.36') {
                $inventory['facts'][$index]['value'] = $version;
            }
        }
        foreach ($inventory['workers'] as $index => $worker) {
            $inventory['workers'][$index]['version'] = $version;
        }
        foreach ($inventory['runtimes'] as $index => $runtime) {
            $inventory['runtimes'][$index]['version'] = $version;
        }
        foreach ($inventory['fpm_executables'] as $index => $executable) {
            $inventory['fpm_executables'][$index]['version'] = $version;
        }
        [, $evaluation] = $this->evaluateInventory($inventory);

        $revisions = array_column(AdvisoryCatalog::load()->advisories, 'revision', 'cve');
        $seen = [];
        foreach ($evaluation['assessments'] as $assessment) {
            $cve = explode(':', $assessment['record_id'])[1];
            self::assertSame($expected[$revisions[$cve]], $assessment['patch_status'], $assessment['record_id']);
            $seen[$assessment['subject_id']][$cve] = true;
        }
        self::assertNotSame([], array_filter(array_keys($seen), static fn(string $subject): bool => str_starts_with($subject, 'worker-')));
        foreach ($seen as $cves) {
            self::assertCount(34, $cves);
        }
    }

    /** @return iterable<string, array{string}> */
    public static function inventoriesThatDoNotProveAnUpstreamBuild(): iterable
    {
        yield 'a PHP-named package outside the PHP package name pattern' => ['php-named-record'];
        yield 'a truncated package inventory' => ['truncated'];
        yield 'an incomplete package inventory' => ['incomplete'];
        yield 'an rpm query restricted to php* names' => ['rpm'];
        yield 'a missing record count fact' => ['missing-record-count'];
        yield 'a non-release version label' => ['dev-version'];
    }

    #[DataProvider('inventoriesThatDoNotProveAnUpstreamBuild')]
    public function test_upstream_build_verdicts_fail_closed_without_a_complete_php_free_package_database(string $mutation): void
    {
        $inventory = $this->collectInventory('container-fpm-upstream');
        $factValues = match ($mutation) {
            'php-named-record' => ['packages.php_named_record_count' => 1],
            'truncated' => ['packages.truncated' => true],
            'rpm' => ['packages.manager' => 'rpm'],
            'dev-version' => ['worker.1.version' => '8.3.36-dev', 'runtime.cli.1.version' => '8.3.36-dev', 'runtime.fpm_executable.1.version' => '8.3.36-dev'],
            default => [],
        };
        $facts = [];
        foreach ($inventory['facts'] as $fact) {
            if ($mutation === 'missing-record-count' && $fact['key'] === 'packages.php_named_record_count') {
                continue;
            }
            if (array_key_exists($fact['key'], $factValues)) {
                $fact['value'] = $factValues[$fact['key']];
            }
            $facts[] = $fact;
        }
        $inventory['facts'] = $facts;
        if ($mutation === 'incomplete') {
            $inventory['package_inventory_state'] = 'incomplete';
        } elseif ($mutation === 'rpm') {
            $inventory['package_manager'] = 'rpm';
        } elseif ($mutation === 'dev-version') {
            foreach ($inventory['workers'] as $index => $worker) {
                $inventory['workers'][$index]['version'] = '8.3.36-dev';
            }
            foreach ($inventory['runtimes'] as $index => $runtime) {
                $inventory['runtimes'][$index]['version'] = '8.3.36-dev';
            }
            foreach ($inventory['fpm_executables'] as $index => $executable) {
                $inventory['fpm_executables'][$index]['version'] = '8.3.36-dev';
            }
        }
        [, $evaluation] = $this->evaluateInventory($inventory);

        self::assertNotSame([], $evaluation['assessments']);
        $facts = $this->factMap($evaluation);
        foreach ($evaluation['assessments'] as $assessment) {
            // The branch alone answers these advisories, so they need no upstream build, but a plain version.
            $cve = explode(':', $assessment['record_id'])[1];
            $byBranch = $mutation !== 'dev-version' && in_array($cve, self::UNAFFECTED['8.3'], true);
            self::assertSame($byBranch ? 'not_affected' : 'unknown', $assessment['patch_status'], $assessment['record_id']);
            $basis = $facts['advisory.' . $cve . '.' . $assessment['subject_id'] . '.assessment_basis'] ?? null;
            self::assertIsArray($basis);
            self::assertSame($byBranch, $basis['patch_basis'] === 'upstream_branch', $assessment['record_id']);
        }
    }

    /** The advisories that leave a PHP branch out of their affected versions, read from their GHSA pages on 2026-12-31. */
    private const UNAFFECTED = [
        '8.2' => ['CVE-2026-129474', 'CVE-2026-129182', 'CVE-2026-129481', 'CVE-2026-129501', 'CVE-2026-129438'],
        '8.3' => ['CVE-2026-129474', 'CVE-2026-129182', 'CVE-2026-129501', 'CVE-2026-129438'],
        '8.4' => ['CVE-2026-129474', 'CVE-2026-129182', 'CVE-2026-129438'],
        '8.5' => [],
        '' => [],
    ];

    /** @return iterable<string, array{string, array<string, string>}> fixture, branch of each subject by the start of its id */
    public static function branchesOfSubjects(): iterable
    {
        yield 'Debian packages, with a CLI of unknown package version' => ['debian-fpm', ['worker-' => '8.2', 'fpm-executable-' => '8.2', 'cli-' => '8.2', 'package-' => '8.2']];
        yield 'RHEL packages' => ['rhel10-fpm', ['worker-' => '8.3', 'fpm-executable-' => '8.3', 'cli-' => '8.3', 'package-' => '8.3']];
        yield 'a release without any vendor rule' => ['rocky9-fpm', ['worker-' => '8.3', 'fpm-executable-' => '8.3', 'cli-' => '8.3', 'package-' => '8.3']];
        yield 'Alpine packages' => ['alpine-fpm', ['worker-' => '8.2', 'fpm-executable-' => '8.2', 'cli-' => '8.2', 'package-' => '8.2']];
        yield 'an upstream build' => ['container-fpm-upstream', ['worker-' => '8.3', 'fpm-executable-' => '8.3', 'cli-' => '8.3']];
        yield 'PHP 8.5' => ['debian-php85-fpm', ['worker-' => '8.5', 'fpm-executable-' => '8.5', 'cli-' => '8.5', 'package-' => '8.5']];
        yield 'an Apache module that shows no version' => ['ubuntu-apache', ['apache-' => '', 'cli-' => '8.3', 'package-' => '8.3']];
        yield 'a worker whose binary was deleted' => ['deleted-worker', ['worker-' => '', 'fpm-executable-' => '', 'cli-' => '8.2', 'package-' => '8.2']];
        yield 'a worker that runs another binary' => ['debian-fpm-process-executable-mismatch', ['worker-' => '', 'fpm-executable-' => '8.2', 'cli-' => '8.2', 'package-' => '8.2']];
    }

    /** @param array<string, string> $branches */
    #[DataProvider('branchesOfSubjects')]
    public function test_an_advisory_that_leaves_the_php_branch_out_is_not_affected_for_every_known_version(string $fixture, array $branches): void
    {
        [, $evaluation] = $this->evaluate($fixture);
        $facts = $this->factMap($evaluation);
        $actual = [];
        foreach ($evaluation['assessments'] as $assessment) {
            $cve = explode(':', $assessment['record_id'])[1];
            $kind = $assessment['subject_id'];
            foreach (array_keys($branches) as $prefix) {
                $kind = str_starts_with($assessment['subject_id'], $prefix) ? $prefix : $kind;
            }
            $actual[$kind][$assessment['subject_id']] ??= [];
            if ($assessment['patch_status'] !== 'not_affected') {
                self::assertNotSame('not_affected', $assessment['verdict']);
                continue;
            }
            $actual[$kind][$assessment['subject_id']][] = $cve;
            self::assertSame('not_affected', $assessment['verdict']);
            self::assertContains('fact.advisory.' . $cve . '.not_affected_upstream', $assessment['patch_evidence_ids']);
            self::assertSame('false', $facts['advisory.' . $cve . '.' . $assessment['subject_id'] . '.applicability'] ?? null);
            $basis = $facts['advisory.' . $cve . '.' . $assessment['subject_id'] . '.assessment_basis'] ?? null;
            self::assertIsArray($basis);
            self::assertSame($fixture === 'container-fpm-upstream' ? 'upstream_release' : 'upstream_branch', $basis['patch_basis']);
            self::assertContains($basis['runtime_fact_id'], $assessment['patch_evidence_ids']);
        }

        self::assertEqualsCanonicalizing(array_keys($branches), array_keys($actual));
        foreach ($branches as $kind => $branch) {
            foreach ($actual[$kind] ?? [] as $subjectId => $cves) {
                self::assertSame(self::UNAFFECTED[$branch], $cves, $subjectId);
            }
        }
    }

    public function test_packages_get_no_answer_from_the_branch_when_the_package_list_is_incomplete(): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        $inventory['package_inventory_state'] = 'incomplete';
        [, $evaluation] = $this->evaluateInventory($inventory);

        $statuses = [];
        foreach ($evaluation['assessments'] as $assessment) {
            if (str_starts_with($assessment['record_id'], 'assessment:CVE-2026-129501:')) {
                $statuses[explode('-', $assessment['subject_id'])[0]][] = $assessment['patch_status'];
            }
        }
        self::assertSame(['unknown', 'unknown'], $statuses['package'] ?? null, 'the version of a half-installed package is not reliable');
        self::assertSame(['not_affected'], $statuses['worker'] ?? null, 'a running PHP states its own version');
    }

    public function test_a_worker_whose_executable_link_is_unreadable_gets_the_answers_of_its_version(): void
    {
        $inventory = $this->collectInventory('container-fpm-upstream');
        foreach ([[null, 'not_affected'], [true, 'unknown']] as [$deleted, $expected]) {
            foreach ($inventory['workers'] as $index => $worker) {
                $inventory['workers'][$index]['executable_deleted'] = $deleted;
            }
            [, $evaluation] = $this->evaluateInventory($inventory);
            $worker = $this->assessmentMap($evaluation)['CVE-2026-129501'];
            self::assertStringStartsWith('worker-', $worker['subject_id']);
            self::assertSame($expected, $worker['patch_status']);
        }
    }

    public function test_the_rationale_names_which_php_can_use_a_setting(): void
    {
        [, $evaluation] = $this->evaluate('debian-fpm');
        $guidance = [
            'CVE-2026-109619' => ' fatal_error_backtraces=0 (only for PHP 8.5 or later; partial; ',
            'CVE-2026-129538' => ' cgi.fix_pathinfo=0, if the routing of the application still works with it (only for php-cgi; blocks-described-vector; ',
            'CVE-2026-150690' => ' opcache.enable=0 in the server configuration (blocks-described-vector; ',
        ];
        $seen = [];
        foreach ($evaluation['assessments'] as $assessment) {
            $cve = explode(':', $assessment['record_id'])[1];
            if ($assessment['patch_status'] === 'not_affected') {
                self::assertStringNotContainsString('mitigation guidance', $assessment['rationale'], 'a PHP that is not affected needs no setting');
                $seen['not_affected'] = true;
            } elseif (isset($guidance[$cve])) {
                self::assertStringContainsString($guidance[$cve], $assessment['rationale']);
                $seen[$cve] = true;
            }
        }
        self::assertCount(4, $seen);
    }

    public function test_a_rule_of_the_vendor_goes_before_the_branches_that_the_advisory_leaves_out(): void
    {
        $data = json_decode((string) file_get_contents(AdvisoryCatalog::defaultPath()), true, 32, JSON_THROW_ON_ERROR);
        self::assertIsArray($data);
        self::assertIsArray($data['advisories']);
        foreach ($data['advisories'] as $index => $advisory) {
            if (is_array($advisory) && $advisory['cve'] === 'CVE-2026-129474') {
                $data['advisories'][$index] = [...$advisory, 'vendor_rules' => [[
                    'vendor' => 'debian',
                    'release' => 'bookworm',
                    'package_names' => ['php8.2-fpm'],
                    'fixed_version' => '8.2.99-1~deb12u1',
                    'source_url' => 'https://example.invalid/synthetic-test-rule',
                    'revision' => '2026-11-19',
                ]]];
            }
        }
        $path = sys_get_temp_dir() . '/pra-advisory-catalog-' . bin2hex(random_bytes(8)) . '.json';
        file_put_contents($path, json_encode($data, JSON_THROW_ON_ERROR));
        try {
            $catalog = AdvisoryCatalog::load($path);
        } finally {
            unlink($path);
        }
        $inventory = $this->collectInventory('debian-fpm');
        [, $evaluation] = $this->evaluateInventory($inventory, $catalog);

        $statuses = [];
        foreach ($inventory['packages'] as $package) {
            $subjectId = 'package-' . substr(hash('sha256', $package['name'] . "\0" . $package['version'] . "\0" . ($package['architecture'] ?? '')), 0, 20);
            $statuses[$package['name']] = $this->assessmentForSubject($evaluation, 'CVE-2026-129474', $subjectId)['patch_status'] ?? null;
        }
        self::assertSame('potentially_affected', $statuses['php8.2-fpm'] ?? null);
        self::assertContains('not_affected', $statuses, 'a package without a rule still gets the answer of its branch');
    }

    public function test_a_runtime_version_that_contradicts_its_package_gets_no_answer_from_the_branch(): void
    {
        $inventory = $this->collectInventory('synthetic-debian-integrity');
        $change = static function (string $version) use ($inventory): array {
            foreach ($inventory['facts'] as $index => $fact) {
                if ($fact['key'] === 'worker.1.version') {
                    $inventory['facts'][$index]['value'] = $version;
                }
            }
            foreach ($inventory['workers'] as $index => $worker) {
                $inventory['workers'][$index]['version'] = $version;
            }

            return $inventory;
        };
        foreach (['8.2.35' => 'not_affected', '8.4.20' => 'unknown'] as $version => $expected) {
            [, $evaluation] = $this->evaluateInventory($change($version));
            $worker = $this->assessmentMap($evaluation)['CVE-2026-129474'];
            self::assertStringStartsWith('worker-', $worker['subject_id']);
            self::assertSame($expected, $worker['patch_status'], $version);
        }
    }

    public function test_apache_package_fix_does_not_prove_loaded_module_was_restarted(): void
    {
        [, $evaluation] = $this->evaluate('ubuntu-apache');
        $assessment = $this->assessmentMap($evaluation);

        self::assertSame('unknown', $assessment['CVE-2026-109618']['patch_status']);
        self::assertSame('unknown', $assessment['CVE-2026-109619']['patch_status']);
        self::assertStringContainsString('runtime version is unknown', $assessment['CVE-2026-109618']['rationale']);
    }

    public function test_noble_packages_are_ordered_against_the_sourced_ubuntu_builds(): void
    {
        $inventory = $this->collectInventory('ubuntu-apache');
        foreach ($inventory['packages'] as $package) {
            self::assertSame('8.3.6-0ubuntu0.24.04.13', $package['version']);
        }
        // The first builds whose changelog lists the CVE: .14 fixed the November advisories, .15 (USN-9888-1) the December ones.
        $sources = [
            'CVE-2026-126714' => ['8.3.6-0ubuntu0.24.04.14', '2026-11-19'],
            'CVE-2026-151113' => ['8.3.6-0ubuntu0.24.04.15', '2026-12-17'],
        ];
        $expectations = [
            '8.3.6-0ubuntu0.24.04.13' => ['CVE-2026-126714' => 'potentially_affected', 'CVE-2026-151113' => 'potentially_affected'],
            '8.3.6-0ubuntu0.24.04.14' => ['CVE-2026-126714' => 'verified_fixed', 'CVE-2026-151113' => 'potentially_affected'],
            '8.3.6-0ubuntu0.24.04.15' => ['CVE-2026-126714' => 'verified_fixed', 'CVE-2026-151113' => 'verified_fixed'],
        ];

        foreach ($expectations as $build => $expected) {
            $candidate = $inventory;
            foreach ($candidate['packages'] as $index => $package) {
                $candidate['packages'][$index]['version'] = $build;
            }
            [, $evaluation] = $this->evaluateInventory($candidate);

            foreach ($expected as $cve => $patchStatus) {
                $assessments = array_values(array_filter(
                    $evaluation['assessments'],
                    static fn(array $assessment): bool => str_starts_with($assessment['subject_id'], 'package-')
                        && str_starts_with($assessment['record_id'], 'assessment:' . $cve . ':'),
                ));
                [$fixed, $revision] = $sources[$cve];

                // php8.3-cli and libapache2-mod-php8.3 are both ordered against the build, citing its changelog.
                self::assertCount(2, $assessments, $build . ' ' . $cve);
                foreach ($assessments as $assessment) {
                    self::assertSame($patchStatus, $assessment['patch_status'], $build . ' ' . $cve);
                    self::assertStringContainsString(
                        'Source: https://changelogs.ubuntu.com/changelogs/pool/main/p/php8.3/php8.3_' . $fixed . '/changelog (revision ' . $revision . ';',
                        $assessment['rationale'],
                        $build . ' ' . $cve,
                    );
                }
            }
        }
    }

    public function test_bookworm_packages_are_ordered_against_the_sourced_debian_builds(): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        foreach ($inventory['packages'] as $package) {
            self::assertSame('8.2.35-1~deb12u1', $package['version']);
        }
        // The builds the tracker records: DLA-4916-1 fixed the November advisories, DLA-4993-1 the December ones.
        $revisions = ['CVE-2026-126714' => '2026-11-19', 'CVE-2026-151113' => '2026-12-17'];
        $expectations = [
            '8.2.35-1~deb12u1' => ['CVE-2026-126714' => 'potentially_affected', 'CVE-2026-151113' => 'potentially_affected'],
            '8.2.36-1~deb12u1' => ['CVE-2026-126714' => 'verified_fixed', 'CVE-2026-151113' => 'potentially_affected'],
            '8.2.37-1~deb12u1' => ['CVE-2026-126714' => 'verified_fixed', 'CVE-2026-151113' => 'verified_fixed'],
        ];

        foreach ($expectations as $build => $expected) {
            $candidate = $inventory;
            foreach ($candidate['packages'] as $index => $package) {
                $candidate['packages'][$index]['version'] = $build;
            }
            [, $evaluation] = $this->evaluateInventory($candidate);

            foreach ($expected as $cve => $patchStatus) {
                $assessments = array_values(array_filter(
                    $evaluation['assessments'],
                    static fn(array $assessment): bool => str_starts_with($assessment['subject_id'], 'package-')
                        && str_starts_with($assessment['record_id'], 'assessment:' . $cve . ':'),
                ));

                // php8.2-cli and php8.2-fpm are both ordered against the build, citing the tracker page of the CVE.
                self::assertCount(2, $assessments, $build . ' ' . $cve);
                foreach ($assessments as $assessment) {
                    self::assertSame($patchStatus, $assessment['patch_status'], $build . ' ' . $cve);
                    self::assertStringContainsString(
                        'Source: https://security-tracker.debian.org/tracker/' . $cve . ' (revision ' . $revisions[$cve] . ';',
                        $assessment['rationale'],
                        $build . ' ' . $cve,
                    );
                }
            }
        }
    }

    public function test_deleted_apache_module_state_is_bound_to_its_exact_module_subject(): void
    {
        $inventory = $this->collectInventoryWithMixedApacheModuleDeletion();
        $worker = $inventory['workers'][0];
        self::assertSame(
            ['/usr/lib/apache2/modules/libphp8.2.so', '/usr/lib/apache2/modules/libphp8.3.so'],
            $worker['apache_php_modules'],
        );
        self::assertSame(['/usr/lib/apache2/modules/libphp8.2.so'], $worker['apache_php_module_deleted_paths']);

        [, $evaluation] = $this->evaluateInventory($inventory);
        $assessmentsBySubject = [];
        foreach ($evaluation['assessments'] as $assessment) {
            if (str_starts_with($assessment['record_id'], 'assessment:CVE-2026-109618:apache-')) {
                $assessmentsBySubject[$assessment['subject_id']] = $assessment;
            }
        }

        $workerIdentity = 'apache-' . $worker['pid'] . '-' . ($worker['process_start_ticks_since_boot'] ?? 'unknown') . '-';
        self::assertStringContainsString('deleted executable', $assessmentsBySubject[$workerIdentity . '1']['rationale']);
        self::assertStringNotContainsString('deleted executable', $assessmentsBySubject[$workerIdentity . '2']['rationale']);
    }

    public function test_apache_risk_configuration_requests_investigation_without_claiming_a_fix(): void
    {
        [, $evaluation] = $this->evaluate('ubuntu-apache');
        $assessment = $this->assessmentMap($evaluation)['CVE-2026-115560'];

        self::assertSame('needs_investigation', $assessment['verdict']);
        self::assertSame('unknown', $assessment['patch_status']);
    }

    public function test_custom_apache_module_path_does_not_inherit_debian_configuration_root(): void
    {
        $inventory = $this->collectInventoryWithApacheModule('/opt/custom/libphp8.3.so');
        self::assertSame(['/opt/custom/libphp8.3.so'], $inventory['workers'][0]['apache_php_modules']);
        self::assertSame(
            'observed',
            $inventory['configuration_by_sapi']['apache2']['session.upload_progress.enabled']['state'],
        );

        [, $evaluation] = $this->evaluateInventory($inventory);
        $assessments = array_values(array_filter(
            $evaluation['assessments'],
            static fn(array $assessment): bool => str_starts_with(
                $assessment['record_id'],
                'assessment:CVE-2026-115560:apache-',
            ),
        ));

        self::assertCount(1, $assessments);
        self::assertSame('unknown', $assessments[0]['verdict']);
        self::assertSame('unknown', $assessments[0]['patch_status']);
    }

    public function test_unversioned_apache_module_without_verified_package_provenance_does_not_inherit_configuration(): void
    {
        $inventory = $this->collectInventoryWithApacheModule('/usr/lib/apache2/modules/libphp.so');
        self::assertFalse($inventory['workers'][0]['package_provenance']['verified']);

        [, $evaluation] = $this->evaluateInventory($inventory);
        $assessments = array_values(array_filter(
            $evaluation['assessments'],
            static fn(array $assessment): bool => str_starts_with(
                $assessment['record_id'],
                'assessment:CVE-2026-115560:apache-',
            ),
        ));

        self::assertCount(1, $assessments);
        self::assertSame('unknown', $assessments[0]['verdict']);
        self::assertSame('unknown', $assessments[0]['patch_status']);
    }

    public function test_versioned_apache_module_with_unverified_worker_namespace_does_not_inherit_host_configuration(): void
    {
        $inventory = $this->collectInventoryWithApacheNamespaceMismatch();
        $modulePath = '/usr/lib/apache2/modules/libphp8.2.so';
        self::assertFalse($inventory['workers'][0]['apache_namespace_verified'] ?? true);
        $apacheUploadSetting = $inventory['configuration_by_sapi']['apache2']['session.upload_progress.enabled'];
        $apacheUploadObservations = $apacheUploadSetting['observations'];
        self::assertNotEmpty($apacheUploadObservations);

        $inventory['workers'][0]['apache_php_modules'] = [$modulePath];
        foreach ($inventory['facts'] as &$fact) {
            if ($fact['key'] !== 'worker.1.apache_php_modules') {
                continue;
            }
            $fact['value'] = [$modulePath];
        }
        unset($fact);

        [, $evaluation] = $this->evaluateInventory($inventory);
        $apacheAssessments = array_values(array_filter(
            $evaluation['assessments'],
            static fn(array $assessment): bool => str_starts_with(
                $assessment['record_id'],
                'assessment:CVE-2026-115560:apache-',
            ),
        ));

        self::assertCount(1, $apacheAssessments);
        self::assertSame('unknown', $apacheAssessments[0]['verdict']);
        self::assertSame('unknown', $apacheAssessments[0]['patch_status']);
        self::assertStringContainsString('Package provenance: unknown.', $apacheAssessments[0]['rationale']);
        self::assertStringNotContainsString('Package: libapache2-mod-php8.2 ', $apacheAssessments[0]['rationale']);
        $subjectId = $apacheAssessments[0]['subject_id'];
        $facts = $this->factMap($evaluation);
        $basis = $facts['advisory.CVE-2026-115560.' . $subjectId . '.assessment_basis'];
        self::assertIsArray($basis);
        self::assertSame([], $basis['configuration_fact_ids']);
    }

    public function test_fpm_configuration_is_not_attributed_when_worker_root_differs(): void
    {
        $inventory = $this->collectInventoryWithFpmNamespaceMismatch();
        $worker = $inventory['workers'][0];
        self::assertFalse($worker['worker_namespace_verified']);
        self::assertNull($worker['version']);

        [, $evaluation] = $this->evaluateInventory($inventory);
        $assessment = $this->assessmentForSubject($evaluation, 'CVE-2026-115560', $worker['id']);
        self::assertIsArray($assessment);
        self::assertNotSame('verified_fixed', $assessment['patch_status']);
        self::assertStringContainsString('Runtime version: unknown.', $assessment['rationale']);
        self::assertStringContainsString('Package provenance: unknown.', $assessment['rationale']);
        self::assertFalse($worker['package_provenance']['verified']);

        $facts = $this->factMap($evaluation);
        $basis = $facts['advisory.CVE-2026-115560.' . $worker['id'] . '.assessment_basis'];
        self::assertIsArray($basis);
        self::assertSame([], $basis['configuration_fact_ids']);
    }

    public function test_fpm_pool_worker_does_not_inherit_runtime_or_package_from_unverified_parent_namespace(): void
    {
        $inventory = $this->collectInventoryWithFpmPoolNamespaceMismatch();
        $poolWorker = $this->fpmPoolWorker($inventory, 'www');

        self::assertFalse($poolWorker['worker_namespace_verified']);
        self::assertNull($poolWorker['version']);
        $masterPid = $poolWorker['parent_pid'];
        self::assertIsInt($masterPid);
        $masterWorker = null;
        foreach ($inventory['workers'] as $worker) {
            if ($worker['pid'] === $masterPid) {
                $masterWorker = $worker;
                break;
            }
        }
        self::assertIsArray($masterWorker);
        self::assertSame('8.3.36', $masterWorker['version']);

        [, $evaluation] = $this->evaluateInventory($inventory);
        $assessment = $this->assessmentForSubject($evaluation, 'CVE-2026-115560', $poolWorker['id']);
        self::assertIsArray($assessment);
        self::assertStringContainsString('Runtime version: unknown.', $assessment['rationale']);
        self::assertStringContainsString('Package provenance: unknown.', $assessment['rationale']);
    }

    public function test_non_debian_apache_module_layout_does_not_inherit_debian_configuration_root(): void
    {
        $modulePath = '/usr/lib/apache2/modules/libphp8.3.so';
        $inventory = $this->collectInventoryWithApacheModule($modulePath, 'alpine');
        self::assertSame('alpine', $inventory['distribution']);
        self::assertSame([$modulePath], $inventory['workers'][0]['apache_php_modules']);

        [, $evaluation] = $this->evaluateInventory($inventory);
        $assessments = array_values(array_filter(
            $evaluation['assessments'],
            static fn(array $assessment): bool => str_starts_with(
                $assessment['record_id'],
                'assessment:CVE-2026-115560:apache-',
            ),
        ));

        self::assertCount(1, $assessments);
        self::assertSame('unknown', $assessments[0]['verdict']);
        self::assertSame('unknown', $assessments[0]['patch_status']);
    }

    public function test_unversioned_apache_module_resolves_package_identity_via_dpkg_provenance_without_claiming_a_fix(): void
    {
        [$inventory, $evaluation] = $this->evaluate('synthetic-debian-apache-integrity');
        $worker = $inventory['workers'][0];
        self::assertSame('apache', $worker['kind']);
        self::assertSame(['/usr/lib/apache2/modules/libphp.so'], $worker['apache_php_modules']);
        self::assertTrue($worker['package_provenance']['verified']);

        $assessment = $this->assessmentMap($evaluation);

        // The filename alone cannot identify the module's package or version, so no patch
        // status is ever claimed from it; only the evidence cited in the rationale improves.
        self::assertSame('unknown', $assessment['CVE-2026-109618']['patch_status']);
        self::assertStringContainsString('Package: libapache2-mod-php8.2 8.2.35-1~deb12u1.', $assessment['CVE-2026-109618']['rationale']);
        self::assertSame('needs_investigation', $assessment['CVE-2026-115560']['verdict']);
        self::assertSame('unknown', $assessment['CVE-2026-115560']['patch_status']);
    }

    public function test_deleted_fpm_worker_and_package_runtime_conflict_stay_unknown(): void
    {
        [, $deletedEvaluation] = $this->evaluate('deleted-worker');
        [, $conflictEvaluation] = $this->evaluate('debian-fpm-runtime-conflict');

        self::assertSame('unknown', $this->assessmentMap($deletedEvaluation)['CVE-2026-109618']['patch_status']);
        self::assertSame('unknown', $this->assessmentMap($conflictEvaluation)['CVE-2026-109618']['patch_status']);
    }

    public function test_cve_115560_suspicious_config_requests_investigation_from_suspicious_observations(): void
    {
        [$suspiciousInventory, $suspiciousEvaluation] = $this->evaluate('cve115560-config');
        $suspiciousPoolWorker = $this->fpmPoolWorker($suspiciousInventory, 'www');
        [, $conflictingEvaluation] = $this->evaluate('configuration-conflict');
        $suspicious = $this->assessmentForSubject($suspiciousEvaluation, 'CVE-2026-115560', $suspiciousPoolWorker['id']);
        $conflicting = $this->assessmentMap($conflictingEvaluation)['CVE-2026-115560'];

        self::assertIsArray($suspicious);
        self::assertSame('needs_investigation', $suspicious['verdict']);
        self::assertSame('unknown', $suspicious['patch_status']);
        self::assertSame('needs_investigation', $conflicting['verdict']);
        self::assertSame('unknown', $conflicting['patch_status']);
        self::assertStringContainsString('precedence', $conflicting['rationale']);
    }

    public function test_cve_115560_keeps_positive_fpm_risk_when_unrelated_config_discovery_is_incomplete(): void
    {
        $fixtureRoot = dirname(__DIR__) . '/fixtures/runtime/cve115560-config';
        $temporaryRoot = sys_get_temp_dir() . '/pra-fpm-risk-incomplete-config-' . bin2hex(random_bytes(8));
        $this->copyDirectory($fixtureRoot, $temporaryRoot);
        self::assertTrue(symlink('/unavailable/configuration-root', $temporaryRoot . '/etc/php'));

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($temporaryRoot),
                $temporaryRoot,
                '2026-10-27T00:00:00Z',
            ))->collect();
            $uploadSetting = $inventory['configuration_by_sapi']['fpm']['session.upload_progress.enabled'];
            $serializeSetting = $inventory['configuration_by_sapi']['fpm']['session.serialize_handler'];
            self::assertSame('unknown', $uploadSetting['state']);
            self::assertSame('unknown', $serializeSetting['state']);
            self::assertNotEmpty($uploadSetting['observations']);
            self::assertNotEmpty($serializeSetting['observations']);

            $poolWorker = $this->fpmPoolWorker($inventory, 'www');
            [, $evaluation] = $this->evaluateInventory($inventory);
            $assessment = $this->assessmentForSubject($evaluation, 'CVE-2026-115560', $poolWorker['id']);

            self::assertIsArray($assessment);
            self::assertSame('needs_investigation', $assessment['verdict']);
            self::assertSame('unknown', $assessment['patch_status']);
        } finally {
            $this->removeDirectory($temporaryRoot);
        }
    }

    public function test_cve_115560_configuration_is_bound_to_the_exact_fpm_runtime_path(): void
    {
        $inventory = $this->collectInventory('cve115560-config');
        $localWorker = $this->fpmPoolWorker($inventory, 'www');
        $localSubjectId = $localWorker['id'];
        $systemWorker = $this->fpmParentWorker($inventory, $localWorker);
        $systemWorker['id'] = 'worker-124-12345';
        $systemWorker['pid'] = 124;
        $systemWorker['process_name'] = 'php-fpm8.2';
        $systemWorker['executable_path'] = '/usr/sbin/php-fpm8.2';
        $inventory['workers'][] = $systemWorker;

        [, $evaluation] = $this->evaluateInventory($inventory);
        /** @var RuntimeAuditReport $report */
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);
        $advisoryAssessments = array_values(array_filter(
            $evaluation['assessments'],
            static fn(array $assessment): bool => str_starts_with($assessment['record_id'], 'assessment:CVE-2026-115560:'),
        ));
        $localAssessment = $this->assessmentForSubject($evaluation, 'CVE-2026-115560', $localSubjectId);
        $systemAssessment = $this->assessmentForSubject($evaluation, 'CVE-2026-115560', 'worker-124-12345');

        self::assertNotEmpty($advisoryAssessments);
        self::assertIsArray($localAssessment);
        self::assertIsArray($systemAssessment);
        self::assertSame('needs_investigation', $localAssessment['verdict']);
        self::assertSame('unknown', $systemAssessment['verdict']);
        self::assertSame('unknown', $systemAssessment['patch_status']);
        self::assertSame([], $systemAssessment['patch_evidence_ids']);
        self::assertNotEmpty($report['records']);

        $facts = $this->factMap($evaluation);
        $factsById = [];
        foreach ($evaluation['facts'] as $fact) {
            $factsById[$fact['fact_id']] = $fact;
        }
        $localBasis = $facts['advisory.CVE-2026-115560.' . $localSubjectId . '.assessment_basis'];
        $systemBasis = $facts['advisory.CVE-2026-115560.worker-124-12345.assessment_basis'];
        self::assertIsArray($localBasis);
        self::assertIsArray($systemBasis);
        $configurationFactIds = $localBasis['configuration_fact_ids'];
        self::assertIsArray($configurationFactIds);
        self::assertCount(2, $configurationFactIds);
        $localWorkerFactPrefix = null;
        foreach ($inventory['facts'] as $fact) {
            if (!str_starts_with($fact['key'], 'worker.')
                || !str_ends_with($fact['key'], '.id')
                || $fact['value'] !== $localSubjectId) {
                continue;
            }

            $localWorkerFactPrefix = substr($fact['key'], 0, -strlen('.id'));
            break;
        }
        self::assertIsString($localWorkerFactPrefix);
        self::assertSame('fact.' . $localWorkerFactPrefix . '.executable_path', $localBasis['runtime_path_fact_id']);
        self::assertSame([], $systemBasis['configuration_fact_ids']);
        foreach ($configurationFactIds as $configurationFactId) {
            self::assertIsString($configurationFactId);
            $configurationFact = $factsById[$configurationFactId] ?? null;
            self::assertIsArray($configurationFact);
            self::assertStringStartsWith('configuration.target.', $configurationFact['key']);
            self::assertStringContainsString('.fpm.', $configurationFact['key']);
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
                self::assertSame('/usr/local/etc', $observation['configuration_root']);
            }
        }
        self::assertContains(
            '/usr/local/etc/php-fpm.d/zz-security.conf',
            $inventory['configuration_by_sapi']['fpm']['session.upload_progress.enabled']['files'],
        );
        self::assertContains(
            '/usr/local/etc/php-fpm.d/zz-security.conf',
            $inventory['configuration_by_sapi']['fpm']['session.serialize_handler']['files'],
        );
    }

    public function test_patch_advisory_applicability_requires_verified_vendor_runtime_evidence(): void
    {
        $vulnerableInventory = $this->collectInventory('synthetic-debian-integrity');
        $vulnerableInventory['workers'][0]['version'] = '8.2.34';
        $vulnerableInventory['workers'][0]['package_provenance']['package_version'] = '8.2.34-1~deb12u1';
        foreach ($vulnerableInventory['packages'] as &$package) {
            if ($package['name'] === 'php8.2-fpm') {
                $package['version'] = '8.2.34-1~deb12u1';
            }
        }
        unset($package);
        foreach ($vulnerableInventory['facts'] as &$fact) {
            $key = $fact['key'] ?? null;
            if ($key === 'worker.1.version') {
                $fact['value'] = '8.2.34';
            }
            if ($key === 'package.1.version') {
                $fact['value'] = '8.2.34-1~deb12u1';
            }
        }
        unset($fact);
        [, $vulnerableEvaluation] = $this->evaluateInventory($vulnerableInventory);
        $fixedInventory = $this->collectInventory('synthetic-debian-integrity');
        [, $fixedEvaluation] = $this->evaluateInventory($fixedInventory);
        $unverifiedInventory = $this->collectInventory('debian-fpm');
        [, $unverifiedEvaluation] = $this->evaluateInventory($unverifiedInventory);
        $vulnerableFacts = $this->factMap($vulnerableEvaluation);
        $fixedFacts = $this->factMap($fixedEvaluation);
        $unverifiedFacts = $this->factMap($unverifiedEvaluation);

        $vulnerableSubjectId = $vulnerableInventory['workers'][0]['id'];
        $fixedSubjectId = $fixedInventory['workers'][0]['id'];
        $unverifiedSubjectId = $unverifiedInventory['workers'][0]['id'];
        self::assertIsString($vulnerableSubjectId);
        self::assertSame('true', $vulnerableFacts['advisory.CVE-2026-109618.' . $vulnerableSubjectId . '.applicability']);
        self::assertSame('true', $vulnerableFacts['advisory.CVE-2026-109619.' . $vulnerableSubjectId . '.applicability']);
        self::assertSame('false', $fixedFacts['advisory.CVE-2026-109618.' . $fixedSubjectId . '.applicability']);
        self::assertSame('false', $fixedFacts['advisory.CVE-2026-109619.' . $fixedSubjectId . '.applicability']);
        self::assertSame('unknown', $unverifiedFacts['advisory.CVE-2026-109618.' . $unverifiedSubjectId . '.applicability']);
        self::assertSame('unknown', $unverifiedFacts['advisory.CVE-2026-109619.' . $unverifiedSubjectId . '.applicability']);
    }

    public function test_cve_115560_applicability_keeps_runtime_application_condition_unknown(): void
    {
        [$inactiveInventory, $inactiveEvaluation] = $this->evaluate('debian-fpm');
        [$configurationInventory, $configurationEvaluation] = $this->evaluate('cve115560-config');
        $otherSerializerInventory = $this->collectInventory('cve115560-config');
        $otherSerializer = &$otherSerializerInventory['configuration_by_sapi']['fpm']['session.serialize_handler'];
        $otherSerializer['value'] = 'php';
        foreach ($otherSerializer['observations'] as &$observation) {
            $observation['value'] = 'php';
        }
        unset($observation);
        [, $otherSerializerEvaluation] = $this->evaluateInventory($otherSerializerInventory);
        $inactiveFacts = $this->factMap($inactiveEvaluation);
        $configurationFacts = $this->factMap($configurationEvaluation);
        $otherSerializerFacts = $this->factMap($otherSerializerEvaluation);
        $inactiveAssessment = $this->assessmentMap($inactiveEvaluation)['CVE-2026-115560'];

        self::assertSame('unknown', $inactiveFacts['advisory.CVE-2026-115560.' . $inactiveInventory['workers'][0]['id'] . '.applicability']);
        self::assertSame('unknown', $configurationFacts['advisory.CVE-2026-115560.' . $configurationInventory['workers'][0]['id'] . '.applicability']);
        self::assertSame('unknown', $otherSerializerFacts['advisory.CVE-2026-115560.' . $otherSerializerInventory['workers'][0]['id'] . '.applicability']);
        self::assertStringContainsString('per-directory overrides', $inactiveAssessment['rationale']);
    }

    public function test_cve_115560_distinct_fpm_pools_are_correlated_by_shared_store_not_merged(): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        $inventory['configuration_by_sapi']['fpm']['session.upload_progress.enabled']['observations'][] = [
            'value' => '1',
            'file' => '/etc/php/8.2/fpm/pool.d/risky.conf',
            'context' => 'pool:risky',
            'configuration_root' => '/etc/php/8.2/fpm',
        ];
        $inventory['configuration_by_sapi']['fpm']['session.serialize_handler']['observations'][] = [
            'value' => 'php_binary',
            'file' => '/etc/php/8.2/fpm/pool.d/other.conf',
            'context' => 'pool:other',
            'configuration_root' => '/etc/php/8.2/fpm',
        ];

        [, $evaluation] = $this->evaluateInventory($inventory);
        $assessment = $this->assessmentMap($evaluation)['CVE-2026-115560'];

        // Distinct pools are still never merged into one same-context writer. They are, however,
        // pools of one install with no save_path, so they may share its default session store
        // (the advisory: separate pools do not imply separate storage). That shared-store
        // correlation, not a merged context, is what raises the investigation.
        self::assertSame('needs_investigation', $assessment['verdict']);
        self::assertSame('unknown', $assessment['patch_status']);
        self::assertStringContainsString('appear to share one default session location', $assessment['rationale']);
        self::assertStringNotContainsString('contain upload progress enabled and a serialization handler named', $assessment['rationale']);
    }

    public function test_unnamed_fpm_master_does_not_inherit_named_pool_configuration(): void
    {
        $inventory = $this->collectInventory('cve115560-config');
        $poolWorker = $this->fpmPoolWorker($inventory, 'www');
        $master = $this->fpmParentWorker($inventory, $poolWorker);
        self::assertNull($master['fpm_pool_name']);
        self::assertSame($master['pid'], $poolWorker['parent_pid']);

        [, $evaluation] = $this->evaluateInventory($inventory);
        $masterAssessment = $this->assessmentForSubject($evaluation, 'CVE-2026-115560', $master['id']);
        $poolAssessment = $this->assessmentForSubject($evaluation, 'CVE-2026-115560', $poolWorker['id']);

        self::assertIsArray($masterAssessment);
        self::assertSame('unknown', $masterAssessment['verdict']);
        self::assertIsArray($poolAssessment);
        self::assertSame('needs_investigation', $poolAssessment['verdict']);
    }

    public function test_cve_115560_deleted_apache_module_keeps_its_configuration_root(): void
    {
        $inventory = $this->collectInventory('ubuntu-apache');
        $deleted = $inventory;
        foreach ($deleted['workers'] as $index => $worker) {
            if ($worker['kind'] === 'apache') {
                // libphp replaced on disk without an Apache restart.
                $deleted['workers'][$index]['apache_php_module_deleted'] = true;
                $deleted['workers'][$index]['apache_php_module_deleted_paths'] = $worker['apache_php_modules'];
            }
        }

        foreach ([$inventory, $deleted] as $candidate) {
            [, $evaluation] = $this->evaluateInventory($candidate);
            $apacheAssessments = array_values(array_filter(
                $evaluation['assessments'],
                static fn(array $assessment): bool => str_starts_with($assessment['subject_id'], 'apache-')
                    && str_starts_with($assessment['record_id'], 'assessment:CVE-2026-115560:'),
            ));
            self::assertNotSame([], $apacheAssessments);
            foreach ($apacheAssessments as $assessment) {
                // The configuration finding does not depend on whether the mapped module still exists.
                self::assertSame('needs_investigation', $assessment['verdict']);
                $exposure = array_values(array_filter(
                    $evaluation['facts'],
                    static fn(array $fact): bool => $fact['key'] === 'advisory.CVE-2026-115560.' . $assessment['subject_id'] . '.configuration_exposure',
                ));
                self::assertCount(1, $exposure);
            }
        }
    }

    public function test_cve_115560_fpm_master_is_correlated_with_its_pools_sharing_one_store(): void
    {
        $shared = $this->withFpmPoolSessionStores($this->collectInventory('cve115560-config'), '/var/lib/php/pra-shared-sessions', '/var/lib/php/pra-shared-sessions');
        $master = $this->fpmParentWorker($shared, $this->fpmPoolWorker($shared, 'www'));
        self::assertNull($master['fpm_pool_name']);
        self::assertTrue($master['worker_namespace_verified']);

        // Only the writer and reader pools carry session directives; the master's own global
        // context has none, but its pools share one store with different serializers.
        [, $evaluation] = $this->evaluateInventory($shared);
        $assessment = $this->assessmentForSubject($evaluation, 'CVE-2026-115560', $master['id']);
        self::assertIsArray($assessment);
        self::assertSame('needs_investigation', $assessment['verdict']);
        self::assertStringContainsString('configure the same session store', $assessment['rationale']);

        // Each pool with its own store: nothing is shared, so the master stays unknown.
        $isolated = $this->withFpmPoolSessionStores($this->collectInventory('cve115560-config'), '/var/lib/php/pra-writer-sessions', '/var/lib/php/pra-reader-sessions');
        [, $evaluation] = $this->evaluateInventory($isolated);
        $assessment = $this->assessmentForSubject($evaluation, 'CVE-2026-115560', $master['id']);
        self::assertIsArray($assessment);
        self::assertSame('unknown', $assessment['verdict']);
    }

    /**
     * @param array<string, array<string, string|list<string>>> $pools
     * @param array<string, array{string, string}> $expected verdict and configuration exposure by pool
     */
    #[DataProvider('poolsAndTheirSessionStores')]
    public function test_cve_115560_a_pool_is_only_judged_by_its_own_session_store(array $pools, array $expected, string $root = '/usr/local/etc'): void
    {
        $inventory = $this->withFpmPools($this->collectInventory('cve115560-config'), $pools, $root);
        if ($root === '/etc/php/8.2/fpm') {
            $inventory['workers'] = array_map(static fn(array $worker): array => [...$worker, 'executable_path' => '/usr/sbin/php-fpm8.2'], $inventory['workers']);
        }
        $template = $this->fpmPoolWorker($inventory, 'www');
        foreach (array_keys($expected) as $index => $pool) {
            if ($pool !== 'www') {
                $inventory['workers'][] = [...$template, 'id' => 'worker-' . (900 + $index) . '-1', 'pid' => 900 + $index, 'fpm_pool_name' => $pool];
            }
        }

        [, $evaluation] = $this->evaluateInventory($inventory);
        $facts = array_column($evaluation['facts'], 'value', 'key');
        $actual = [];
        foreach (array_keys($expected) as $pool) {
            $worker = $this->fpmPoolWorker($inventory, $pool);
            $assessment = $this->assessmentForSubject($evaluation, 'CVE-2026-115560', $worker['id']);
            self::assertIsArray($assessment);
            $exposure = $facts['advisory.CVE-2026-115560.' . $worker['id'] . '.configuration_exposure'];
            self::assertIsArray($exposure);
            $actual[$pool] = [$assessment['verdict'], $exposure['state']];
        }
        self::assertSame($expected, $actual);
    }

    /** @return iterable<string, array{array<string, array<string, string|list<string>>>, array<string, array{string, string}>}> */
    public static function poolsAndTheirSessionStores(): iterable
    {
        $marked = ['needs_investigation', 'needs_investigation'];
        $unknown = ['unknown', 'unknown'];
        $enabled = ['session.upload_progress.enabled' => 'on'];
        $php = ['session.serialize_handler' => 'php'];
        $phpSerialize = ['session.serialize_handler' => 'php_serialize'];
        $shared = ['session.save_path' => '/srv/shared'];
        $own = ['session.save_path' => '/srv/own'];
        $two = ['writer' => $enabled + $php + $shared, 'reader' => $phpSerialize + $shared];

        yield 'without settings of its own, beside two pools that share a store' => [
            $two,
            ['www' => $unknown, 'writer' => $marked, 'reader' => $marked],
        ];
        yield 'with its own store' => [
            $two + ['www' => $php + $own],
            ['www' => $unknown, 'writer' => $marked, 'reader' => $marked],
        ];
        // Beside an affected pool, a pool never gets the state that sounds harmless.
        yield 'with its own store and upload progress disabled' => [
            $two + ['www' => ['session.upload_progress.enabled' => 'off'] + $php + $own],
            ['www' => $unknown, 'writer' => $marked, 'reader' => $marked],
        ];
        yield 'with upload progress disabled and no affected pool beside it' => [
            ['www' => ['session.upload_progress.enabled' => 'off'] + $php + $own, 'writer' => $enabled + $php + $shared],
            ['www' => ['unknown', 'not_observed'], 'writer' => $unknown],
        ];
        yield 'in the shared store, with two values for the serializer' => [
            $two + ['www' => ['session.serialize_handler' => ['php', 'php_serialize']] + $shared],
            ['www' => $marked, 'writer' => $marked, 'reader' => $marked],
        ];
        yield 'in the shared store, with two inherited values for the serializer' => [
            $two + ['www' => $shared, 'global' => ['session.serialize_handler' => ['php', 'php_serialize']]],
            ['www' => $marked, 'writer' => $marked, 'reader' => $marked],
        ];
        yield 'with two values for the store, one of them shared' => [
            $two + ['www' => $php + ['session.save_path' => ['/srv/own', '/srv/shared']]],
            ['www' => $marked, 'writer' => $marked, 'reader' => $marked],
        ];
        yield 'with two values for the save handler, one of them for the shared store' => [
            $two + ['www' => $php + $shared + ['session.save_handler' => ['redis', 'files']]],
            ['www' => $marked, 'writer' => $marked, 'reader' => $marked],
        ];
        yield 'with its own store and two values for the serializer' => [
            $two + ['www' => ['session.serialize_handler' => ['php', 'php_serialize']] + $own],
            ['www' => $unknown, 'writer' => $marked, 'reader' => $marked],
        ];
        yield 'in the shared store' => [
            $two + ['www' => $php + $shared],
            ['www' => $marked, 'writer' => $marked, 'reader' => $marked],
        ];
        yield 'without settings of its own, in the default store of an affected pool' => [
            ['writer' => $enabled + $phpSerialize + ['session.save_handler' => 'files']],
            ['www' => $marked],
        ];
        yield 'with a setting that leaves it in the default store of an affected pool' => [
            ['writer' => $enabled + $php, 'www' => $phpSerialize],
            ['www' => $marked, 'writer' => $marked],
        ];
        yield 'without settings of its own, in the store that the global settings share with a pool' => [
            ['global' => $phpSerialize + $shared, 'writer' => $enabled + $php],
            ['www' => $marked, 'writer' => $marked],
        ];
        yield 'with its own store, while the global settings share one with a pool' => [
            ['global' => $phpSerialize + $shared, 'writer' => $enabled + $php, 'www' => $own],
            ['www' => $unknown, 'writer' => $marked],
        ];
        // Without a path, PHP keeps the sessions of this install in its temporary folder.
        $temporary = ['session.save_path' => '/tmp'];
        $packaged = ['session.save_path' => '/var/lib/php/sessions'];
        yield 'without settings of its own, beside two pools that share /tmp' => [
            ['writer' => $enabled + $php + $temporary, 'reader' => $phpSerialize + $temporary],
            ['www' => $marked, 'writer' => $marked, 'reader' => $marked],
        ];
        yield 'in /tmp, beside two pools that share the default store' => [
            ['writer' => $enabled + $php, 'reader' => $phpSerialize, 'www' => $temporary],
            ['www' => $marked, 'writer' => $marked, 'reader' => $marked],
        ];
        yield 'on Debian with an empty path of its own, beside two pools that share /tmp' => [
            ['writer' => $enabled + $php + $temporary, 'reader' => $phpSerialize + $temporary, 'www' => ['session.save_path' => '']],
            ['www' => $marked, 'writer' => $marked, 'reader' => $marked],
            '/etc/php/8.2/fpm',
        ];
        yield 'on Debian in /tmp, beside two pools with an empty path' => [
            ['writer' => $enabled + $php + ['session.save_path' => ''], 'reader' => $phpSerialize + ['session.save_path' => ''], 'www' => $temporary],
            ['www' => $marked, 'writer' => $marked, 'reader' => $marked],
            '/etc/php/8.2/fpm',
        ];
        yield 'on Debian in /tmp, beside two pools without a path' => [
            ['writer' => $enabled + $php, 'reader' => $phpSerialize, 'www' => $temporary],
            ['www' => $unknown, 'writer' => $marked, 'reader' => $marked],
            '/etc/php/8.2/fpm',
        ];
        yield 'on Debian in a folder of its own, beside two pools with an empty path' => [
            ['writer' => $enabled + $php + ['session.save_path' => ''], 'reader' => $phpSerialize + ['session.save_path' => ''], 'www' => ['session.save_path' => '/srv/own']],
            ['www' => $unknown, 'writer' => $marked, 'reader' => $marked],
            '/etc/php/8.2/fpm',
        ];
        // Two addresses can name one server: localhost and 127.0.0.1, other options, a name and its IP.
        $server = ['session.save_handler' => 'redis', 'session.save_path' => 'redacted:tcp:0123456789abcdef'];
        $otherAddress = ['session.save_handler' => 'Redis', 'session.save_path' => 'redacted:tcp:fedcba9876543210'];
        yield 'on a session server, beside two pools with another address' => [
            ['writer' => $enabled + $php + $server, 'reader' => $phpSerialize + $server, 'www' => $otherAddress],
            ['www' => $marked, 'writer' => $marked, 'reader' => $marked],
        ];
        yield 'on a session server, beside two pools with its socket' => [
            ['writer' => $enabled + $php + ['session.save_path' => '/run/redis.sock'] + $server, 'reader' => $phpSerialize + ['session.save_path' => '/run/redis.sock'] + $server, 'www' => $otherAddress],
            ['www' => $marked, 'writer' => $marked, 'reader' => $marked],
        ];
        yield 'on another kind of session server' => [
            ['writer' => $enabled + $php + $server, 'reader' => $phpSerialize + $server, 'www' => ['session.save_handler' => 'memcached'] + $otherAddress],
            ['www' => $unknown, 'writer' => $marked, 'reader' => $marked],
        ];
        yield 'in a folder, beside two pools on a session server' => [
            ['writer' => $enabled + $php + $server, 'reader' => $phpSerialize + $server, 'www' => ['session.save_path' => '/srv/own']],
            ['www' => $unknown, 'writer' => $marked, 'reader' => $marked],
        ];
        $folder = ['session.save_path' => 'redacted:opaque:0123456789abcdef'];
        yield 'in a folder whose name is not shown, beside two pools with another one' => [
            ['writer' => $enabled + $php + $folder, 'reader' => $phpSerialize + $folder, 'www' => ['session.save_path' => 'redacted:opaque:fedcba9876543210']],
            ['www' => $unknown, 'writer' => $marked, 'reader' => $marked],
        ];
        yield 'in a folder of its own, beside two pools that share the default store' => [
            ['writer' => $enabled + $php, 'reader' => $phpSerialize, 'www' => ['session.save_path' => '/srv/own']],
            ['www' => $unknown, 'writer' => $marked, 'reader' => $marked],
        ];
        yield 'on Debian without settings of its own, beside two pools that share /tmp' => [
            ['writer' => $enabled + $php + $temporary, 'reader' => $phpSerialize + $temporary],
            ['www' => $unknown, 'writer' => $marked, 'reader' => $marked],
            '/etc/php/8.2/fpm',
        ];
        yield 'on Debian without settings of its own, beside two pools that share the packaged folder' => [
            ['writer' => $enabled + $php + $packaged, 'reader' => $phpSerialize + $packaged],
            ['www' => $marked, 'writer' => $marked, 'reader' => $marked],
            '/etc/php/8.2/fpm',
        ];
        yield 'in the default store of another handler, beside two pools that share /tmp' => [
            ['writer' => $enabled + $php + $temporary, 'reader' => $phpSerialize + $temporary, 'www' => ['session.save_handler' => 'redis']],
            ['www' => $unknown, 'writer' => $marked, 'reader' => $marked],
        ];
        // PHP-FPM reads [WWW] and [www] as one pool.
        yield 'spelled differently, in the shared store' => [
            $two + ['WWW' => $shared],
            ['www' => $marked],
        ];
        yield 'spelled differently, with its own store' => [
            $two + ['WWW' => $own],
            ['www' => $unknown],
        ];
        yield 'with two spellings, which are not merged here' => [
            $two + ['WWW' => $own, 'www' => $php + $own],
            ['www' => $marked],
        ];
    }

    public function test_cve_115560_a_pool_whose_section_was_not_read_is_judged_by_its_whole_folder(): void
    {
        $disabled = ['global' => ['session.upload_progress.enabled' => 'off', 'session.serialize_handler' => 'php']];
        $writer = ['session.upload_progress.enabled' => 'on', 'session.serialize_handler' => 'php', 'session.save_path' => '/srv/shared'];
        $reader = ['session.serialize_handler' => 'php_serialize', 'session.save_path' => '/srv/shared'];
        $inventory = $this->withFpmPools($this->collectInventory('cve115560-config'), $disabled + ['writer' => $writer, 'reader' => $reader]);
        $worker = $this->fpmPoolWorker($inventory, 'www');

        $otherInstall = [['configuration_root' => '/etc/php/8.3/fpm', 'name' => 'www']];
        foreach ([['unknown', $inventory['fpm_pools']], ['needs_investigation', []], ['needs_investigation', $otherInstall]] as [$expected, $readPools]) {
            $inventory['fpm_pools'] = $readPools;
            [, $evaluation] = $this->evaluateInventory($inventory);
            $facts = array_column($evaluation['facts'], 'value', 'key');
            $exposure = $facts['advisory.CVE-2026-115560.' . $worker['id'] . '.configuration_exposure'];
            self::assertIsArray($exposure);
            self::assertSame($expected, $exposure['state']);
        }
    }

    /**
     * @param array<string, string> $own
     * @param array<string, string> $other
     */
    #[DataProvider('storesOfAnotherPhpVersion')]
    public function test_cve_115560_a_pool_is_only_marked_for_another_php_version_when_both_name_one_store(array $own, array $other, string $expected): void
    {
        $inventory = $this->withFpmPools($this->collectInventory('cve115560-config'), ['www' => $own]);
        $elsewhere = $this->withFpmPools($inventory, [
            'writer' => $other + ['session.upload_progress.enabled' => 'on', 'session.serialize_handler' => 'php'],
            'reader' => $other + ['session.serialize_handler' => 'php_serialize'],
        ], '/etc/php/7.4/fpm');
        foreach (['session.upload_progress.enabled', 'session.serialize_handler', 'session.save_handler', 'session.save_path'] as $setting) {
            $inventory['configuration_by_sapi']['fpm'][$setting]['observations'] = [
                ...$inventory['configuration_by_sapi']['fpm'][$setting]['observations'],
                ...$elsewhere['configuration_by_sapi']['fpm'][$setting]['observations'],
            ];
        }
        $worker = $this->fpmPoolWorker($inventory, 'www');

        [, $evaluation] = $this->evaluateInventory($inventory);
        $exposure = array_column($evaluation['facts'], 'value', 'key')['advisory.CVE-2026-115560.' . $worker['id'] . '.configuration_exposure'];
        self::assertIsArray($exposure);
        self::assertSame($expected, $exposure['state']);
    }

    /** @return iterable<string, array{array<string, string>, array<string, string>, string}> */
    public static function storesOfAnotherPhpVersion(): iterable
    {
        $server = static fn(string $digest): array => ['session.save_handler' => 'redis', 'session.save_path' => 'redacted:tcp:' . $digest];
        yield 'one address' => [$server('0123456789abcdef'), $server('0123456789abcdef'), 'needs_investigation'];
        yield 'two addresses' => [$server('0123456789abcdef'), $server('fedcba9876543210'), 'unknown'];
        yield 'one folder' => [['session.save_path' => '/srv/shared'], ['session.save_path' => '/srv/shared/'], 'needs_investigation'];
        yield 'two folders' => [['session.save_path' => '/srv/own'], ['session.save_path' => '/srv/shared'], 'unknown'];
        yield '/tmp beside an empty path' => [['session.save_path' => '/tmp'], ['session.save_path' => ''], 'unknown'];
    }

    public function test_the_fpm_master_is_assessed_before_its_pool_workers(): void
    {
        $inventory = $this->withFpmPoolSessionStores($this->collectInventory('cve115560-config'), '/srv/shared', '/srv/shared');
        $poolWorker = $this->fpmPoolWorker($inventory, 'www');
        $master = $this->fpmParentWorker($inventory, $poolWorker);
        $workers = [];
        for ($pid = 1; $pid <= 14; ++$pid) {
            // Process ids start again from the lowest free one, so a worker can have a lower one than the master.
            $workers[] = [...$poolWorker, 'id' => 'worker-' . $pid . '-9', 'pid' => $pid];
        }
        $inventory['workers'] = [...$workers, $master];
        $inventory = $this->withRoomForSubjects($inventory, AdvisoryCatalog::load(), 7);

        [, $evaluation] = $this->evaluateInventory($inventory);
        self::assertNotSame([], $evaluation['omitted_subject_ids'] ?? []);
        $assessment = $this->assessmentForSubject($evaluation, 'CVE-2026-115560', $master['id']);
        self::assertIsArray($assessment);
        self::assertSame('needs_investigation', $assessment['verdict']);
    }

    public function test_cve_115560_a_pool_is_not_judged_by_stores_of_other_installs(): void
    {
        $inventory = $this->withFpmPools($this->collectInventory('cve115560-config'), [
            'www' => ['session.serialize_handler' => 'php', 'session.save_path' => '/srv/own'],
        ]);
        $writer = ['session.upload_progress.enabled' => 'on', 'session.serialize_handler' => 'php', 'session.save_path' => '/srv/shared'];
        $reader = ['session.serialize_handler' => 'php_serialize', 'session.save_path' => '/srv/shared'];
        $contexts = [
            ['fpm', '/opt/other/etc', 'pool:www', $writer],
            ['fpm', '/opt/other/etc', 'pool:other', $reader],
            ['apache2', '/usr/local/etc', 'global', $writer],
        ];
        foreach ($contexts as [$sapi, $root, $context, $values]) {
            foreach (['session.upload_progress.enabled', 'session.serialize_handler', 'session.save_path'] as $setting) {
                if (isset($values[$setting])) {
                    $inventory['configuration_by_sapi'][$sapi][$setting]['observations'][] = [
                        'value' => $values[$setting],
                        'file' => $root . '/php.ini',
                        'context' => $context,
                        'configuration_root' => $root,
                    ];
                }
            }
        }

        [, $evaluation] = $this->evaluateInventory($inventory);
        $assessment = $this->assessmentForSubject($evaluation, 'CVE-2026-115560', $this->fpmPoolWorker($inventory, 'www')['id']);
        self::assertIsArray($assessment);
        self::assertSame('unknown', $assessment['verdict']);
    }

    public function test_cve_115560_one_pool_in_the_default_store_does_not_mark_the_fpm_master(): void
    {
        $inventory = $this->withFpmPools($this->collectInventory('cve115560-config'), [
            'writer' => ['session.upload_progress.enabled' => 'on', 'session.serialize_handler' => 'php_serialize'],
        ]);
        $master = $this->fpmParentWorker($inventory, $this->fpmPoolWorker($inventory, 'www'));

        // Whether a second pool uses the default store is only known for a pool that runs.
        [, $evaluation] = $this->evaluateInventory($inventory);
        $assessment = $this->assessmentForSubject($evaluation, 'CVE-2026-115560', $master['id']);
        self::assertIsArray($assessment);
        self::assertSame('unknown', $assessment['verdict']);
    }

    public function test_cve_115560_distinct_debian_installs_correlate_only_through_the_shared_default_store(): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        $inventory['configuration_by_sapi']['fpm']['session.upload_progress.enabled']['observations'][] = [
            'value' => '1',
            'file' => '/etc/php/8.3/fpm/php.ini',
            'context' => 'global',
            'configuration_root' => '/etc/php/8.3/fpm',
        ];
        $inventory['configuration_by_sapi']['fpm']['session.serialize_handler']['observations'][] = [
            'value' => 'php_binary',
            'file' => '/etc/php/8.2/fpm/pool.d/www.conf',
            'context' => 'pool:www',
            'configuration_root' => '/etc/php/8.2/fpm',
        ];

        [, $evaluation] = $this->evaluateInventory($inventory);
        $assessment = $this->assessmentMap($evaluation)['CVE-2026-115560'];

        // Settings of distinct installs are never merged into one same-context writer. Both roots
        // are Debian packages, though, which share /var/lib/php/sessions by default, so the
        // shared-store correlation (8.3 enables upload progress with php, 8.2 reads with
        // php_binary) raises the investigation.
        self::assertSame('needs_investigation', $assessment['verdict']);
        self::assertSame('unknown', $assessment['patch_status']);
        self::assertStringContainsString('appear to share one default session location', $assessment['rationale']);
        self::assertStringNotContainsString('contain upload progress enabled and a serialization handler named', $assessment['rationale']);
    }

    public function test_cve_115560_does_not_combine_settings_when_configuration_root_is_unknown(): void
    {
        $inventory = $this->collectInventory('cve115560-config');
        foreach ($inventory['configuration_by_sapi']['fpm']['session.serialize_handler']['observations'] as &$observation) {
            $observation['configuration_root'] = null;
        }
        unset($observation);

        [, $evaluation] = $this->evaluateInventory($inventory);
        $assessment = $this->assessmentMap($evaluation)['CVE-2026-115560'];

        self::assertSame('unknown', $assessment['verdict']);
        self::assertSame('unknown', $assessment['patch_status']);
    }

    public function test_cli_only_settings_do_not_become_fpm_evidence(): void
    {
        [$inventory, $evaluation] = $this->evaluate('cli-only-config-fpm');
        $assessment = $this->assessmentMap($evaluation);

        self::assertSame('observed', $inventory['configuration_by_sapi']['cli']['session.upload_progress.enabled']['state']);
        self::assertSame('unknown', $inventory['configuration_by_sapi']['fpm']['session.upload_progress.enabled']['state']);
        self::assertSame('unknown', $inventory['configuration_by_sapi']['fpm']['session.serialize_handler']['state']);
        self::assertSame('unknown', $assessment['CVE-2026-115560']['verdict']);
    }

    public function test_advisory_facts_carry_source_url_and_revision(): void
    {
        [, $evaluation] = $this->evaluate('debian-fpm');
        $sources = [];
        foreach ($evaluation['sources'] as $source) {
            $sources[$source['source_id']] = $source;
        }
        $mitigations = array_values(array_filter(
            $evaluation['facts'],
            static fn(array $fact): bool => str_contains($fact['key'], '.mitigation.'),
        ));

        self::assertNotEmpty($mitigations);
        foreach ($mitigations as $fact) {
            $value = $fact['value'];
            if (!is_array($value)
                || !is_string($value['as_of'] ?? null)
                || !is_string($value['source_url'] ?? null)
                || !is_string($value['revision'] ?? null)) {
                self::fail('Advisory mitigation facts include source metadata and an as-of revision.');
            }
            self::assertStringStartsWith('https://', $sources[$fact['source_id']]['locator']);
            self::assertSame('2026-12-17', $value['as_of']);
            self::assertStringStartsWith('https://', $value['source_url']);
            self::assertNotSame('', $value['revision']);
        }
    }

    public function test_synthetic_integrity_proof_is_required_for_the_fixed_package_verdict(): void
    {
        [$inventory, $evaluation] = $this->evaluate('synthetic-debian-integrity');
        self::assertTrue($inventory['workers'][0]['package_provenance']['verified']);
        $assessment = $this->assessmentMap($evaluation)['CVE-2026-109618'];
        self::assertSame('verified_fixed', $assessment['patch_status']);
        self::assertContains('fact.worker.1.package_provenance', $assessment['patch_evidence_ids']);
        self::assertContains('fact.advisory.catalog', $assessment['patch_evidence_ids']);

        /** @var RuntimeAuditReport $report */
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);
        $reportSources = $this->reportSourceMap($report);
        $expectedSourceIds = [];
        foreach (array_merge($inventory['sources'], $evaluation['sources']) as $source) {
            $expectedSourceIds[] = $source['source_id'];
        }
        self::assertSame([], array_values(array_diff($expectedSourceIds, array_keys($reportSources))));
        $integritySourceIds = $inventory['workers'][0]['package_provenance']['evidence_source_ids'];
        self::assertCount(5, $integritySourceIds);
        foreach ($integritySourceIds as $sourceId) {
            self::assertArrayHasKey($sourceId, $reportSources);
        }
        $integritySourceLocators = array_map(
            static fn(string $sourceId): mixed => $reportSources[$sourceId]['locator'],
            $integritySourceIds,
        );
        foreach ([
            '/var/lib/dpkg/status',
            '/var/lib/dpkg/info/php8.2-fpm.md5sums',
            '/usr/sbin/php-fpm8.2:fingerprint',
            '/proc/123/exe:fingerprint',
            '/proc/self/ns/mnt,/proc/self/root,/proc/123/ns/mnt,/proc/123/root',
        ] as $locator) {
            self::assertContains($locator, $integritySourceLocators);
        }

        $missingFactInventory = $inventory;
        $missingFactInventory['facts'] = array_values(array_filter(
            $inventory['facts'],
            static fn(array $fact): bool => $fact['key'] !== 'worker.1.package_provenance',
        ));
        [, $missingFact] = $this->evaluateInventory($missingFactInventory);
        self::assertSame('unknown', $this->assessmentMap($missingFact)['CVE-2026-109618']['patch_status']);
        $inventory['workers'][0]['package_provenance']['package_version'] = '8.2.34-1~deb12u1';
        [, $mismatched] = $this->evaluateInventory($inventory);
        self::assertSame('unknown', $this->assessmentMap($mismatched)['CVE-2026-109618']['patch_status']);
    }

    public function test_report_retains_raw_configuration_source_and_digest(): void
    {
        [$inventory, $evaluation] = $this->evaluate('cve115560-config');
        /** @var RuntimeAuditReport $report */
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);

        $configurationSource = null;
        foreach ($inventory['sources'] as $source) {
            if ($source['locator'] === '/usr/local/etc/php-fpm.d/zz-security.conf') {
                $configurationSource = $source;
                break;
            }
        }
        self::assertNotNull($configurationSource);

        $reportSources = $this->reportSourceMap($report);
        $expectedSourceIds = [];
        foreach (array_merge($inventory['sources'], $evaluation['sources']) as $source) {
            $expectedSourceIds[] = $source['source_id'];
        }
        self::assertSame([], array_values(array_diff($expectedSourceIds, array_keys($reportSources))));
        self::assertArrayHasKey($configurationSource['source_id'], $reportSources);
        self::assertSame(
            $configurationSource['captured_digest'],
            $reportSources[$configurationSource['source_id']]['captured_digest'],
        );
    }

    public function test_report_retains_raw_configuration_source_for_long_paths(): void
    {
        $fixtureRoot = dirname(__DIR__) . '/fixtures/runtime/debian-fpm';
        $root = sys_get_temp_dir() . '/pra-long-configuration-source-' . bin2hex(random_bytes(8));
        $this->copyDirectory($fixtureRoot, $root);
        $segments = array_fill(0, 6, 'nested-' . str_repeat('x', 36));
        $configurationPath = '/etc/php/8.2/fpm/conf.d/' . implode('/', $segments) . '/deep.ini';
        self::assertGreaterThan(256, strlen($configurationPath));
        $absolutePath = $root . $configurationPath;
        mkdir(dirname($absolutePath), 0777, true);
        $contents = '; long-path fixture ' . bin2hex(random_bytes(8)) . "\nsession.serialize_handler=php_binary\n";
        file_put_contents($absolutePath, $contents);

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-10-25T00:00:00Z',
            ))->collect();
            $observations = $inventory['configuration_by_sapi']['fpm']['session.serialize_handler']['observations'];
            $longPathObserved = false;
            foreach ($observations as $observation) {
                if ($observation['file'] === $configurationPath) {
                    $longPathObserved = true;
                    break;
                }
            }
            self::assertTrue($longPathObserved);
            $sourceIds = $inventory['configuration_by_sapi']['fpm']['session.serialize_handler']['evidence_source_ids'] ?? [];

            $rawConfigurationSourceId = null;
            $rawConfigurationSourceLocator = null;
            $rawConfigurationSourceDigest = 'sha256:' . hash('sha256', $contents);
            foreach ($inventory['sources'] as $source) {
                if ($source['kind'] === 'file'
                    && ($source['captured_digest'] ?? null) === $rawConfigurationSourceDigest) {
                    $rawConfigurationSourceId = $source['source_id'];
                    $rawConfigurationSourceLocator = $source['locator'];
                    break;
                }
            }
            self::assertIsString($rawConfigurationSourceId);
            self::assertContains($rawConfigurationSourceId, $sourceIds);
            self::assertSame(substr($configurationPath, 0, 256), $rawConfigurationSourceLocator);

            $evaluation = (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load());
            $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);
            $reportSources = $this->reportSourceMap($report);
            self::assertArrayHasKey($rawConfigurationSourceId, $reportSources);
            self::assertSame($rawConfigurationSourceDigest, $reportSources[$rawConfigurationSourceId]['captured_digest']);
        } finally {
            $this->removeDirectory($root);
        }
    }

    public function test_remote_citations_do_not_claim_catalog_bytes_were_captured_from_the_network(): void
    {
        [, $evaluation] = $this->evaluate('debian-fpm');
        $localCatalogSeen = false;
        foreach ($evaluation['sources'] as $source) {
            if ($source['kind'] === 'vendor_advisory') {
                self::assertStringStartsWith('https://', $source['locator']);
                self::assertNull($source['captured_digest']);
                self::assertSame('unknown', $source['freshness']);
                continue;
            }
            $localCatalogSeen = true;
            self::assertSame('source.advisory-catalog', $source['source_id']);
            self::assertSame(AdvisoryCatalog::load()->digest, $source['captured_digest']);
            self::assertStringStartsWith('php-runtime-audit:advisory-catalog:', $source['locator']);
        }
        self::assertTrue($localCatalogSeen);
        self::assertSame('advisory.catalog', $evaluation['facts'][0]['key']);
        self::assertSame('source.advisory-catalog', $evaluation['facts'][0]['source_id']);
    }

    public function test_cve_115560_patch_axis_uses_vendor_provenance_independently_of_configuration(): void
    {
        $catalog = $this->catalogWithSyntheticNovemberDebianRules();
        $inventory = $this->collectInventory('synthetic-debian-integrity');

        // Verified fix but unobserved session configuration: never a no-action verdict.
        $unobservedInventory = $inventory;
        foreach (['session.upload_progress.enabled', 'session.serialize_handler'] as $setting) {
            $unobservedInventory['configuration_by_sapi']['fpm'][$setting] = ['value' => null, 'state' => 'unknown', 'files' => [], 'observations' => []];
        }
        [, $unobservedEvaluation] = $this->evaluateInventory($unobservedInventory, $catalog);
        $unobserved = $this->assessmentMap($unobservedEvaluation)['CVE-2026-115560'];
        $unobservedExposure = $this->workerExposure($unobservedEvaluation, 'CVE-2026-115560');
        self::assertIsArray($unobservedExposure);
        self::assertSame('unknown', $unobservedExposure['state']);
        self::assertSame('needs_investigation', $unobserved['verdict']);
        self::assertSame('verified_fixed', $unobserved['patch_status']);
        self::assertSame(['patch_status', 'compromise_evidence'], $unobservedExposure['independent_of']);

        // Verified fix, upload progress enabled with a non-advisory serializer: other store writers
        // are not collected, so this is still not a no-action result.
        [, $enabledEvaluation] = $this->evaluateInventory($this->withFpmSessionSettings($inventory, 'On', 'php'), $catalog);
        $enabled = $this->assessmentMap($enabledEvaluation)['CVE-2026-115560'];
        $enabledExposure = $this->workerExposure($enabledEvaluation, 'CVE-2026-115560');
        self::assertIsArray($enabledExposure);
        self::assertSame('unknown', $enabledExposure['state']);
        self::assertSame('needs_investigation', $enabled['verdict']);
        self::assertSame('verified_fixed', $enabled['patch_status']);
        self::assertStringContainsString('cross-store serializer mismatch', $enabled['rationale']);

        // Verified fix and upload progress observed disabled in the collected configuration.
        [, $cleanEvaluation] = $this->evaluateInventory($this->withFpmSessionSettings($inventory, '0', 'php'), $catalog);
        $clean = $this->assessmentMap($cleanEvaluation)['CVE-2026-115560'];
        $cleanExposure = $this->workerExposure($cleanEvaluation, 'CVE-2026-115560');
        // Locally disabled upload progress is not store-wide proof, so it is still not a no-action
        // verdict; the patch axis stays verified_fixed with its evidence.
        self::assertSame('verified_fixed', $clean['patch_status']);
        self::assertSame('needs_investigation', $clean['verdict']);
        self::assertSame('unknown', $clean['compromise_evidence']['status']);
        self::assertContains('fact.worker.1.package_provenance', $clean['patch_evidence_ids']);
        self::assertStringContainsString('other store writers are not collected', $clean['rationale']);
        self::assertIsArray($cleanExposure);
        self::assertSame('not_observed', $cleanExposure['state']);

        $risky = $this->withFpmSessionSettings($inventory, '1', 'php_serialize');
        [, $riskyEvaluation] = $this->evaluateInventory($risky, $catalog);
        $assessment = $this->assessmentMap($riskyEvaluation)['CVE-2026-115560'];
        $exposure = $this->workerExposure($riskyEvaluation, 'CVE-2026-115560');

        self::assertSame('needs_investigation', $assessment['verdict']);
        self::assertSame('verified_fixed', $assessment['patch_status']);
        self::assertNotSame([], $assessment['patch_evidence_ids']);
        foreach ($assessment['patch_evidence_ids'] as $evidenceId) {
            self::assertStringNotContainsString('configuration_exposure', $evidenceId);
        }
        self::assertSame('unknown', $assessment['compromise_evidence']['status']);
        self::assertStringContainsString('does not make an explicitly enabled upload-progress path safe', $assessment['rationale']);
        self::assertIsArray($exposure);
        self::assertSame('needs_investigation', $exposure['state']);
        self::assertIsArray($exposure['derived_from_fact_ids']);
        self::assertNotSame([], $exposure['derived_from_fact_ids']);
    }

    public function test_cve_115560_risky_configuration_on_an_unpatched_runtime_keeps_both_axes(): void
    {
        $catalog = $this->catalogWithSyntheticNovemberDebianRules(['8.2.36-1~deb12u1']);
        $inventory = $this->withFpmSessionSettings($this->collectInventory('synthetic-debian-integrity'), 'On', 'php_binary');

        [, $evaluation] = $this->evaluateInventory($inventory, $catalog);
        $assessment = $this->assessmentMap($evaluation)['CVE-2026-115560'];
        $exposure = $this->workerExposure($evaluation, 'CVE-2026-115560');

        // The upgrade action must survive; the configuration finding stays on its own axis.
        self::assertSame('potentially_affected', $assessment['verdict']);
        self::assertSame('potentially_affected', $assessment['patch_status']);
        self::assertNotSame([], $assessment['patch_evidence_ids']);
        self::assertStringContainsString('also needs investigation', $assessment['rationale']);
        self::assertIsArray($exposure);
        self::assertSame('needs_investigation', $exposure['state']);

        // The upgrade proposal carries the configuration finding: upgrading alone does not resolve it.
        $plan = (new RemediationPlanBuilder($catalog))->build((new RuntimeAuditReportBuilder())->build($inventory, $evaluation));
        $actions = array_values(array_filter(
            $plan->actions,
            static fn($action): bool => $action->cve === 'CVE-2026-115560' && $action->subjectId === $assessment['subject_id'],
        ));
        self::assertCount(1, $actions);
        self::assertSame('upgrade_package', $actions[0]->kind->value);
        self::assertTrue($actions[0]->configurationReview);
        self::assertTrue($actions[0]->toArray()['configuration_review_required'] ?? null);
        self::assertStringContainsString('upgrading alone does not resolve it', implode(' ', $actions[0]->prerequisites));
        self::assertNotSame([], array_filter($actions[0]->evidenceIds, static fn(string $id): bool => str_starts_with($id, 'fact.configuration.')));
    }

    public function test_schema_and_remediation_accept_needs_investigation_with_verified_fixed_patch(): void
    {
        $catalog = $this->catalogWithSyntheticNovemberDebianRules();
        $inventory = $this->withFpmSessionSettings($this->collectInventory('synthetic-debian-integrity'), '1', 'php_serialize');
        [, $evaluation] = $this->evaluateInventory($inventory, $catalog);

        /** @var RuntimeAuditReport $report */
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);
        $records = array_values(array_filter(
            $report['records'],
            static fn(array $record): bool => ($record['record_type'] ?? null) === 'assessment'
                && is_string($record['record_id'] ?? null)
                && str_contains($record['record_id'], 'CVE-2026-115560:worker-'),
        ));
        self::assertCount(1, $records);
        self::assertSame('needs_investigation', $records[0]['verdict']);
        self::assertSame('verified_fixed', $records[0]['patch_status']);
    }

    public function test_cve_115560_disabled_upload_progress_is_not_a_patch_claim(): void
    {
        $inventory = $this->withFpmSessionSettings($this->collectInventory('synthetic-debian-integrity'), '0', 'php_serialize');

        [, $evaluation] = $this->evaluateInventory($inventory, $this->catalogWithSyntheticNovemberDebianRules([]));
        $assessment = $this->assessmentMap($evaluation)['CVE-2026-115560'];
        $exposure = $this->workerExposure($evaluation, 'CVE-2026-115560');

        self::assertSame('unknown', $assessment['verdict']);
        self::assertSame('unknown', $assessment['patch_status']);
        self::assertSame([], $assessment['patch_evidence_ids']);
        self::assertSame('unknown', $assessment['compromise_evidence']['status']);
        self::assertIsArray($exposure);
        self::assertSame('not_observed', $exposure['state']);
    }

    public function test_cve_126714_upload_progress_disabled_does_not_remove_unpatched_exposure(): void
    {
        $catalog = $this->catalogWithSyntheticNovemberDebianRules(['8.2.36-1~deb12u1']);
        $inventory = $this->withFpmSessionSettings($this->collectInventory('synthetic-debian-integrity'), '0', 'php');

        [, $evaluation] = $this->evaluateInventory($inventory, $catalog);
        $assessment = $this->assessmentMap($evaluation)['CVE-2026-126714'];
        $exposure = $this->workerExposure($evaluation, 'CVE-2026-126714');

        self::assertSame('potentially_affected', $assessment['verdict']);
        self::assertSame('potentially_affected', $assessment['patch_status']);
        self::assertSame('unknown', $assessment['compromise_evidence']['status']);
        self::assertIsArray($exposure);
        self::assertSame('unknown', $exposure['state']);
        self::assertIsString($exposure['reason']);
        self::assertStringContainsString('session.save_handler', $exposure['reason']);
        self::assertSame(['fact.configuration.fpm.session.save_handler'], $exposure['derived_from_fact_ids']);
    }

    public function test_cve_126714_without_vendor_rule_stays_unknown_despite_upstream_threshold(): void
    {
        $inventory = $this->collectInventory('synthetic-debian-integrity');
        [, $evaluation] = $this->evaluateInventory($inventory, $this->catalogWithSyntheticNovemberDebianRules([]));
        $assessment = $this->assessmentMap($evaluation)['CVE-2026-126714'];

        self::assertSame('unknown', $assessment['verdict']);
        self::assertSame('unknown', $assessment['patch_status']);
        self::assertSame([], $assessment['patch_evidence_ids']);
    }

    public function test_bundled_catalog_assesses_every_target_without_a_budget_gap(): void
    {
        [$inventory, $evaluation] = $this->evaluate('debian-fpm');
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);

        self::assertArrayNotHasKey('omitted_subject_ids', $evaluation);
        self::assertSame(0, $report['summary']['omitted_subject_count']);
        foreach ($report['records'] as $record) {
            foreach (is_array($record['entries'] ?? null) ? $record['entries'] : [] as $entry) {
                self::assertIsArray($entry);
                self::assertNotSame('advisory.assessment-budget', $entry['check_id'] ?? null);
            }
        }
    }

    public function test_bundled_catalog_assesses_a_host_with_40_subjects_completely(): void
    {
        // The fixture has 5 subjects.
        $inventory = $this->withExtraPhpPackages($this->collectInventory('debian-fpm'), 35);
        $catalog = AdvisoryCatalog::load();

        [, $evaluation] = $this->evaluateInventory($inventory, $catalog);
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);

        self::assertArrayNotHasKey('omitted_subject_ids', $evaluation);
        self::assertSame(0, $report['summary']['omitted_subject_count']);
        self::assertNull($this->budgetEntry($report));
        self::assertSame(40 * count($catalog->advisories), $report['summary']['assessment_count']);
        self::assertCount(40, array_unique(array_column($evaluation['assessments'], 'subject_id')));
        self::assertGreaterThan(1_048_576, RuntimeAuditReportBuilder::reportBytes($inventory, $evaluation));
    }

    /**
     * The validator takes at most 1 MiB for one record, also when the whole report is larger. The facts are sized so
     * that an observation is full by size just before its 1024 facts; every size leaves another remainder.
     */
    #[DataProvider('factSizes')]
    public function test_an_observation_is_split_by_size_before_the_validator_rejects_it(int $valueBytes): void
    {
        $facts = [];
        for ($index = 0; $index < 2500; ++$index) {
            $facts[] = ['source.' . $index % 10, $valueBytes];
        }

        $report = $this->reportOfEvidence(array_fill_keys(array_map(static fn(int $index): string => 'source.' . $index, range(0, 9)), 20), $facts);

        // Two full observations and the rest: none is split earlier than needed.
        self::assertSame(3, $this->observationCount($report));
    }

    /** @return iterable<string, array{int}> */
    public static function factSizes(): iterable
    {
        foreach ([950, 957, 964, 971] as $valueBytes) {
            yield $valueBytes . ' bytes' => [$valueBytes];
        }
    }

    public function test_sources_that_no_fact_names_never_push_an_observation_over_its_size(): void
    {
        $facts = static fn(int $bytes): array => [['source.0', $bytes], ['source.0', $bytes], ['source.1', 0]];
        $named = ['source.0' => 20, 'source.1' => 20];
        $used = self::jsonLength($this->reportOfEvidence($named, $facts(0))['records'][0] ?? []);
        $large = self::jsonLength($this->reportOfEvidence([...$named, 'source.a' => 256], $facts(0))['records'][0] ?? []) - $used;
        $full = intdiv(EvidenceValidator::MAX_INPUT_BYTES - $used, 2);

        // Room for one of the three sources: a fact moves into a second observation, which takes the other two.
        $report = $this->reportOfEvidence([...$named, 'source.a' => 256, 'source.b' => 256, 'source.c' => 256], $facts($full - intdiv($large, 2) - 10));
        self::assertSame(2, $this->observationCount($report));

        // No room, and the two facts of source.0 leave none either when they move together: only one of them moves.
        self::assertSame(1, $this->observationCount($this->reportOfEvidence($named, $facts($full - 5))));
        $report = $this->reportOfEvidence([...$named, 'source.a' => 256], $facts($full - 5));
        self::assertSame(2, $this->observationCount($report));
        self::assertIsArray($report['records'][1]['facts'] ?? null);
        self::assertSame(['source.0'], array_column($report['records'][1]['facts'], 'source_id'));
    }

    public function test_a_single_fact_over_the_record_limit_fails_with_a_clear_error(): void
    {
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Input exceeds the 1 MiB size limit.');
        $this->reportOfEvidence(['source.0' => 20], [['source.0', EvidenceValidator::MAX_INPUT_BYTES]]);
    }

    public function test_large_catalog_on_a_multi_version_host_reports_omitted_subjects_instead_of_failing(): void
    {
        $catalog = self::syntheticCatalogWithAdvisoryCount(19);
        $inventory = $this->withRoomForSubjects($this->withExtraPhpPackages($this->collectInventory('debian-fpm'), 12), $catalog, 13);

        [, $evaluation] = $this->evaluateInventory($inventory, $catalog);
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);

        // 13 targets fit; the 17-target host (16 plus the inactive FPM executable) loses 4, packages first.
        self::assertSame(13 * 19, $report['summary']['assessment_count']);
        $omitted = $evaluation['omitted_subject_ids'] ?? [];
        self::assertCount(4, $omitted);
        self::assertSame(4, $report['summary']['omitted_subject_count']);
        foreach ($omitted as $subjectId) {
            self::assertStringStartsWith('package-', $subjectId);
        }
        $assessedSubjects = array_unique(array_column($evaluation['assessments'], 'subject_id'));
        self::assertNotSame([], array_filter($assessedSubjects, static fn(string $id): bool => str_starts_with($id, 'worker-')));
        self::assertNotSame([], array_filter($assessedSubjects, static fn(string $id): bool => str_starts_with($id, 'cli-')));
        self::assertSame([], array_intersect($assessedSubjects, $omitted));

        $budgetEntry = null;
        foreach ($report['records'] as $record) {
            foreach (is_array($record['entries'] ?? null) ? $record['entries'] : [] as $entry) {
                if (is_array($entry) && ($entry['check_id'] ?? null) === 'advisory.assessment-budget') {
                    $budgetEntry = $entry;
                }
            }
        }
        self::assertIsArray($budgetEntry);
        self::assertSame('blocked', $budgetEntry['status']);
        self::assertIsString($budgetEntry['gap']);
        self::assertStringContainsString('The report budget of 4194304 bytes was reached, so 4 runtime subject(s) were not assessed.', $budgetEntry['gap']);
        self::assertStringContainsString('further identical workers', $budgetEntry['gap']);
        self::assertStringContainsString($omitted[0], $budgetEntry['gap']);
    }

    public function test_fact_budget_keeps_a_host_with_many_php_packages_reportable(): void
    {
        $catalog = self::syntheticCatalogWithAdvisoryCount(19);
        $inventory = $this->withExtraPhpPackages($this->collectInventory('debian-fpm'), 400);

        [, $evaluation] = $this->evaluateInventory($inventory, $catalog);
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);

        foreach ($report['records'] as $record) {
            if (($record['record_type'] ?? null) === 'observation' && is_array($record['facts'] ?? null)) {
                self::assertLessThanOrEqual(RuntimeAuditReportBuilder::MAX_FACTS_PER_OBSERVATION, count($record['facts']));
            }
        }
        // 400 packages plus the fixture's 5 subjects: 128 are selected, and not all of them fit the budget.
        $assessed = count(array_unique(array_column($evaluation['assessments'], 'subject_id')));
        self::assertGreaterThan(40, $assessed);
        self::assertLessThan(128, $assessed);
        self::assertCount(128 - $assessed, $evaluation['omitted_subject_ids'] ?? []);
        self::assertSame(405 - $assessed, $report['summary']['omitted_subject_count']);
        // The running web worker is always among the assessed subjects.
        self::assertNotSame([], array_filter(
            array_column($evaluation['assessments'], 'subject_id'),
            static fn(string $id): bool => str_starts_with($id, 'worker-'),
        ));
    }

    public function test_identical_pool_children_do_not_push_out_the_cli_or_packages(): void
    {
        $catalog = self::syntheticCatalogWithAdvisoryCount(19);
        $inventory = $this->collectInventory('debian-fpm');
        $master = $inventory['workers'][0];
        $copies = [];
        for ($child = 1; $child <= 15; ++$child) {
            $copy = $master;
            $copy['id'] = 'worker-' . (500 + $child) . '-1';
            $copy['pid'] = 500 + $child;
            $copies[] = $copy;
        }
        $inventory['workers'] = array_merge($inventory['workers'], $copies);
        $inventory = $this->withRoomForSubjects($inventory, $catalog, 13);

        [, $evaluation] = $this->evaluateInventory($inventory, $catalog);
        $assessed = array_values(array_unique(array_column($evaluation['assessments'], 'subject_id')));

        self::assertContains($master['id'], $assessed);
        self::assertNotSame([], array_filter($assessed, static fn(string $id): bool => str_starts_with($id, 'cli-')));
        self::assertNotSame([], array_filter($assessed, static fn(string $id): bool => str_starts_with($id, 'package-')));
        $omitted = $evaluation['omitted_subject_ids'] ?? [];
        self::assertNotSame([], $omitted);
        foreach ($omitted as $subjectId) {
            self::assertMatchesRegularExpression('/\Aworker-5[0-9]{2}-1\z/', $subjectId);
        }
    }

    public function test_target_selection_keeps_the_cli_and_packages_ahead_of_identical_pool_children(): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        $master = $inventory['workers'][0];
        $copies = [];
        for ($child = 1; $child <= 140; ++$child) {
            $copy = $master;
            $copy['id'] = 'worker-' . (1000 + $child) . '-1';
            $copy['pid'] = 1000 + $child;
            $copies[] = $copy;
        }
        $inventory['workers'] = array_merge($inventory['workers'], $copies);

        // One advisory keeps every selected target inside the report budget.
        [, $evaluation] = $this->evaluateInventory($inventory, $this->catalogFromTemplate(1, static fn(int $index): array => []));
        $assessed = array_values(array_unique(array_column($evaluation['assessments'], 'subject_id')));

        self::assertCount(128, $assessed);
        self::assertArrayNotHasKey('omitted_subject_ids', $evaluation);
        self::assertContains($master['id'], $assessed);
        self::assertNotSame([], array_filter($assessed, static fn(string $id): bool => str_starts_with($id, 'cli-')));
        self::assertNotSame([], array_filter($assessed, static fn(string $id): bool => str_starts_with($id, 'package-')));
        self::assertSame('blocked', $evaluation['coverage'][0]['status'] ?? null);
    }

    public function test_a_worker_on_a_deleted_module_is_never_ranked_as_an_identical_child(): void
    {
        $catalog = self::syntheticCatalogWithAdvisoryCount(19);
        $inventory = $this->collectInventory('ubuntu-apache');
        $template = $inventory['workers'][0];
        self::assertSame('apache', $template['kind']);
        $copies = [];
        for ($child = 1; $child <= 14; ++$child) {
            $copy = $template;
            $copy['pid'] = 700 + $child;
            $copy['id'] = 'apache-' . (700 + $child);
            $copy['process_start_ticks_since_boot'] = 1;
            $copies[] = $copy;
        }
        $inventory['workers'] = array_merge($inventory['workers'], $copies);
        $stale = $template;
        $stale['pid'] = 799;
        $stale['id'] = 'apache-799';
        $stale['process_start_ticks_since_boot'] = 1;
        $stale['apache_php_module_deleted'] = true;
        $inventory['workers'][] = $stale;
        $inventory = $this->withRoomForSubjects($inventory, $catalog, 13);

        [, $evaluation] = $this->evaluateInventory($inventory, $catalog);
        $assessed = array_values(array_unique(array_column($evaluation['assessments'], 'subject_id')));

        self::assertNotSame([], $evaluation['omitted_subject_ids'] ?? []);
        self::assertContains('apache-799-1-1', $assessed);
        self::assertNotContains('apache-799-1-1', $evaluation['omitted_subject_ids'] ?? []);
    }

    public function test_an_inventory_that_leaves_no_fact_room_reports_every_subject_as_omitted(): void
    {
        $catalog = AdvisoryCatalog::load();
        $catalogFacts = 1;
        foreach ($catalog->advisories as $advisory) {
            $catalogFacts += 2 + (int) ($advisory['not_affected_upstream'] !== null) + count($advisory['mitigations']);
        }
        $inventory = $this->collectInventory('debian-fpm');
        [, $unbudgeted] = $this->evaluateInventory($inventory, $catalog);
        $subjects = array_values(array_unique(array_column($unbudgeted['assessments'], 'subject_id')));
        $inventory = $this->withRoomForSubjects($inventory, $catalog, 0);

        [, $evaluation] = $this->evaluateInventory($inventory, $catalog);
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);

        self::assertSame([], $evaluation['assessments']);
        self::assertSame(0, $report['summary']['assessment_count']);
        // Omitted subjects are listed in relevance order: the CLI ranks before the inactive FPM executable.
        self::assertEqualsCanonicalizing($subjects, $evaluation['omitted_subject_ids'] ?? []);
        self::assertSame(count($subjects), $report['summary']['omitted_subject_count']);
        self::assertSame(count($inventory['facts']) + $catalogFacts, $this->observationFactCount($report));
        self::assertSame('blocked', $this->budgetEntry($report)['status'] ?? null);
    }

    public function test_long_source_urls_cannot_push_the_report_over_its_byte_limit(): void
    {
        // 64 advisories x 17 targets pass the fact limit, but maximal titles, source URLs and
        // mitigation text in every assessment would push the report past 4 MiB.
        $catalog = $this->catalogFromTemplate(64, static function (int $index): array {
            $url = 'https://example.invalid/' . str_repeat('a', 226) . sprintf('/%05d', $index);
            self::assertSame(256, strlen($url));

            return [
                'title' => str_repeat('T', 256),
                'source_url' => $url,
                'mitigations' => [['setting' => str_repeat('s', 512), 'value' => str_repeat('v', 1024), 'effect' => 'partial', 'source_url' => $url]],
                'vendor_rules' => [],
            ];
        });
        $inventory = $this->withExtraPhpPackages($this->collectInventory('debian-fpm'), 12);

        [, $evaluation] = $this->evaluateInventory($inventory, $catalog);
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);

        $json = json_encode($report, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        self::assertLessThanOrEqual(RuntimeAuditReportBuilder::MAX_REPORT_BYTES, strlen($json));
        self::assertNotSame([], $evaluation['omitted_subject_ids'] ?? []);
        self::assertGreaterThan(0, $report['summary']['assessment_count']);
        // The running web worker is admitted first.
        self::assertNotSame([], array_filter(
            array_column($evaluation['assessments'], 'subject_id'),
            static fn(string $id): bool => str_starts_with($id, 'worker-'),
        ));
    }

    public function test_vendor_rule_sources_that_would_exceed_the_source_limit_omit_targets_instead_of_failing(): void
    {
        $catalog = $this->catalogWithSyntheticNovemberDebianRules();
        $inventory = $this->collectInventory('debian-fpm');
        [, $catalogOnly] = $this->evaluateInventory($this->withPaddingSources($inventory, 0), $catalog);
        $vendorSource = 'https://example.invalid/synthetic-test-rule';
        self::assertContains($vendorSource, array_column($catalogOnly['sources'], 'locator'));
        $catalogSources = count($catalogOnly['sources']) - 1;
        $room = RuntimeAuditReportBuilder::MAX_SOURCES_PER_OBSERVATION - count($inventory['sources']) - $catalogSources;

        // Exactly full without the vendor-rule source: the matching FPM worker is still admitted,
        // and its vendor-rule source goes into a further observation.
        $full = $this->withPaddingSources($inventory, $room);
        [, $evaluation] = $this->evaluateInventory($full, $catalog);
        $report = (new RuntimeAuditReportBuilder())->build($full, $evaluation);
        self::assertContains($vendorSource, array_column($evaluation['sources'], 'locator'));
        self::assertContains($catalogOnly['assessments'][0]['subject_id'], array_column($evaluation['assessments'], 'subject_id'));
        self::assertGreaterThan(1, $this->observationCount($report));

        // One source of room more and the worker is assessed with its vendor-rule source.
        $fits = $this->withPaddingSources($inventory, $room - 1);
        [, $evaluation] = $this->evaluateInventory($fits, $catalog);
        (new RuntimeAuditReportBuilder())->build($fits, $evaluation);
        self::assertContains($vendorSource, array_column($evaluation['sources'], 'locator'));
        self::assertContains($catalogOnly['assessments'][0]['subject_id'], array_column($evaluation['assessments'], 'subject_id'));
    }

    public function test_a_packaged_apache_worker_with_unknown_module_deletion_state_keeps_its_rank(): void
    {
        $inventory = $this->collectInventory('ubuntu-apache');
        $template = $inventory['workers'][0];
        self::assertSame('apache', $template['kind']);
        self::assertFalse($template['apache_php_module_deleted']);
        $copies = [];
        for ($child = 1; $child <= 14; ++$child) {
            $copy = $template;
            $copy['pid'] = 700 + $child;
            $copy['id'] = 'apache-' . (700 + $child);
            $copy['process_start_ticks_since_boot'] = 1;
            $copies[] = $copy;
        }
        $inventory['workers'] = array_merge($inventory['workers'], $copies);
        $unknown = $template;
        $unknown['pid'] = 799;
        $unknown['id'] = 'apache-799';
        $unknown['process_start_ticks_since_boot'] = 1;
        $unknown['apache_php_module_deleted'] = null;
        $inventory['workers'][] = $unknown;
        $inventory = $this->withRoomForSubjects($inventory, AdvisoryCatalog::load(), 7);

        [, $evaluation] = $this->evaluateInventory($inventory);

        self::assertNotSame([], $evaluation['omitted_subject_ids'] ?? []);
        self::assertContains('apache-799-1-1', array_column($evaluation['assessments'], 'subject_id'));
        self::assertNotContains('apache-799-1-1', $evaluation['omitted_subject_ids'] ?? []);
    }

    public function test_an_inventory_too_large_for_the_fixed_evidence_fails_with_a_clear_error(): void
    {
        $catalog = AdvisoryCatalog::load();
        $catalogFacts = 1;
        foreach ($catalog->advisories as $advisory) {
            $catalogFacts += 2 + (int) ($advisory['not_affected_upstream'] !== null) + count($advisory['mitigations']);
        }
        // Past one observation's fact limit, but inside 4 MiB: a valid chunked report.
        $inventory = $this->withPaddingFacts($this->collectInventory('debian-fpm'), RuntimeAuditReportBuilder::MAX_FACTS_PER_OBSERVATION - $catalogFacts + 1);
        [, $evaluation] = $this->evaluateInventory($inventory, $catalog);
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);
        self::assertGreaterThan(1, $this->observationCount($report));
        self::assertNotSame([], $evaluation['assessments']);

        // Past 4 MiB: nothing is assessed, and the overflow is inventory plus catalog evidence alone.
        $inventory = $this->withPaddingBytes($inventory, RuntimeAuditReportBuilder::MAX_REPORT_BYTES);
        [, $evaluation] = $this->evaluateInventory($inventory, $catalog);
        self::assertSame([], $evaluation['assessments']);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage(sprintf(
            'exceeds the 4194304-byte report limit (%d bytes): inventory evidence (%d facts, %d sources, ',
            RuntimeAuditReportBuilder::reportBytes($inventory, $evaluation),
            count($inventory['facts']),
            count($inventory['sources']),
        ));
        (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);
    }

    public function test_an_inventory_with_too_many_sources_for_the_fixed_evidence_fails_with_a_clear_error(): void
    {
        $inventory = $this->collectInventory('debian-fpm');
        // Catalog-level sources: the catalog record plus every advisory and mitigation URL.
        // Vendor-rule sources only appear for admitted targets, and none is admitted here.
        $urls = [];
        foreach (AdvisoryCatalog::load()->advisories as $advisory) {
            $urls[$advisory['source_url']] = true;
            foreach ($advisory['mitigations'] as $mitigation) {
                $urls[$mitigation['source_url']] = true;
            }
        }
        $catalogSources = 1 + count($urls);
        // Past one observation's source limit, but inside 4 MiB: a valid chunked report.
        $inventory = $this->withPaddingSources($inventory, RuntimeAuditReportBuilder::MAX_SOURCES_PER_OBSERVATION - count($inventory['sources']) - $catalogSources + 1);
        [, $evaluation] = $this->evaluateInventory($inventory);
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);
        self::assertGreaterThan(1, $this->observationCount($report));
        self::assertNotSame([], $evaluation['assessments']);

        // Past 4 MiB: nothing is assessed and the report fails with the inventory part named.
        $inventory = $this->withPaddingSources($inventory, 12_000);
        [, $evaluation] = $this->evaluateInventory($inventory);
        self::assertSame([], $evaluation['assessments']);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage(sprintf('exceeds the 4194304-byte report limit (%d bytes): inventory evidence (%d facts, %d sources, ', RuntimeAuditReportBuilder::reportBytes($inventory, $evaluation), count($inventory['facts']), count($inventory['sources'])));
        (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);
    }

    public function test_a_catalog_at_the_source_url_cap_builds_a_report_within_the_source_limit(): void
    {
        // 32 advisories x (main + mitigation + matching vendor rule) = 96 distinct URLs, the cap.
        $catalog = $this->catalogFromTemplate(32, static fn(int $index): array => [
            'source_url' => 'https://example.invalid/advisory/' . $index,
            'mitigations' => [['setting' => 'x', 'value' => 'y', 'effect' => 'partial', 'source_url' => 'https://example.invalid/mitigation/' . $index]],
            'vendor_rules' => [[
                'vendor' => 'debian', 'release' => 'bookworm', 'package_names' => ['php8.2-fpm'],
                'fixed_version' => '8.2.35-1~deb12u1', 'source_url' => 'https://example.invalid/rule/' . $index, 'revision' => '2026-11-19',
            ]],
        ]);
        $inventory = $this->collectInventory('debian-fpm');

        [, $evaluation] = $this->evaluateInventory($inventory, $catalog);
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);

        $locators = array_column($evaluation['sources'], 'locator');
        self::assertContains('https://example.invalid/rule/0', $locators);
        foreach ($report['records'] as $record) {
            if (($record['record_type'] ?? null) === 'observation' && is_array($record['sources'] ?? null)) {
                self::assertLessThanOrEqual(RuntimeAuditReportBuilder::MAX_SOURCES_PER_OBSERVATION, count($record['sources']));
            }
        }
        self::assertGreaterThan(0, $report['summary']['assessment_count']);
    }

    public function test_identical_unpackaged_container_workers_do_not_push_out_the_cli(): void
    {
        $inventory = $this->collectInventory('container-fpm');
        $master = $inventory['workers'][0];
        self::assertSame('fpm', $master['kind']);
        self::assertIsString($master['executable_path']);
        $copies = [];
        for ($child = 1; $child <= 15; ++$child) {
            $copy = $master;
            $copy['id'] = 'worker-' . (500 + $child) . '-1';
            $copy['pid'] = 500 + $child;
            $copies[] = $copy;
        }
        $inventory['workers'] = array_merge($inventory['workers'], $copies);
        // Another FPM binary on the same host is a distinct runtime, not an identical child.
        $other = $master;
        $other['id'] = 'worker-600-1';
        $other['pid'] = 600;
        $other['executable_path'] = '/opt/other/sbin/php-fpm';
        $inventory['workers'][] = $other;
        $inventory = $this->withRoomForSubjects($inventory, AdvisoryCatalog::load(), 7);

        [, $evaluation] = $this->evaluateInventory($inventory);
        $assessed = array_values(array_unique(array_column($evaluation['assessments'], 'subject_id')));
        $omitted = $evaluation['omitted_subject_ids'] ?? [];

        self::assertContains($master['id'], $assessed);
        self::assertContains('worker-600-1', $assessed);
        self::assertNotSame([], array_filter($assessed, static fn(string $id): bool => str_starts_with($id, 'cli-')));
        self::assertNotSame([], $omitted);
        foreach ($omitted as $subjectId) {
            self::assertMatchesRegularExpression('/\Aworker-5[0-9]{2}-1\z/', $subjectId);
        }
    }

    public function test_unpackaged_workers_on_a_deleted_binary_keep_their_rank(): void
    {
        $inventory = $this->collectInventory('container-fpm');
        $master = $inventory['workers'][0];
        $copies = [];
        for ($child = 1; $child <= 15; ++$child) {
            $copy = $master;
            $copy['id'] = 'worker-' . (500 + $child) . '-1';
            $copy['pid'] = 500 + $child;
            $copies[] = $copy;
        }
        $inventory['workers'] = array_merge($inventory['workers'], $copies);
        $stale = $master;
        $stale['id'] = 'worker-599-1';
        $stale['pid'] = 599;
        $stale['executable_deleted'] = true;
        $inventory['workers'][] = $stale;
        $inventory = $this->withRoomForSubjects($inventory, AdvisoryCatalog::load(), 7);

        [, $evaluation] = $this->evaluateInventory($inventory);

        self::assertNotSame([], $evaluation['omitted_subject_ids'] ?? []);
        self::assertContains('worker-599-1', array_column($evaluation['assessments'], 'subject_id'));
        self::assertNotContains('worker-599-1', $evaluation['omitted_subject_ids'] ?? []);
    }

    /**
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-return RuntimeInventory
     */
    private function withPaddingFacts(array $inventory, int $total): array
    {
        $sourceId = $inventory['facts'][0]['source_id'];
        for ($index = count($inventory['facts']); $index < $total; ++$index) {
            $inventory['facts'][] = ['fact_id' => 'fact.padding.' . $index, 'key' => 'padding.' . $index, 'value' => $index, 'source_id' => $sourceId];
        }
        self::assertCount($total, $inventory['facts']);

        return $inventory;
    }

    /**
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-return RuntimeInventory
     */
    private function withPaddingBytes(array $inventory, int $bytes): array
    {
        $sourceId = $inventory['facts'][0]['source_id'];
        for ($index = 0; $bytes > 0; ++$index, $bytes -= 65_536) {
            $inventory['facts'][] = ['fact_id' => 'fact.padding-bytes.' . $index, 'key' => 'padding_bytes.' . $index, 'value' => str_repeat('x', min($bytes, 65_536)), 'source_id' => $sourceId];
        }

        return $inventory;
    }

    /**
     * Pads the inventory with the fewest KiB that leave room in the report for so many subjects only.
     *
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-return RuntimeInventory
     */
    private function withRoomForSubjects(array $inventory, AdvisoryCatalog $catalog, int $subjects): array
    {
        $assessed = fn(int $kibibytes): int => count(array_unique(array_column(
            $this->evaluateInventory($this->withPaddingBytes($inventory, $kibibytes * 1024), $catalog)[1]['assessments'],
            'subject_id',
        )));
        [$low, $high] = [0, intdiv(RuntimeAuditReportBuilder::MAX_REPORT_BYTES, 1024)];
        while ($low < $high) {
            $middle = intdiv($low + $high, 2);
            [$low, $high] = $assessed($middle) <= $subjects ? [$low, $middle] : [$middle + 1, $high];
        }
        self::assertGreaterThan(0, $low, 'Every subject fits without padding.');
        self::assertSame($subjects, $assessed($low));

        return $this->withPaddingBytes($inventory, $low * 1024);
    }

    /**
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-return RuntimeInventory
     */
    private function withPaddingSources(array $inventory, int $count): array
    {
        $template = $inventory['sources'][0];
        $offset = count(array_filter($inventory['sources'], static fn(array $source): bool => str_starts_with($source['source_id'], 'source.padding-')));
        for ($index = $offset; $index < $offset + $count; ++$index) {
            $source = $template;
            $source['source_id'] = 'source.padding-' . $index;
            $source['locator'] = 'padding:' . $index;
            $inventory['sources'][] = $source;
            // Every observation needs a fact, so a source is only placed with a fact citing it.
            $inventory['facts'][] = ['fact_id' => 'fact.padding-source.' . $index, 'key' => 'padding_source.' . $index, 'value' => $index, 'source_id' => $source['source_id']];
        }

        return $inventory;
    }

    /**
     * The report of an inventory with exactly this evidence. Every record is within the validator's limit, and
     * nothing is lost.
     *
     * @param array<string, int> $sources source id => length of its locator
     * @param list<array{string, int}> $facts source id and length of the value
     * @return array{records: list<array<string, mixed>>}
     */
    private function reportOfEvidence(array $sources, array $facts): array
    {
        $inventory = $this->collectInventory('debian-fpm');
        $inventory['sources'] = array_map(static fn(string $id, int $length): array => [
            ...$inventory['sources'][0], 'source_id' => $id, 'locator' => str_pad($id, $length, '-'),
        ], array_keys($sources), $sources);
        $inventory['facts'] = array_map(static fn(int $index, array $fact): array => [
            'fact_id' => 'fact.' . $index, 'key' => 'key.' . $index, 'value' => str_repeat('x', $fact[1]), 'source_id' => $fact[0],
        ], array_keys($facts), $facts);
        $report = (new RuntimeAuditReportBuilder())->build($inventory, ['sources' => [], 'facts' => [], 'assessments' => [], 'coverage' => []]);

        $missing = $sources;
        foreach ($report['records'] as $record) {
            self::assertLessThanOrEqual(EvidenceValidator::MAX_INPUT_BYTES, self::jsonLength($record));
            $missing = array_diff_key($missing, array_column(is_array($record['sources'] ?? null) ? $record['sources'] : [], null, 'source_id'));
        }
        self::assertSame([], $missing);
        self::assertSame(count($facts), $this->observationFactCount($report));

        return $report;
    }

    /** @param array<string, mixed> $record */
    private static function jsonLength(array $record): int
    {
        return strlen(json_encode($record, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }

    /** @param array<string, mixed> $report */
    private function observationCount(array $report): int
    {
        return count(array_filter(
            is_array($report['records'] ?? null) ? $report['records'] : [],
            static fn(mixed $record): bool => is_array($record) && ($record['record_type'] ?? null) === 'observation',
        ));
    }

    /** @param array<string, mixed> $report */
    private function observationFactCount(array $report): int
    {
        $count = 0;
        foreach (is_array($report['records'] ?? null) ? $report['records'] : [] as $record) {
            if (is_array($record) && ($record['record_type'] ?? null) === 'observation' && is_array($record['facts'] ?? null)) {
                $count += count($record['facts']);
            }
        }

        return $count;
    }

    /**
     * @param array<string, mixed> $report
     * @return array<mixed>|null
     */
    private function budgetEntry(array $report): ?array
    {
        foreach (is_array($report['records'] ?? null) ? $report['records'] : [] as $record) {
            foreach (is_array($record) && is_array($record['entries'] ?? null) ? $record['entries'] : [] as $entry) {
                if (is_array($entry) && ($entry['check_id'] ?? null) === 'advisory.assessment-budget') {
                    return $entry;
                }
            }
        }

        return null;
    }

    /** @param callable(int): array<string, mixed> $overrides */
    private function catalogFromTemplate(int $count, callable $overrides): AdvisoryCatalog
    {
        $json = file_get_contents(AdvisoryCatalog::defaultPath());
        self::assertIsString($json);
        $data = json_decode($json, true, 32, JSON_THROW_ON_ERROR);
        self::assertIsArray($data);
        self::assertIsArray($data['advisories']);
        $template = $data['advisories'][0];
        self::assertIsArray($template);
        $data['advisories'] = [];
        for ($index = 0; $index < $count; ++$index) {
            $data['advisories'][] = array_merge($template, ['cve' => sprintf('CVE-2026-9%05d', $index)], $overrides($index));
        }
        $path = sys_get_temp_dir() . '/pra-budget-catalog-' . bin2hex(random_bytes(8)) . '.json';
        file_put_contents($path, json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
        try {
            return AdvisoryCatalog::load($path);
        } finally {
            unlink($path);
        }
    }

    public static function syntheticCatalogWithAdvisoryCount(int $count): AdvisoryCatalog
    {
        $json = file_get_contents(AdvisoryCatalog::defaultPath());
        self::assertIsString($json);
        $data = json_decode($json, true, 32, JSON_THROW_ON_ERROR);
        self::assertIsArray($data);
        self::assertIsArray($data['advisories']);
        // Trim the bundled catalog when fewer advisories are asked for, so budget tests stay
        // independent of how many advisories are bundled.
        $data['advisories'] = array_slice($data['advisories'], 0, $count);
        $template = $data['advisories'][0];
        for ($index = count($data['advisories']); $index < $count; ++$index) {
            $copy = $template;
            self::assertIsArray($copy);
            $copy['cve'] = sprintf('CVE-2026-9%05d', $index);
            $data['advisories'][] = $copy;
        }
        $path = sys_get_temp_dir() . '/pra-budget-catalog-' . bin2hex(random_bytes(8)) . '.json';
        file_put_contents($path, json_encode($data, JSON_THROW_ON_ERROR));
        try {
            return AdvisoryCatalog::load($path);
        } finally {
            unlink($path);
        }
    }

    /**
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-return RuntimeInventory
     */
    private function withExtraPhpPackages(array $inventory, int $count): array
    {
        $sourceId = $inventory['facts'][0]['source_id'];
        for ($added = 0; $added < $count; ++$added) {
            $index = count($inventory['packages']);
            $version = sprintf('8.%d.%d-1', 3 + intdiv($added, 4), $added);
            $inventory['packages'][] = ['name' => sprintf('php8.%d-%s', 3 + intdiv($added, 4), ['cli', 'fpm', 'cgi', 'cli'][$added % 4]), 'version' => $version];
            $inventory['facts'][] = ['fact_id' => 'fact.package.' . $index . '.version', 'key' => 'package.' . $index . '.version', 'value' => $version, 'source_id' => $sourceId];
        }

        return $inventory;
    }

    /**
     * Synthetic vendor rules for tests only; the bundled catalog carries no November vendor rules.
     */
    private function catalogWithBookwormFixedVersion(string $cve, string $fixedVersion, ?string $upstreamFix = null): AdvisoryCatalog
    {
        $json = file_get_contents(AdvisoryCatalog::defaultPath());
        self::assertIsString($json);
        $data = json_decode($json, true, 32, JSON_THROW_ON_ERROR);
        self::assertIsArray($data);
        self::assertIsArray($data['advisories']);
        foreach ($data['advisories'] as &$advisory) {
            self::assertIsArray($advisory);
            if ($advisory['cve'] !== $cve) {
                continue;
            }
            if ($upstreamFix !== null) {
                self::assertIsArray($advisory['fixed_upstream']);
                $advisory['fixed_upstream']['8.2'] = $upstreamFix;
            }
            self::assertIsArray($advisory['vendor_rules']);
            foreach ($advisory['vendor_rules'] as &$rule) {
                self::assertIsArray($rule);
                if ($rule['release'] === 'bookworm') {
                    $rule['fixed_version'] = $fixedVersion;
                }
            }
            unset($rule);
        }
        unset($advisory);
        $path = sys_get_temp_dir() . '/pra-advisory-catalog-' . bin2hex(random_bytes(8)) . '.json';
        file_put_contents($path, json_encode($data, JSON_THROW_ON_ERROR));
        try {
            return AdvisoryCatalog::load($path);
        } finally {
            unlink($path);
        }
    }

    /**
     * Replaces the bundled vendor rules of CVE-2026-115560 and CVE-2026-126714 with one synthetic bookworm rule per
     * fixed version: none for an empty list.
     *
     * @param list<string> $fixedVersions
     */
    private function catalogWithSyntheticNovemberDebianRules(array $fixedVersions = ['8.2.35-1~deb12u1']): AdvisoryCatalog
    {
        $json = file_get_contents(AdvisoryCatalog::defaultPath());
        self::assertIsString($json);
        $data = json_decode($json, true, 32, JSON_THROW_ON_ERROR);
        self::assertIsArray($data);
        self::assertIsArray($data['advisories']);
        foreach ($data['advisories'] as &$advisory) {
            self::assertIsArray($advisory);
            if (!in_array($advisory['cve'], ['CVE-2026-115560', 'CVE-2026-126714'], true)) {
                continue;
            }
            $advisory['vendor_rules'] = array_map(static fn(string $fixedVersion): array => [
                'vendor' => 'debian',
                'release' => 'bookworm',
                'package_names' => ['php8.2-fpm'],
                'fixed_version' => $fixedVersion,
                'source_url' => 'https://example.invalid/synthetic-test-rule',
                'revision' => '2026-11-19',
            ], $fixedVersions);
        }
        unset($advisory);
        $path = sys_get_temp_dir() . '/pra-advisory-catalog-' . bin2hex(random_bytes(8)) . '.json';
        file_put_contents($path, json_encode($data, JSON_THROW_ON_ERROR));
        try {
            return AdvisoryCatalog::load($path);
        } finally {
            unlink($path);
        }
    }

    /**
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-return RuntimeInventory
     */
    private function withFpmSessionSettings(array $inventory, string $uploadProgress, string $serializer): array
    {
        foreach (['session.upload_progress.enabled' => $uploadProgress, 'session.serialize_handler' => $serializer] as $setting => $value) {
            $inventory['configuration_by_sapi']['fpm'][$setting] = [
                'value' => $value,
                'state' => 'observed',
                'files' => ['/etc/php/8.2/fpm/php.ini'],
                'observations' => [[
                    'value' => $value,
                    'file' => '/etc/php/8.2/fpm/php.ini',
                    'context' => 'global',
                    'configuration_root' => '/etc/php/8.2/fpm',
                ]],
            ];
        }

        return $inventory;
    }

    /**
     * The fpm-shared-store-mismatch session scenario: session directives only in a writer pool
     * (upload progress on, php serializer) and a reader pool (php_serialize), none globally.
     *
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-return RuntimeInventory
     */
    private function withFpmPoolSessionStores(array $inventory, string $writerPath, string $readerPath): array
    {
        return $this->withFpmPools($inventory, [
            'writer' => ['session.upload_progress.enabled' => 'on', 'session.serialize_handler' => 'php', 'session.save_path' => $writerPath],
            'reader' => ['session.serialize_handler' => 'php_serialize', 'session.save_path' => $readerPath],
        ]);
    }

    /**
     * Replaces the session settings of the inventory. Every pool counts as read; a pool without
     * settings has no observation, like in the collector.
     *
     * @param array<string, array<string, string|list<string>>> $pools settings by pool name, or "global"
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-return RuntimeInventory
     */
    private function withFpmPools(array $inventory, array $pools, string $root = '/usr/local/etc'): array
    {
        $file = $root . '/php-fpm.d/zz-sessions.conf';
        $names = array_keys(isset(array_change_key_case($pools)['www']) ? $pools : ['www' => []] + $pools);
        $inventory['fpm_pools'] = array_map(static fn(string $pool): array => ['configuration_root' => $root, 'name' => $pool], $names);
        foreach (['session.upload_progress.enabled', 'session.serialize_handler', 'session.save_handler', 'session.save_path'] as $setting) {
            $observations = [];
            foreach ($pools as $pool => $values) {
                foreach ((array) ($values[$setting] ?? []) as $value) {
                    $observations[] = ['value' => $value, 'file' => $file, 'context' => $pool === 'global' ? 'global' : 'pool:' . $pool, 'configuration_root' => $root];
                }
            }
            $values = array_values(array_unique(array_column($observations, 'value')));
            $inventory['configuration_by_sapi']['fpm'][$setting] = [
                'value' => count($values) === 1 ? $values[0] : null,
                'state' => $values === [] ? 'unknown' : (count($values) === 1 ? 'observed' : 'conflict'),
                'files' => $observations === [] ? [] : [$file],
                'observations' => $observations,
            ];
        }

        return $inventory;
    }

    /**
     * @phpstan-return array{RuntimeInventory, AdvisoryEvaluation}
     */
    private function evaluate(string $name): array
    {
        $inventory = $this->collectInventory($name);

        return $this->evaluateInventory($inventory);
    }

    /**
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-return RuntimeInventory['workers'][int]
     */
    private function fpmPoolWorker(array $inventory, string $poolName): array
    {
        foreach ($inventory['workers'] as $worker) {
            if ($worker['kind'] === 'fpm' && $worker['fpm_pool_name'] === $poolName) {
                return $worker;
            }
        }

        throw new \LogicException('Missing FPM worker for pool ' . $poolName . '.');
    }

    /**
     * @phpstan-param RuntimeInventory $inventory
     * @phpstan-param RuntimeInventory['workers'][int] $poolWorker
     * @phpstan-return RuntimeInventory['workers'][int]
     */
    private function fpmParentWorker(array $inventory, array $poolWorker): array
    {
        $parentPid = $poolWorker['parent_pid'];
        if (!is_int($parentPid)) {
            throw new \LogicException('FPM pool worker has no captured parent PID.');
        }

        foreach ($inventory['workers'] as $worker) {
            if ($worker['kind'] === 'fpm' && $worker['pid'] === $parentPid) {
                return $worker;
            }
        }

        throw new \LogicException('Missing captured FPM parent worker for PID ' . $parentPid . '.');
    }

    /** @phpstan-return RuntimeInventory */
    private function collectInventory(string $name): array
    {
        $fixtureRoot = dirname(__DIR__) . '/fixtures/runtime/' . $name;
        $root = $fixtureRoot;
        $temporaryRoot = null;
        if ($name === 'synthetic-debian-integrity') {
            $temporaryRoot = sys_get_temp_dir() . '/pra-advisory-integrity-' . bin2hex(random_bytes(8));
            $this->copyDirectory($fixtureRoot, $temporaryRoot);
            unlink($temporaryRoot . '/proc/123/exe');
            self::assertTrue(symlink('../../usr/sbin/php-fpm8.2', $temporaryRoot . '/proc/123/exe'));
            $root = $temporaryRoot;
        } elseif ($name === 'synthetic-debian-apache-integrity') {
            $temporaryRoot = sys_get_temp_dir() . '/pra-advisory-apache-integrity-' . bin2hex(random_bytes(8));
            $this->copyDirectory($fixtureRoot, $temporaryRoot);
            $this->materializeApacheProcLinks($temporaryRoot);
            $root = $temporaryRoot;
        } elseif ($name === 'ubuntu-apache') {
            $temporaryRoot = sys_get_temp_dir() . '/pra-advisory-ubuntu-apache-' . bin2hex(random_bytes(8));
            $this->copyDirectory($fixtureRoot, $temporaryRoot);
            $this->materializeApacheProcLinks($temporaryRoot, 456);
            $root = $temporaryRoot;
        }

        try {
            return (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-10-25T00:00:00Z',
            ))->collect();
        } finally {
            if ($temporaryRoot !== null) {
                $this->removeDirectory($temporaryRoot);
            }
        }
    }

    private function materializeApacheProcLinks(string $root, int $pid = 789): void
    {
        foreach ([
            '/proc/' . $pid . '/ns/mnt',
            '/proc/self/ns/mnt',
        ] as $relativePath) {
            $path = $root . $relativePath;
            $target = file_get_contents($path);
            self::assertIsString($target);
            self::assertNotSame('', trim($target));
            unlink($path);
            self::assertTrue(symlink(trim($target), $path));
        }
    }

    /** @phpstan-return RuntimeInventory */
    private function collectInventoryWithApacheNamespaceMismatch(): array
    {
        $fixtureRoot = dirname(__DIR__) . '/fixtures/runtime/synthetic-debian-apache-integrity';
        $temporaryRoot = sys_get_temp_dir() . '/pra-apache-namespace-mismatch-' . bin2hex(random_bytes(8));
        $this->copyDirectory($fixtureRoot, $temporaryRoot);
        file_put_contents($temporaryRoot . '/proc/789/ns/mnt', 'mnt:[4026531841]');
        $this->materializeApacheProcLinks($temporaryRoot);

        try {
            return (new RuntimeInventoryCollector(
                new FixtureProcessRunner($temporaryRoot),
                $temporaryRoot,
                '2026-10-25T00:00:00Z',
            ))->collect();
        } finally {
            $this->removeDirectory($temporaryRoot);
        }
    }

    /** @phpstan-return RuntimeInventory */
    private function collectInventoryWithFpmNamespaceMismatch(): array
    {
        $fixtureRoot = dirname(__DIR__) . '/fixtures/runtime/debian-fpm';
        $temporaryRoot = sys_get_temp_dir() . '/pra-fpm-root-mismatch-' . bin2hex(random_bytes(8));
        $this->copyDirectory($fixtureRoot, $temporaryRoot);
        mkdir($temporaryRoot . '/worker-root', 0777, true);
        unlink($temporaryRoot . '/proc/123/root');
        self::assertTrue(symlink('../../worker-root', $temporaryRoot . '/proc/123/root'));

        try {
            return (new RuntimeInventoryCollector(
                new FixtureProcessRunner($temporaryRoot),
                $temporaryRoot,
                '2026-10-25T00:00:00Z',
            ))->collect();
        } finally {
            $this->removeDirectory($temporaryRoot);
        }
    }

    /** @phpstan-return RuntimeInventory */
    private function collectInventoryWithFpmPoolNamespaceMismatch(): array
    {
        $fixtureRoot = dirname(__DIR__) . '/fixtures/runtime/rhel10-fpm-pool-override';
        $temporaryRoot = sys_get_temp_dir() . '/pra-fpm-pool-root-mismatch-' . bin2hex(random_bytes(8));
        $this->copyDirectory($fixtureRoot, $temporaryRoot);
        mkdir($temporaryRoot . '/worker-root', 0777, true);
        unlink($temporaryRoot . '/proc/790/root');
        self::assertTrue(symlink('../../worker-root', $temporaryRoot . '/proc/790/root'));

        try {
            return (new RuntimeInventoryCollector(
                new FixtureProcessRunner($temporaryRoot),
                $temporaryRoot,
                '2026-10-25T00:00:00Z',
            ))->collect();
        } finally {
            $this->removeDirectory($temporaryRoot);
        }
    }

    /** @phpstan-return RuntimeInventory */
    private function collectInventoryWithMixedApacheModuleDeletion(): array
    {
        $fixtureRoot = dirname(__DIR__) . '/fixtures/runtime/ubuntu-apache';
        $temporaryRoot = sys_get_temp_dir() . '/pra-apache-mixed-deleted-' . bin2hex(random_bytes(8));
        $this->copyDirectory($fixtureRoot, $temporaryRoot);
        $mapsPath = $temporaryRoot . '/proc/456/maps';
        $maps = file_get_contents($mapsPath);
        self::assertIsString($maps);
        file_put_contents(
            $mapsPath,
            $maps . "7f000100-7f001000 r-xp 00000000 08:01 12346 /usr/lib/apache2/modules/libphp8.2.so (deleted)\n",
        );

        try {
            return (new RuntimeInventoryCollector(
                new FixtureProcessRunner($temporaryRoot),
                $temporaryRoot,
                '2026-10-25T00:00:00Z',
            ))->collect();
        } finally {
            $this->removeDirectory($temporaryRoot);
        }
    }

    /** @phpstan-return RuntimeInventory */
    private function collectInventoryWithApacheModule(string $modulePath, ?string $distributionOverride = null): array
    {
        $fixtureRoot = dirname(__DIR__) . '/fixtures/runtime/ubuntu-apache';
        $temporaryRoot = sys_get_temp_dir() . '/pra-apache-module-layout-' . bin2hex(random_bytes(8));
        $this->copyDirectory($fixtureRoot, $temporaryRoot);
        $mapsPath = $temporaryRoot . '/proc/456/maps';
        $maps = file_get_contents($mapsPath);
        self::assertIsString($maps);
        self::assertStringContainsString('/usr/lib/apache2/modules/libphp8.3.so', $maps);
        file_put_contents($mapsPath, str_replace('/usr/lib/apache2/modules/libphp8.3.so', $modulePath, $maps));
        if ($distributionOverride !== null) {
            file_put_contents(
                $temporaryRoot . '/etc/os-release',
                'ID=' . $distributionOverride . "\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n",
            );
        }

        try {
            return (new RuntimeInventoryCollector(
                new FixtureProcessRunner($temporaryRoot),
                $temporaryRoot,
                '2026-10-25T00:00:00Z',
            ))->collect();
        } finally {
            $this->removeDirectory($temporaryRoot);
        }
    }

    private function copyDirectory(string $source, string $destination): void
    {
        mkdir($destination, 0777, true);
        foreach (new \DirectoryIterator($source) as $entry) {
            if ($entry->isDot()) {
                continue;
            }
            $target = $destination . '/' . $entry->getFilename();
            if ($entry->isLink()) {
                $linkTarget = readlink($entry->getPathname());
                if (is_string($linkTarget)) {
                    symlink($linkTarget, $target);
                }
            } elseif ($entry->isDir()) {
                $this->copyDirectory($entry->getPathname(), $target);
            } else {
                copy($entry->getPathname(), $target);
            }
        }
    }

    private function removeDirectory(string $directory): void
    {
        foreach (new \DirectoryIterator($directory) as $entry) {
            if ($entry->isDot()) {
                continue;
            }
            if ($entry->isLink() || !$entry->isDir()) {
                unlink($entry->getPathname());
            } else {
                $this->removeDirectory($entry->getPathname());
            }
        }
        rmdir($directory);
    }

    /** @param RuntimeInventory $inventory
     * @phpstan-return array{RuntimeInventory, AdvisoryEvaluation}
     */
    private function evaluateInventory(array $inventory, ?AdvisoryCatalog $catalog = null): array
    {
        $evaluation = (new AdvisoryEvaluator())->evaluate($inventory, $catalog ?? AdvisoryCatalog::load());

        return [$inventory, $evaluation];
    }

    /** @phpstan-param RuntimeAuditReport $report */
    private function countReportFactsWithPrefix(array $report, string $prefix): int
    {
        $count = 0;
        foreach ($report['records'] as $record) {
            if (($record['record_type'] ?? null) !== 'observation' || !is_array($record['facts'] ?? null)) {
                continue;
            }
            foreach ($record['facts'] as $fact) {
                if (is_array($fact) && is_string($fact['key'] ?? null) && str_starts_with($fact['key'], $prefix)) {
                    ++$count;
                }
            }
        }

        return $count;
    }

    /** @phpstan-param RuntimeAuditReport $report
     * @return array<string, array<string, mixed>>
     */
    private function reportSourceMap(array $report): array
    {
        /** @var array<string, array<string, mixed>> $sources */
        $sources = [];
        foreach ($report['records'] as $record) {
            if (($record['record_type'] ?? null) !== 'observation' || !is_array($record['sources'] ?? null)) {
                continue;
            }
            foreach ($record['sources'] as $source) {
                if (!is_array($source)) {
                    continue;
                }
                $sourceId = $source['source_id'] ?? null;
                if (!is_string($sourceId)) {
                    continue;
                }
                /** @var array<string, mixed> $sourceRecord */
                $sourceRecord = $source;
                $sources[$sourceId] = $sourceRecord;
            }
        }

        return $sources;
    }

    /** @phpstan-param RuntimeInventory $inventory */
    private function appendCliRuntime(array &$inventory, string $binaryPath, string $version, int $runtimeIndex): string
    {
        $sourceId = null;
        foreach ($inventory['facts'] as $fact) {
            if ($fact['key'] === 'runtime.cli.1.version') {
                $sourceId = $fact['source_id'];
                break;
            }
        }
        if (!is_string($sourceId)) {
            throw new \LogicException('The fixture must include a CLI version source.');
        }

        $runtimeId = 'cli-' . substr(hash('sha256', $binaryPath), 0, 20);
        $inventory['runtimes'][] = [
            'id' => $runtimeId,
            'kind' => 'cli',
            'binary_path' => $binaryPath,
            'version' => $version,
            'sapi' => 'cli',
            'extensions' => [],
        ];
        $runtimeFacts = [
            'version' => $version,
            'id' => $runtimeId,
            'sapi' => 'cli',
            'binary_path' => $binaryPath,
            'extensions' => [],
        ];
        foreach ($runtimeFacts as $name => $value) {
            $key = 'runtime.cli.' . $runtimeIndex . '.' . $name;
            $inventory['facts'][] = [
                'fact_id' => 'fact.' . $key,
                'key' => $key,
                'value' => $value,
                'source_id' => $sourceId,
            ];
        }

        return $runtimeId;
    }

    /**
     * The configuration_exposure fact value of the (single) FPM worker target for an advisory.
     *
     * @phpstan-param AdvisoryEvaluation $evaluation
     */
    private function workerExposure(array $evaluation, string $cve): mixed
    {
        foreach ($evaluation['facts'] as $fact) {
            if (preg_match('/\Aadvisory\.' . preg_quote($cve, '/') . '\.worker-[0-9]+-[0-9a-z]+\.configuration_exposure\z/', $fact['key']) === 1) {
                return $fact['value'];
            }
        }

        return null;
    }

    /**
     * @phpstan-param AdvisoryEvaluation $evaluation
     * @phpstan-return array<string, AdvisoryAssessment>
     */
    private function assessmentMap(array $evaluation): array
    {
        $result = [];
        foreach ($evaluation['assessments'] as $assessment) {
            $recordParts = explode(':', $assessment['record_id']);
            $subjectId = $assessment['subject_id'];
            $rank = str_starts_with($subjectId, 'worker-') || str_starts_with($subjectId, 'apache-')
                ? 3
                : (str_starts_with($subjectId, 'cli-') ? 2 : (str_starts_with($subjectId, 'package-') ? 1 : 0));
            $current = $result[$recordParts[1]] ?? null;
            $currentSubjectId = is_array($current) ? $current['subject_id'] : '';
            $currentRank = str_starts_with($currentSubjectId, 'worker-') || str_starts_with($currentSubjectId, 'apache-')
                ? 3
                : (str_starts_with($currentSubjectId, 'cli-') ? 2 : (str_starts_with($currentSubjectId, 'package-') ? 1 : -1));
            if ($rank > $currentRank) {
                $result[$recordParts[1]] = $assessment;
            }
        }

        return $result;
    }

    /**
     * @phpstan-param AdvisoryEvaluation $evaluation
     * @phpstan-return AdvisoryAssessment|null
     */
    private function assessmentForSubject(array $evaluation, string $cve, string $subjectId): ?array
    {
        foreach ($evaluation['assessments'] as $assessment) {
            if ($assessment['subject_id'] === $subjectId
                && str_starts_with($assessment['record_id'], 'assessment:' . $cve . ':')) {
                return $assessment;
            }
        }

        return null;
    }

    /** @phpstan-param AdvisoryEvaluation $evaluation
     * @return array<string, mixed>
     */
    private function factMap(array $evaluation): array
    {
        $result = [];
        foreach ($evaluation['facts'] as $fact) {
            $result[$fact['key']] = $fact['value'];
        }

        return $result;
    }

    /**
     * @param list<string> $command
     * @return array{stdout: string, stderr: string, exit: int}
     */
    private function runCli(array $command, string $stdin): array
    {
        $process = proc_open($command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, dirname(__DIR__, 2));
        self::assertIsResource($process);
        fwrite($pipes[0], $stdin);
        fclose($pipes[0]);
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exit = proc_close($process);

        self::assertIsString($stdout);
        self::assertIsString($stderr);

        return ['stdout' => $stdout, 'stderr' => $stderr, 'exit' => $exit];
    }
}
