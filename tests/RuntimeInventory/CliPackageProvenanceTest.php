<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests\RuntimeInventory;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpRuntimeAudit\Advisories\AdvisoryCatalog;
use voku\PhpRuntimeAudit\Advisories\AdvisoryEvaluator;
use voku\PhpRuntimeAudit\RuntimeInventory\FixtureProcessRunner;
use voku\PhpRuntimeAudit\RuntimeInventory\RuntimeInventoryCollector;
use voku\PhpRuntimeAudit\RuntimeInventory\RuntimePackageProvenance;

/**
 * A CLI binary is proven against the local dpkg database the way an FPM worker is, but for the
 * on-disk file: the next invocation runs it, and no process exists whose loaded image could be read.
 *
 * @phpstan-import-type RuntimeInventory from RuntimeInventoryCollector
 */
final class CliPackageProvenanceTest extends TestCase
{
    private const CLI_PATH = '/usr/bin/php8.2';
    private const PACKAGE_VERSION = '8.2.35-1~deb12u1';

    private string $root;

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . '/pra-cli-integrity-' . bin2hex(random_bytes(8));
        $this->copyDirectory(dirname(__DIR__) . '/fixtures/runtime/synthetic-debian-integrity', $this->root);
        // The FPM fixture binary is a minimal ELF image; reuse it as a distinct CLI binary.
        $elf = file_get_contents($this->root . '/usr/sbin/php-fpm8.2');
        self::assertIsString($elf);
        file_put_contents($this->root . self::CLI_PATH, $elf . "\ncli\n");
        chmod($this->root . self::CLI_PATH, 0755);
        $this->writeChecksums('php8.2-cli.md5sums', md5($elf . "\ncli\n") . '  usr/bin/php8.2' . "\n");
        file_put_contents(
            $this->root . '/var/lib/dpkg/status',
            "Package: php8.2-fpm\nStatus: install ok installed\nArchitecture: amd64\nVersion: 8.2.35-1~deb12u1\n\n"
            . "Package: php8.2-cli\nStatus: install ok installed\nArchitecture: amd64\nVersion: " . self::PACKAGE_VERSION . "\n",
        );
        $commands = json_decode((string) file_get_contents($this->root . '/commands.json'), true, 32, JSON_THROW_ON_ERROR);
        self::assertIsArray($commands);
        self::assertIsArray($commands['commands']);
        // /usr/bin/php8.2 is one of the collector's fixed probes.
        $commands['commands']['php-8.2'] = $commands['commands']['php-usr-bin'];
        file_put_contents($this->root . '/commands.json', json_encode($commands, JSON_THROW_ON_ERROR));
    }

    protected function tearDown(): void
    {
        $this->removeDirectory($this->root);
    }

    public function test_a_cli_binary_matching_its_package_checksums_is_proven_and_gets_the_vendor_verdict(): void
    {
        $inventory = $this->collect();
        $index = $this->cliIndex($inventory);
        $proof = $inventory['runtimes'][$index]['package_provenance'] ?? null;
        self::assertIsArray($proof);
        self::assertTrue($proof['verified']);
        self::assertSame('php8.2-cli', $proof['package_name']);
        self::assertSame(self::PACKAGE_VERSION, $proof['package_version']);
        self::assertSame(self::CLI_PATH, $proof['executable_path']);
        self::assertSame('dpkg_md5sums_installed_file', $proof['method']);
        self::assertNotEmpty($proof['evidence_source_ids']);
        $factId = 'fact.runtime.cli.' . ($index + 1) . '.package_provenance';
        $factIds = [];
        foreach ($inventory['facts'] as $fact) {
            $factIds[] = $fact['fact_id'];
        }
        self::assertContains($factId, $factIds);

        $assessment = $this->cliAssessment($inventory, 'CVE-2026-109618');
        self::assertSame('verified_fixed', $assessment['patch_status']);
        $rationale = json_encode($assessment['rationale'], JSON_THROW_ON_ERROR);
        self::assertStringContainsString('The CLI executable on disk matches the dpkg manifest of the exact sourced fixed vendor package build', $rationale);
        self::assertStringContainsString('CLI processes already running are not covered', $rationale);
        self::assertStringNotContainsString('web worker', $rationale);
        self::assertIsArray($assessment['patch_evidence_ids']);
        self::assertContains($factId, $assessment['patch_evidence_ids']);
    }

    public function test_a_proven_cli_binary_newer_than_the_fixed_build_says_what_was_proven(): void
    {
        $this->replaceInFile('/var/lib/dpkg/status', 'Version: ' . self::PACKAGE_VERSION . "\n", "Version: 8.2.35-1~deb12u2\n");
        $this->replaceInFile('/commands.json', 'php8.2-cli\\t' . self::PACKAGE_VERSION, 'php8.2-cli\\t8.2.35-1~deb12u2');

        $assessment = $this->cliAssessment($this->collect(), 'CVE-2026-109618');

        self::assertSame('verified_fixed', $assessment['patch_status']);
        $rationale = json_encode($assessment['rationale'], JSON_THROW_ON_ERROR);
        self::assertStringContainsString('The CLI executable on disk matches the dpkg manifest of a vendor package build newer than the sourced fixed build', $rationale);
        self::assertStringNotContainsString('web worker', $rationale);
    }

    /** @return iterable<string, array{string|null, bool, string}> */
    public static function cliBuildsAgainstTheDecemberDebianRule(): iterable
    {
        yield 'a proven CLI below DLA-4993-1' => [null, true, 'potentially_affected'];
        yield 'a proven CLI at the build DLA-4993-1 published' => ['8.2.37-1~deb12u1', true, 'verified_fixed'];
        yield 'an unproven CLI at that build' => ['8.2.37-1~deb12u1', false, 'unknown'];
    }

    #[DataProvider('cliBuildsAgainstTheDecemberDebianRule')]
    public function test_a_cli_binary_is_ordered_against_the_december_debian_build_only_when_proven(?string $build, bool $proven, string $expected): void
    {
        if ($build !== null) {
            $this->replaceInFile('/var/lib/dpkg/status', 'Version: ' . self::PACKAGE_VERSION . "\n", 'Version: ' . $build . "\n");
            $this->replaceInFile('/commands.json', 'php8.2-cli\\t' . self::PACKAGE_VERSION, 'php8.2-cli\\t' . $build);
            // The CLI reports the upstream release its package build carries.
            $this->replaceInFile('/commands.json', '\\"version\\":\\"8.2.35\\"', '\\"version\\":\\"8.2.37\\"');
        }
        if (!$proven) {
            file_put_contents($this->root . self::CLI_PATH, "tampered\n", FILE_APPEND);
        }

        $assessment = $this->cliAssessment($this->collect(), 'CVE-2026-151113');

        self::assertSame($expected, $assessment['patch_status']);
    }

    /** @return iterable<string, array{string, string}> */
    public static function cliBinariesThatAreNotProven(): iterable
    {
        yield 'a binary that differs from the package checksum' => ['tampered-binary', 'binary_integrity_unavailable'];
        yield 'a symlinked binary' => ['symlinked-binary', 'executable_identity_unavailable'];
        yield 'no checksum manifest' => ['missing-checksums', 'package_checksums_unavailable'];
        yield 'two checksum manifests' => ['ambiguous-checksums', 'package_checksums_unavailable'];
        yield 'a checksum manifest without the binary' => ['unlisted-binary', 'package_ownership_ambiguous'];
        yield 'a package status at another version' => ['status-version-mismatch', 'package_status_mismatch'];
        yield 'a removed package with leftover configuration' => ['config-files-only', 'package_status_mismatch'];
        yield 'a non-dpkg distribution' => ['rhel', 'unsupported_package_integrity'];
    }

    #[DataProvider('cliBinariesThatAreNotProven')]
    public function test_a_cli_binary_without_a_complete_package_proof_stays_unverified_and_unknown(string $mutation, string $reason): void
    {
        match ($mutation) {
            'tampered-binary' => file_put_contents($this->root . self::CLI_PATH, "tampered\n", FILE_APPEND),
            'symlinked-binary' => $this->replaceWithSymlink(),
            'missing-checksums' => unlink($this->root . '/var/lib/dpkg/info/php8.2-cli.md5sums'),
            'ambiguous-checksums' => $this->writeChecksums(
                'php8.2-cli:amd64.md5sums',
                (string) file_get_contents($this->root . '/var/lib/dpkg/info/php8.2-cli.md5sums'),
            ),
            'unlisted-binary' => $this->writeChecksums('php8.2-cli.md5sums', md5('other') . "  usr/share/doc/php8.2-cli/README\n"),
            'status-version-mismatch' => $this->replaceInFile('/var/lib/dpkg/status', 'Version: ' . self::PACKAGE_VERSION . "\n", "Version: 8.2.34-1~deb12u1\n"),
            'config-files-only' => $this->replaceInFile('/var/lib/dpkg/status', "Package: php8.2-cli\nStatus: install ok installed", "Package: php8.2-cli\nStatus: deinstall ok config-files"),
            'rhel' => file_put_contents($this->root . '/etc/os-release', "ID=rhel\nVERSION_ID=\"10.0\"\n"),
            default => self::fail('Unknown mutation ' . $mutation),
        };

        $inventory = $this->collect();
        $index = $this->cliIndex($inventory);
        $proof = $inventory['runtimes'][$index]['package_provenance'] ?? null;
        self::assertIsArray($proof);
        self::assertFalse($proof['verified']);
        self::assertSame($reason, $proof['reason']);
        if ($mutation === 'rhel') {
            return;
        }
        self::assertSame('unknown', $this->cliAssessment($inventory, 'CVE-2026-109618')['patch_status']);
    }

    /** @return iterable<string, array{string, string}> */
    public static function proofsThatDoNotDescribeTheCliBinary(): iterable
    {
        yield 'another package' => ['package_name', 'php8.2-fpm'];
        yield 'another package version' => ['package_version', '8.2.36-1~deb12u1'];
        yield 'another executable' => ['executable_path', '/usr/sbin/php-fpm8.2'];
    }

    /** @param 'package_name'|'package_version'|'executable_path' $field */
    #[DataProvider('proofsThatDoNotDescribeTheCliBinary')]
    public function test_the_evaluator_accepts_only_a_proof_naming_the_cli_binarys_own_package_and_path(string $field, string $value): void
    {
        $inventory = $this->collect();
        $index = $this->cliIndex($inventory);
        $proof = $inventory['runtimes'][$index]['package_provenance'] ?? null;
        self::assertIsArray($proof);
        self::assertTrue($proof['verified']);
        $proof[$field] = $value;
        $runtime = $inventory['runtimes'][$index];
        $runtime['package_provenance'] = $proof;
        $inventory['runtimes'][$index] = $runtime;

        self::assertSame('unknown', $this->cliAssessment($inventory, 'CVE-2026-109618')['patch_status']);
    }

    /** @return iterable<string, array{string|null}> */
    public static function unmappedCliPaths(): iterable
    {
        yield 'the unversioned alternatives name' => ['/usr/bin/php'];
        yield 'a local build' => ['/usr/local/bin/php8.2'];
        yield 'a path traversal' => ['/usr/bin/../bin/php8.2'];
        yield 'no path' => [null];
    }

    #[DataProvider('unmappedCliPaths')]
    public function test_a_cli_path_without_a_versioned_package_mapping_is_not_attributed(?string $path): void
    {
        $result = (new RuntimePackageProvenance($this->root))->checkCliBinary(
            'debian',
            'dpkg',
            [['name' => 'php8.2-cli', 'version' => self::PACKAGE_VERSION]],
            $path,
        );

        self::assertFalse($result['provenance']['verified']);
        self::assertSame('unsupported_executable_path', $result['provenance']['reason']);
        self::assertSame([], $result['sources']);
    }

    /** @phpstan-param RuntimeInventory $inventory */
    private function cliIndex(array $inventory): int
    {
        foreach ($inventory['runtimes'] as $index => $runtime) {
            if ($runtime['binary_path'] === self::CLI_PATH) {
                return $index;
            }
        }
        self::fail('The fixture CLI binary was not discovered.');
    }

    /**
     * @phpstan-param RuntimeInventory $inventory
     * @return array<string, mixed>
     */
    private function cliAssessment(array $inventory, string $cve): array
    {
        $subjectId = $inventory['runtimes'][$this->cliIndex($inventory)]['id'];
        $evaluation = (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load());
        foreach ($evaluation['assessments'] as $assessment) {
            if ($assessment['record_id'] === 'assessment:' . $cve . ':' . $subjectId) {
                return $assessment;
            }
        }
        self::fail('No assessment for ' . $cve . ' on the CLI subject.');
    }

    /** @return RuntimeInventory */
    private function collect(): array
    {
        return (new RuntimeInventoryCollector(new FixtureProcessRunner($this->root), $this->root, '2026-12-18T00:00:00Z', '/usr/bin'))->collect();
    }

    private function writeChecksums(string $file, string $contents): void
    {
        file_put_contents($this->root . '/var/lib/dpkg/info/' . $file, $contents);
    }

    private function replaceWithSymlink(): void
    {
        rename($this->root . self::CLI_PATH, $this->root . '/usr/bin/php8.2-real');
        self::assertTrue(symlink('php8.2-real', $this->root . self::CLI_PATH));
    }

    private function replaceInFile(string $path, string $search, string $replace): void
    {
        $contents = file_get_contents($this->root . $path);
        self::assertIsString($contents);
        self::assertStringContainsString($search, $contents);
        file_put_contents($this->root . $path, str_replace($search, $replace, $contents));
    }

    private function copyDirectory(string $source, string $destination): void
    {
        mkdir($destination, 0777, true);
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($source, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::SELF_FIRST,
        );
        foreach ($iterator as $item) {
            self::assertInstanceOf(\SplFileInfo::class, $item);
            $target = $destination . '/' . substr($item->getPathname(), strlen($source) + 1);
            if ($item->isLink()) {
                symlink((string) readlink($item->getPathname()), $target);
            } elseif ($item->isDir()) {
                mkdir($target, 0777, true);
            } else {
                copy($item->getPathname(), $target);
                chmod($target, $item->getPerms() & 0777);
            }
        }
    }

    private function removeDirectory(string $directory): void
    {
        if (!is_dir($directory) || is_link($directory)) {
            return;
        }
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($directory, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST,
        );
        foreach ($iterator as $item) {
            self::assertInstanceOf(\SplFileInfo::class, $item);
            $item->isDir() && !$item->isLink() ? rmdir($item->getPathname()) : unlink($item->getPathname());
        }
        rmdir($directory);
    }
}
