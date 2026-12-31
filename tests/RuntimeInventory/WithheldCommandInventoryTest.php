<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests\RuntimeInventory;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpRuntimeAudit\Advisories\AdvisoryCatalog;
use voku\PhpRuntimeAudit\Advisories\AdvisoryEvaluator;
use voku\PhpRuntimeAudit\Advisories\RuntimeAuditReportBuilder;
use voku\PhpRuntimeAudit\Remediation\RemediationPlanBuilder;
use voku\PhpRuntimeAudit\Remediation\RemediationReportMarkdownRenderer;
use voku\PhpRuntimeAudit\RuntimeInventory\ProcessCommandSpec;
use voku\PhpRuntimeAudit\RuntimeInventory\ProcessResult;
use voku\PhpRuntimeAudit\RuntimeInventory\ProcessRunner;
use voku\PhpRuntimeAudit\RuntimeInventory\RuntimeInventoryCollector;
use voku\PhpRuntimeAudit\RuntimeInventory\SystemProcessRunner;

/**
 * Where the sandbox cannot be built, no command runs. The audit then reads the PHP version, and on
 * Alpine the package list, from the files.
 *
 * @phpstan-import-type RuntimeInventory from RuntimeInventoryCollector
 */
final class WithheldCommandInventoryTest extends TestCase
{
    private const FAILED_IN_SANDBOX = 'network isolation or isolated command failed; facts are unavailable';
    private const MAX_APK_DATABASE_BYTES = 8_388_608;
    private const APK_CHECKSUM = "C:Q1fixture0123456789abcdefghij=\n";

    private string $root;

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . '/pra-withheld-' . bin2hex(random_bytes(8));
        foreach (['/etc', '/usr/bin', '/usr/sbin', '/usr/local/bin', '/usr/local/sbin', '/sbin', '/lib/apk/db'] as $folder) {
            mkdir($this->root . $folder, 0777, true);
        }
        file_put_contents($this->root . '/etc/os-release', "ID=alpine\nVERSION_ID=3.25.1\n");
        file_put_contents($this->root . '/sbin/apk', 'fixture apk executable');
        file_put_contents($this->root . '/lib/apk/db/installed', self::apkRecord('musl', '1.2.6-r4') . self::apkRecord('.redis-rundeps', '20261218.101112') . self::apkRecord('_build:deps', '20261218.101113')
            . str_replace("F:usr/bin\n", "S:1\nI:1\nt:1795976648\nq:1000\nr:busybox<1.37.0-r5 icu\ns:testing\nf:s\nF:usr/bin\n", self::apkRecord('alpine-baselayout', '3.8.0-r0')));
    }

    protected function tearDown(): void
    {
        $entries = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($this->root, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST,
        );
        foreach ($entries as $entry) {
            assert($entry instanceof \SplFileInfo);
            $entry->isDir() && !$entry->isLink() ? rmdir($entry->getPathname()) : unlink($entry->getPathname());
        }
        rmdir($this->root);
    }

    /** @return iterable<string, array{string}> */
    public static function withheld(): iterable
    {
        yield 'the sandbox was refused' => [SystemProcessRunner::ERROR_SANDBOX_REFUSED];
        yield 'setpriv or unshare is missing' => [SystemProcessRunner::ERROR_SANDBOX_TOOLS_MISSING];
    }

    #[DataProvider('withheld')]
    public function test_the_official_image_gets_its_verdicts_from_files(string $error): void
    {
        $this->writePhp('/usr/local/bin/php', 'cli', '8.4.29');

        $inventory = $this->collect($error);

        self::assertSame(['8.4.29'], array_column($inventory['runtimes'], 'version'));
        self::assertSame('apk', $inventory['package_manager']);
        self::assertSame('attempted', $inventory['package_inventory_state']);
        self::assertSame([], $inventory['packages'], 'the names of virtual packages can start with a dot or an underscore');
        self::assertNull(self::gap($inventory, 'runtime.cli'));
        self::assertNull(self::gap($inventory, 'runtime.discovery'));
        self::assertNotNull(self::gap($inventory, 'runtime.command_isolation'), 'the report still says that no command ran');
        self::assertSame(['verified_fixed' => 30, 'not_affected' => 3, 'needs_investigation' => 1], self::verdicts($inventory, 'cli-'));
        $markdown = self::markdown($inventory);
        self::assertStringContainsString('| CLI binary /usr/local/bin/php (PHP 8.4.29, read from the file) |', $markdown);
        self::assertStringNotContainsString('The package list is unknown', $markdown);
    }

    /** @return iterable<string, array{string}> */
    public static function howTheListWasRead(): iterable
    {
        yield 'apk ran in the sandbox' => ['command'];
        yield 'read from the file' => ['file'];
    }

    #[DataProvider('howTheListWasRead')]
    public function test_a_virtual_package_with_php_in_its_name_does_not_hide_an_upstream_build(string $how): void
    {
        $this->writePhp('/usr/local/bin/php', 'cli', '8.4.29');
        file_put_contents($this->root . '/lib/apk/db/installed', self::apkRecord('.phpexts-rundeps', '20261217.151420', false), FILE_APPEND);

        $inventory = $this->collectWithList($how, ['.phpexts-rundeps-20261217.151420']);

        self::assertSame('attempted', $inventory['package_inventory_state']);
        self::assertSame(0, self::fact($inventory, 'packages.php_named_record_count')['value'] ?? null);
        self::assertSame(1, self::fact($inventory, 'packages.virtual_php_named_record_count')['value'] ?? null);
        self::assertSame(
            ['package_database', 'file:/lib/apk/db/installed', 'sha256:' . hash_file('sha256', $this->root . '/lib/apk/db/installed')],
            self::sourceOf($inventory, 'packages.virtual_php_named_record_count'),
        );
        self::assertSame(['verified_fixed' => 30, 'not_affected' => 3, 'needs_investigation' => 1], self::verdicts($inventory, 'cli-'));
    }

    /** @return iterable<string, array{string, string, list<string>}> */
    public static function recordsThatStillCount(): iterable
    {
        $virtual = self::apkRecord('.phpexts-rundeps', '20261217.151420', false);
        foreach (['command', 'file'] as $how) {
            yield $how . ': no leading dot' => [$how, self::apkRecord('php-rundeps', '20261217.151420', false), ['php-rundeps-20261217.151420']];
            yield $how . ': underscore' => [$how, self::apkRecord('_php-rundeps', '20261217.151420', false), ['_php-rundeps-20261217.151420']];
            yield $how . ': leading dot, but files' => [$how, self::apkRecord('.php-local', '8.4.29-r0'), ['.php-local-8.4.29-r0']];
            yield $how . ': the same line once with files' => [$how, $virtual . self::apkRecord('.phpexts-rundeps', '20261217.151420'), ['.phpexts-rundeps-20261217.151420']];
        }
        yield 'command: the database does not name it' => ['command', '', ['.phpexts-rundeps-20261217.151420']];
        yield 'command: another version than in the database' => ['command', $virtual, ['.phpexts-rundeps-20261218.000000']];
        yield 'command: damaged database' => ['command', substr($virtual, 0, -1), ['.phpexts-rundeps-20261217.151420']];
    }

    /** @param list<string> $lines */
    #[DataProvider('recordsThatStillCount')]
    public function test_another_record_with_php_in_its_name_still_counts(string $how, string $records, array $lines): void
    {
        $this->writePhp('/usr/local/bin/php', 'cli', '8.4.29');
        file_put_contents($this->root . '/lib/apk/db/installed', $records, FILE_APPEND);

        $inventory = $this->collectWithList($how, $lines);

        self::assertSame(1, min(1, self::fact($inventory, 'packages.php_named_record_count')['value'] ?? 0));
        self::assertNull(self::fact($inventory, 'packages.virtual_php_named_record_count'));
        self::assertSame(['not_affected' => 3, 'unknown' => 31], self::verdicts($inventory, 'cli-'));
    }

    /**
     * @param list<string> $lines what "apk info -v" prints besides musl
     *
     * @return RuntimeInventory
     */
    private function collectWithList(string $how, array $lines): array
    {
        if ($how === 'file') {
            return $this->collect(SystemProcessRunner::ERROR_SANDBOX_REFUSED);
        }

        $runner = new class (implode("\n", ['musl-1.2.6-r4', ...$lines]) . "\n") implements ProcessRunner {
            public function __construct(private readonly string $listing) {}

            public function run(ProcessCommandSpec $command): ProcessResult
            {
                return match ($command->id()) {
                    'apk-packages' => new ProcessResult(0, $this->listing),
                    default => new ProcessResult(0, '{"version":"8.4.29","sapi":"cli","extensions":["Core"]}'),
                };
            }
        };

        return (new RuntimeInventoryCollector($runner, $this->root, '2026-12-31T00:00:00Z', '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin'))->collect();
    }

    public function test_the_source_of_a_version_and_of_the_package_list_is_the_file(): void
    {
        $this->writePhp('/usr/bin/php84', 'cli', '8.4.29');
        $this->writePhp('/usr/sbin/php-fpm84', 'fpm', '8.4.29');
        file_put_contents($this->root . '/lib/apk/db/installed', self::apkRecord('php84', '8.4.29-r0'), FILE_APPEND);

        $inventory = $this->collect(SystemProcessRunner::ERROR_SANDBOX_REFUSED);

        foreach (['runtime.cli.1' => '/usr/bin/php84', 'runtime.fpm_executable.1' => '/usr/sbin/php-fpm84'] as $prefix => $path) {
            self::assertSame($path, self::fact($inventory, $prefix . '.binary_path')['value'] ?? null);
            self::assertSame('8.4.29', self::fact($inventory, $prefix . '.version')['value'] ?? null);
            self::assertSame('read_from_file', self::fact($inventory, $prefix . '.version_origin')['value'] ?? null);
            self::assertSame(
                ['file', 'file:' . $path, 'sha256:' . hash_file('sha256', $this->root . $path)],
                self::sourceOf($inventory, $prefix . '.version'),
            );
        }
        self::assertSame([['name' => 'php84', 'version' => '8.4.29-r0', 'architecture' => null]], $inventory['packages']);
        self::assertSame(
            ['package_database', 'file:/lib/apk/db/installed', 'sha256:' . hash_file('sha256', $this->root . '/lib/apk/db/installed')],
            self::sourceOf($inventory, 'packages.state'),
        );
        self::assertSame(['verified_fixed' => 30, 'not_affected' => 3, 'needs_investigation' => 1], self::verdicts($inventory, 'package-'));
        self::assertSame(['not_affected' => 3, 'unknown' => 31], self::verdicts($inventory, 'cli-'), 'the file is not proven to come from the package');
        $markdown = self::markdown($inventory);
        self::assertStringContainsString('CLI binary /usr/bin/php84 (PHP 8.4.29, read from the file)', $markdown);
        self::assertStringContainsString('PHP-FPM executable /usr/sbin/php-fpm84 (PHP 8.4.29, read from the file)', $markdown);
    }

    public function test_a_running_worker_gets_its_version_from_the_file(): void
    {
        $this->copyDirectory(dirname(__DIR__) . '/fixtures/runtime/alpine-fpm/proc', $this->root . '/proc');
        foreach (['self', '800'] as $process) {
            unlink($this->root . '/proc/' . $process . '/root');
            symlink($this->root, $this->root . '/proc/' . $process . '/root');
            unlink($this->root . '/proc/' . $process . '/ns/mnt');
            symlink('mnt:[4026531836]', $this->root . '/proc/' . $process . '/ns/mnt');
        }
        $this->writePhp('/usr/sbin/php-fpm82', 'fpm', '8.2.36');

        $inventory = $this->collect(SystemProcessRunner::ERROR_SANDBOX_REFUSED);

        self::assertSame(['8.2.36'], array_column($inventory['workers'], 'version'));
        self::assertSame('read_from_file', self::fact($inventory, 'worker.1.version_origin')['value'] ?? null);
        self::assertSame(
            ['file', 'file:/usr/sbin/php-fpm82', 'sha256:' . hash_file('sha256', $this->root . '/usr/sbin/php-fpm82')],
            self::sourceOf($inventory, 'worker.1.version_origin'),
        );
        self::assertSame(['not_affected' => 5, 'unknown' => 29], self::verdicts($inventory, 'worker-'), 'the name belongs to an Alpine package, which is not proven');
        self::assertStringContainsString('FPM worker (pid evidence; version 8.2.36, read from the file)', self::markdown($inventory));

        $ran = $this->collect(new ProcessResult(0, 'PHP 8.2.36 (fpm-fcgi) (built: fixture)'));
        self::assertSame(['8.2.36'], array_column($ran['workers'], 'version'));
        self::assertNull(self::fact($ran, 'worker.1.version_origin'));
    }

    public function test_a_missing_apk_does_not_blame_the_package_file(): void
    {
        $this->writePhp('/usr/local/bin/php', 'cli', '8.4.29');
        unlink($this->root . '/sbin/apk');

        $inventory = $this->collect(SystemProcessRunner::ERROR_SANDBOX_REFUSED);

        self::assertSame('unknown', $inventory['package_inventory_state']);
        self::assertStringContainsString('The package list is unknown too: no command could read it.', self::markdown($inventory));
    }

    /** @return iterable<string, array{ProcessResult}> */
    public static function commandsThatRan(): iterable
    {
        yield 'failed in the sandbox' => [new ProcessResult(1, '', error: self::FAILED_IN_SANDBOX)];
        yield 'timed out' => [new ProcessResult(null, '', timedOut: true)];
        yield 'printed too much' => [new ProcessResult(0, '', truncated: true)];
        yield 'printed no version' => [new ProcessResult(0, '')];
    }

    #[DataProvider('commandsThatRan')]
    public function test_a_command_that_ran_is_never_replaced_by_a_file(ProcessResult $result): void
    {
        $this->writePhp('/usr/bin/php84', 'cli', '8.4.29');
        $this->writePhp('/usr/sbin/php-fpm84', 'fpm', '8.4.29');
        file_put_contents($this->root . '/lib/apk/db/installed', self::apkRecord('php84', '8.4.29-r0'), FILE_APPEND);

        $inventory = $this->collect($result);

        self::assertSame([], $inventory['runtimes']);
        self::assertSame([], $inventory['packages']);
        self::assertNull(self::fact($inventory, 'runtime.fpm_executable.1.version')['value'] ?? null);
        self::assertNull(self::fact($inventory, 'runtime.fpm_executable.1.version_origin'));
        self::assertSame('A PHP CLI binary was found, but its version could not be read.', self::gap($inventory, 'runtime.cli'));
        self::assertNotNull(self::gap($inventory, 'runtime.discovery'));
    }

    public function test_a_php_without_a_readable_version_is_named(): void
    {
        file_put_contents($this->root . '/usr/bin/php84', 'fixture PHP executable');
        chmod($this->root . '/usr/bin/php84', 0755);

        $inventory = $this->collect(SystemProcessRunner::ERROR_SANDBOX_REFUSED);

        self::assertSame([], $inventory['runtimes']);
        self::assertSame('A PHP CLI binary was found, but its version could not be read.', self::gap($inventory, 'runtime.cli'));
        self::assertNotNull(self::gap($inventory, 'runtime.discovery'));
        self::assertStringContainsString(
            'PHP was found at /usr/bin/php84, but the audit did not run it and could not find out its version. Check it with: /usr/bin/php84 -v',
            self::markdown($inventory),
        );
    }

    public function test_a_host_without_php_says_so(): void
    {
        $inventory = $this->collect(SystemProcessRunner::ERROR_SANDBOX_REFUSED);

        self::assertSame('No PHP CLI binary was found that the audit accepts.', self::gap($inventory, 'runtime.cli'));
        self::assertStringNotContainsString('PHP was found', self::markdown($inventory));
    }

    /** @return iterable<string, array{string}> */
    public static function damagedApkDatabases(): iterable
    {
        $php = self::apkRecord('php84', '8.4.29-r0');

        yield 'empty' => [''];
        yield 'other text' => ["fixture APK database marker\n"];
        $musl = self::apkRecord('musl', '1.2.6-r4');
        yield 'record without a version' => [$php . self::APK_CHECKSUM . "P:php84-common\n\n"];
        yield 'cut off in the version' => [$musl . substr($php, 0, (int) strpos($php, '-r0'))];
        yield 'cut off in the file list, before the record of PHP' => [substr($musl, 0, -8)];
        yield 'cut off at the end of a line' => [substr($musl, 0, -1)];
        yield 'zeros across two records' => [substr_replace($musl . $php, str_repeat("\0", 40), strlen($musl) - 12, 40)];
        yield 'zeros in the file list' => [substr_replace($musl, "\0\0\0", -6, 3)];
        yield 'line without a field' => [str_replace("F:usr/bin\n", "usr/bin\n", $musl)];
        yield 'record without a checksum' => [str_replace(self::APK_CHECKSUM, '', $musl)];
        yield 'two records without the empty line between them' => [substr($musl, 0, -1) . $php];
        yield 'record without a name' => [$php . self::APK_CHECKSUM . "V:8.4.29-r0\n\n"];
        yield 'two names in one record' => [self::APK_CHECKSUM . "P:php84\nP:php83\nV:8.4.29-r0\n\n"];
        yield 'two versions in one record' => [self::APK_CHECKSUM . "P:php84\nV:8.4.29-r0\nV:8.4.28-r0\n\n"];
        yield 'name with a space' => [self::APK_CHECKSUM . "P:php84 x\nV:8.4.29-r0\n\n"];
        yield 'version with a slash' => [self::APK_CHECKSUM . "P:php84\nV:8.4.29/r0\n\n"];
        yield 'a lost block with the record of PHP and parts of its neighbours' => [substr($musl, 0, -20) . substr($musl, -4)];
        yield 'short checksum of the package' => [str_replace('abcdefghij=', 'abcdefghi=', $musl)];
        yield 'short checksum of a file' => [substr($musl, 0, -5) . "=\n\n"];
        yield 'file without a folder' => [str_replace("F:usr/bin\nM:0:0:755\n", '', $musl)];
        yield 'checksum of a file without the file' => [str_replace("R:musl\na:0:0:755\n", '', $musl)];
        yield 'mode of a file without the file' => [str_replace("R:musl\n", '', $musl)];
        yield 'mode that is no number' => [str_replace('a:0:0:755', 'a:0:0:7x5', $musl)];
        yield 'package line after the files' => [substr($musl, 0, -1) . "V:1.2.6-r4\n\n"];
        yield 'a lost block that ends in a mail address' => [str_replace("F:usr/bin\n", "r:bus@alpinelinux.org>\nF:usr/bin\n", $musl)];
        yield 'replaced package with half a version' => [str_replace("F:usr/bin\n", "r:busybox<\nF:usr/bin\n", $musl)];
        yield 'replaced package with a wrong version' => [str_replace("F:usr/bin\n", "r:icu-data<71Z1-r1\nF:usr/bin\n", $musl)];
        yield 'package line after the replaced packages' => [str_replace("F:usr/bin\n", "r:busybox\nT:text\nF:usr/bin\n", $musl)];
        yield 'unknown flag' => [str_replace("F:usr/bin\n", "f:a\nF:usr/bin\n", $musl)];
        yield 'size that is no number' => [str_replace("A:x86_64\n", "A:x86_64\nS:14x\n", $musl)];
        yield 'one byte over the limit' => [self::apkRecordOfSize(self::MAX_APK_DATABASE_BYTES + 1)];
    }

    #[DataProvider('damagedApkDatabases')]
    public function test_a_damaged_or_too_large_apk_database_leaves_the_packages_unknown(string $database): void
    {
        file_put_contents($this->root . '/lib/apk/db/installed', $database);
        $this->writePhp('/usr/local/bin/php', 'cli', '8.4.29');

        $inventory = $this->collect(SystemProcessRunner::ERROR_SANDBOX_REFUSED);

        self::assertSame('unknown', $inventory['package_inventory_state']);
        self::assertSame([], $inventory['packages']);
        self::assertSame('The file is damaged, over 8 MiB or not readable.', self::fact($inventory, 'packages.file_observation.reason')['value'] ?? null);
        self::assertSame(['not_affected' => 3, 'unknown' => 31], self::verdicts($inventory, 'cli-'), 'no upstream build without a complete package list');
        self::assertStringContainsString('The package list is unknown too: /lib/apk/db/installed is damaged, over 8 MiB or not readable.', self::markdown($inventory));
    }

    public function test_an_apk_database_at_the_limit_is_read(): void
    {
        file_put_contents($this->root . '/lib/apk/db/installed', self::apkRecordOfSize(self::MAX_APK_DATABASE_BYTES));

        self::assertSame(['php84'], array_column($this->collect(SystemProcessRunner::ERROR_SANDBOX_REFUSED)['packages'], 'name'));
    }

    public function test_a_dpkg_database_read_from_a_file_decides_nothing(): void
    {
        file_put_contents($this->root . '/etc/os-release', "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n");
        mkdir($this->root . '/var/lib/dpkg', 0777, true);
        file_put_contents($this->root . '/usr/bin/dpkg-query', 'fixture package query');
        file_put_contents($this->root . '/var/lib/dpkg/status', "Package: php8.3-cli\nStatus: install ok installed\nVersion: 8.3.6-0ubuntu0.24.04.14\nArchitecture: amd64\n");
        $this->writePhp('/usr/bin/php8.3', 'cli', '8.3.6');

        $inventory = $this->collect(SystemProcessRunner::ERROR_SANDBOX_REFUSED);

        self::assertSame(['8.3.6'], array_column($inventory['runtimes'], 'version'));
        self::assertSame('unknown', $inventory['package_inventory_state']);
        self::assertSame(['not_affected' => 4, 'unknown' => 30], self::verdicts($inventory, 'cli-'));
    }

    private function copyDirectory(string $source, string $destination): void
    {
        mkdir($destination, 0777, true);
        $entries = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($source, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::SELF_FIRST,
        );
        foreach ($entries as $entry) {
            assert($entry instanceof \SplFileInfo);
            $target = $destination . substr($entry->getPathname(), strlen($source));
            $entry->isDir() ? mkdir($target) : copy($entry->getPathname(), $target);
        }
    }

    /** @param 'cli'|'fpm' $kind */
    private function writePhp(string $path, string $kind, string $version): void
    {
        $sapi = $kind === 'cli' ? "Command Line Interface\0" : "FPM/FastCGI\0";
        file_put_contents($this->root . $path, "\x7FELF" . $sapi . 'X-Powered-By: PHP/' . $version . "\0");
        chmod($this->root . $path, 0755);
    }

    /** @return RuntimeInventory */
    private function collect(string|ProcessResult $result): array
    {
        $runner = new class (is_string($result) ? new ProcessResult(null, '', error: $result) : $result) implements ProcessRunner {
            public function __construct(private readonly ProcessResult $result) {}

            public function run(ProcessCommandSpec $command): ProcessResult
            {
                return $this->result;
            }
        };

        return (new RuntimeInventoryCollector($runner, $this->root, '2026-12-31T00:00:00Z', '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin'))->collect();
    }

    /**
     * @param RuntimeInventory $inventory
     *
     * @return array<string, int>
     */
    private static function verdicts(array $inventory, string $subjectPrefix): array
    {
        $counts = [];
        foreach ((new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load())['assessments'] as $assessment) {
            if (str_starts_with($assessment['subject_id'], $subjectPrefix)) {
                $counts[$assessment['verdict']] = ($counts[$assessment['verdict']] ?? 0) + 1;
            }
        }
        $order = ['verified_fixed' => 0, 'not_affected' => 1, 'potentially_affected' => 2, 'needs_investigation' => 3, 'unknown' => 4];
        uksort($counts, static fn(string $a, string $b): int => $order[$a] <=> $order[$b]);

        return $counts;
    }

    /** @param RuntimeInventory $inventory */
    private static function markdown(array $inventory): string
    {
        $report = (new RuntimeAuditReportBuilder())->build($inventory, (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load()));

        return (new RemediationReportMarkdownRenderer())->render((new RemediationPlanBuilder())->build($report));
    }

    /** @param RuntimeInventory $inventory */
    private static function gap(array $inventory, string $checkId): ?string
    {
        return array_column($inventory['coverage'], 'gap', 'check_id')[$checkId] ?? null;
    }

    /**
     * @param RuntimeInventory $inventory
     *
     * @return array{fact_id: string, key: string, value: mixed, source_id: string}|null
     */
    private static function fact(array $inventory, string $key): ?array
    {
        return array_column($inventory['facts'], null, 'key')[$key] ?? null;
    }

    /**
     * @param RuntimeInventory $inventory
     *
     * @return list<mixed> kind, locator and digest
     */
    private static function sourceOf(array $inventory, string $key): array
    {
        $source = array_column($inventory['sources'], null, 'source_id')[self::fact($inventory, $key)['source_id'] ?? ''] ?? [];

        return [$source['kind'] ?? null, $source['locator'] ?? null, $source['captured_digest'] ?? null];
    }

    /** A virtual package of "apk add --virtual" has no folders and no files. */
    private static function apkRecord(string $name, string $version, bool $withFiles = true): string
    {
        $files = $withFiles ? "F:usr/bin\nM:0:0:755\nR:" . $name . "\na:0:0:755\nZ:Q1fixture0123456789abcdefghij=\n" : '';

        return self::APK_CHECKSUM . "P:" . $name . "\nV:" . $version . "\nA:x86_64\n" . $files . "\n";
    }

    private static function apkRecordOfSize(int $bytes): string
    {
        $record = self::APK_CHECKSUM . "P:php84\nV:8.4.29-r0\nT:";

        return $record . str_repeat('x', $bytes - strlen($record) - 2) . "\n\n";
    }
}
