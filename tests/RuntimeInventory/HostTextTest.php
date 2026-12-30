<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests\RuntimeInventory;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpRuntimeAudit\Advisories\AdvisoryCatalog;
use voku\PhpRuntimeAudit\Advisories\AdvisoryEvaluator;
use voku\PhpRuntimeAudit\Advisories\RuntimeAuditReportBuilder;
use voku\PhpRuntimeAudit\RuntimeInventory\FixtureProcessRunner;
use voku\PhpRuntimeAudit\RuntimeInventory\HostText;
use voku\PhpRuntimeAudit\RuntimeInventory\ProcessCommandSpec;
use voku\PhpRuntimeAudit\RuntimeInventory\ProcessResult;
use voku\PhpRuntimeAudit\RuntimeInventory\ProcessRunner;
use voku\PhpRuntimeAudit\RuntimeInventory\RuntimeInventoryCollector;

/**
 * Names and values on the audited host are bytes, not always valid UTF-8. One such byte must not end
 * the inventory: any local user can start a process that is named that way.
 *
 * @phpstan-import-type RuntimeInventory from RuntimeInventoryCollector
 */
final class HostTextTest extends TestCase
{
    private const POOL_FILE = '/usr/local/etc/php-fpm.d/zz-security.conf';

    private string $root;

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . '/pra-host-text-' . bin2hex(random_bytes(6));
        $this->copyDirectory(dirname(__DIR__) . '/fixtures/runtime/cve115560-config', $this->root);
    }

    protected function tearDown(): void
    {
        $this->removeDirectory($this->root);
    }

    #[DataProvider('hostTexts')]
    public function test_only_bytes_that_are_not_valid_utf8_are_escaped(string $text, string $expected): void
    {
        self::assertSame($expected, HostText::printable($text));
        self::assertSame(['key' => [$expected, 1, null]], HostText::printable(['key' => [$text, 1, null]]));
    }

    /** @return iterable<string, array{string, string}> */
    public static function hostTexts(): iterable
    {
        yield 'empty' => ['', ''];
        yield 'ASCII' => ['www', 'www'];
        yield 'valid UTF-8 of every length' => ["p\u{FC}l \u{20AC} \u{1F418}", "p\u{FC}l \u{20AC} \u{1F418}"];
        yield 'an escape that is already text' => ['p\xFCl', 'p\xFCl'];
        yield 'Latin-1' => ["p\xFCl", 'p\xFCl'];
        yield 'Latin-1 beside valid UTF-8' => ["\xFC\u{FC}\xFC", '\xFC' . "\u{FC}" . '\xFC'];
        yield 'cut character' => ["a\xE2\x82", 'a\xE2\x82'];
        yield 'continuation byte alone' => ["\x80z", '\x80z'];
        yield 'overlong slash' => ["\xC0\xAF", '\xC0\xAF'];
        yield 'surrogate' => ["\xED\xA0\x80", '\xED\xA0\x80'];
        yield 'above the last code point' => ["\xF4\x90\x80\x80", '\xF4\x90\x80\x80'];
        yield 'line break' => ["a\n\xFF", "a\n" . '\xFF'];
    }

    /** @param list<string> $path */
    #[DataProvider('placesWithHostText')]
    public function test_one_byte_that_is_not_utf8_does_not_end_the_inventory(\Closure $change, array $path, string $expected): void
    {
        $change($this->root);
        $inventory = $this->collect();

        self::assertContains($expected, $this->valuesAt($inventory, $path));
        $this->assertReportIsValidJson($inventory);
    }

    /** @return iterable<string, array{\Closure(string): void, list<string>, string}> */
    public static function placesWithHostText(): iterable
    {
        $append = static fn(string $file, string $text): \Closure
            => static function (string $root) use ($file, $text): void {
                file_put_contents($root . $file, $text, FILE_APPEND);
            };
        $write = static fn(string $file, string $text): \Closure
            => static function (string $root) use ($file, $text): void {
                @mkdir(dirname($root . $file), 0777, true);
                file_put_contents($root . $file, $text);
            };

        yield 'pool name' => [
            $append(self::POOL_FILE, "[p\xFCl]\nphp_admin_value[session.serialize_handler] = php\n"),
            ['configuration_by_sapi', 'fpm', 'session.serialize_handler', 'observations', '*', 'context'],
            'pool:p\xFCl',
        ];
        yield 'setting of a pool' => [
            $append(self::POOL_FILE, "[other]\nphp_admin_value[session.serialize_handler] = php\xFC\n"),
            ['configuration_by_sapi', 'fpm', 'session.serialize_handler', 'observations', '*', 'value'],
            'php\xFC',
        ];
        yield 'setting of an ini file' => [
            $write('/usr/local/etc/php/php.ini', "memory_limit = 128M\xFC\n"),
            ['configuration', 'memory_limit', 'value'],
            '128M\xFC',
        ];
        yield 'configuration file name' => [
            $write("/usr/local/etc/php/conf.d/\xFC.ini", "memory_limit = 128M\nextension = apcu\n"),
            ['configuration', 'memory_limit', 'files', '*'],
            '/usr/local/etc/php/conf.d/\xFC.ini',
        ];
        yield 'configuration file name of an extension' => [
            $write("/usr/local/etc/php/conf.d/\xFC.ini", "extension = apcu\n"),
            ['configuration', 'configured_extensions', '*', 'file'],
            '/usr/local/etc/php/conf.d/\xFC.ini',
        ];
        yield 'locator of a configuration file' => [
            $write("/usr/local/etc/php/conf.d/\xFC.ini", "memory_limit = 128M\n"),
            ['sources', '*', 'locator'],
            '/usr/local/etc/php/conf.d/\xFC.ini',
        ];
        yield 'folder of a linked PHP-FPM configuration' => [
            static function (string $root): void {
                mkdir($root . "/etc/php/\xFC/fpm", 0777, true);
                symlink('/usr/local/etc/php-fpm.d/zz-security.conf', $root . "/etc/php/\xFC/fpm/php-fpm.conf");
            },
            ['facts', '*', 'value', '*'],
            '/etc/php/\xFC/fpm',
        ];
        yield 'os-release' => [
            $write('/etc/os-release', "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian f\xFCr alle\"\n"),
            ['facts', '*', 'value'],
            'Debian f\xFCr alle',
        ];
        yield 'process name' => [
            static function (string $root): void {
                file_put_contents($root . '/proc/804/comm', "php-fpm\xFF\n");
                file_put_contents($root . '/proc/804/stat', str_replace('(php-fpm)', "(php-fpm\xFF)", (string) file_get_contents($root . '/proc/804/stat')));
            },
            ['workers', '*', 'process_name'],
            'php-fpm\xFF',
        ];
        yield 'configuration path in a process title' => [
            $write('/proc/803/cmdline', "php-fpm: master process (/srv/\xFC/php-fpm.conf)\0"),
            ['workers', '*', 'fpm_configuration_path'],
            '/srv/\xFC/php-fpm.conf',
        ];
        yield 'directory of the search path' => [
            $write("/opt/\xFC/php8.3", ''),
            ['facts', '*', 'value', 'path'],
            '/opt/\xFC/php8.3',
        ];
    }

    #[DataProvider('commandIds')]
    public function test_command_output_that_is_not_utf8_does_not_end_the_inventory(string $commandId): void
    {
        $inventory = $this->collect($commandId, static fn(string $output): string => substr($output, 0, 12) . "\xFC" . substr($output, 12));

        self::assertNotNull($this->sourceDigest($inventory, 'argv:' . $commandId));
        $this->assertReportIsValidJson($inventory);
    }

    /** @return iterable<string, array{string}> */
    public static function commandIds(): iterable
    {
        $commands = json_decode((string) file_get_contents(dirname(__DIR__) . '/fixtures/runtime/cve115560-config/commands.json'), true, 16, JSON_THROW_ON_ERROR);
        self::assertIsArray($commands);
        self::assertIsArray($commands['commands']);
        foreach (array_keys($commands['commands']) as $id) {
            yield (string) $id => [(string) $id];
        }
    }

    public function test_a_package_version_that_is_not_utf8_does_not_end_the_inventory(): void
    {
        // The version reaches the report only when the command output and the package database agree.
        $this->removeDirectory($this->root);
        $this->copyDirectory(dirname(__DIR__) . '/fixtures/runtime/synthetic-debian-integrity', $this->root);
        // The files of a fixture stand for the links of a real /proc.
        $links = ['/proc/123/exe' => '../../usr/sbin/php-fpm8.2', '/proc/123/root' => '../..', '/proc/self/root' => '../..']
            + array_fill_keys(['/proc/123/ns/mnt', '/proc/self/ns/mnt'], 'mnt:[4026531836]');
        foreach ($links as $link => $target) {
            unlink($this->root . $link);
            self::assertTrue(symlink($target, $this->root . $link));
        }
        // The command line of the same package: its version is part of a second proof.
        copy($this->root . '/usr/sbin/php-fpm8.2', $this->root . '/usr/bin/php8.2');
        file_put_contents($this->root . '/var/lib/dpkg/info/php8.2-cli.md5sums', md5_file($this->root . '/usr/bin/php8.2') . "  usr/bin/php8.2\n");
        $commands = $this->root . '/commands.json';
        file_put_contents($commands, str_replace('"php-usr-bin"', '"php-8.2"', (string) file_get_contents($commands)));
        $version = '8.2.35-1~deb12u1';
        $status = $this->root . '/var/lib/dpkg/status';
        $fpm = str_replace($version, $version . "\xFC", (string) file_get_contents($status));
        file_put_contents($status, $fpm . "\n" . str_replace('php8.2-fpm', 'php8.2-cli', $fpm));

        $inventory = $this->collect('dpkg-packages', static fn(string $output): string => str_replace($version, $version . "\xFC", $output));

        self::assertSame([$version . '\xFC'], $this->valuesAt($inventory, ['workers', '*', 'package_provenance', 'package_version']));
        self::assertContains($version . '\xFC', $this->valuesAt($inventory, ['runtimes', '*', 'package_provenance', 'package_version']));
        $this->assertReportIsValidJson($inventory);
    }

    public function test_a_setting_that_is_not_utf8_is_never_a_known_value(): void
    {
        file_put_contents($this->root . self::POOL_FILE, "[www]\nphp_admin_value[session.upload_progress.enabled] = 0\xFC\nphp_admin_value[session.serialize_handler] = php\xFC\n");
        self::assertSame('unknown', $this->sessionExposure($this->collect()));

        // The same pool with the plain value is the case that counts as disabled.
        file_put_contents($this->root . self::POOL_FILE, "[www]\nphp_admin_value[session.upload_progress.enabled] = 0\nphp_admin_value[session.serialize_handler] = php\n");
        self::assertSame('not_observed', $this->sessionExposure($this->collect()));
    }

    public function test_pool_names_that_would_look_the_same_stay_two_pools(): void
    {
        file_put_contents(
            $this->root . self::POOL_FILE,
            "[p\xFCl]\nphp_admin_value[session.serialize_handler] = php\n"
            . '[p\xFCl]' . "\nphp_admin_value[session.serialize_handler] = php_binary\n",
        );
        // In another file, each name still is the pool that it was before.
        file_put_contents(
            $this->root . '/usr/local/etc/php-fpm.d/zzz.conf',
            '[p\xFCl]' . "\nphp_admin_value[session.save_handler] = files\n[p\xFCl]\nphp_admin_value[session.save_handler] = redis\n",
        );
        $inventory = $this->collect();
        $contexts = [];
        foreach (['session.serialize_handler', 'session.save_handler'] as $setting) {
            foreach ($inventory['configuration_by_sapi']['fpm'][$setting]['observations'] as $observation) {
                $contexts[$observation['context']][] = $observation['value'];
            }
        }

        ksort($contexts);
        self::assertSame(['pool:p\xFCl' => ['php', 'redis'], 'pool:p\xFCl (2)' => ['php_binary', 'files']], $contexts);
    }

    public function test_a_locator_is_never_cut_inside_a_character(): void
    {
        $directory = '/usr/local/etc/php/conf.d';
        $names = [
            // Valid UTF-8 whose character lies across the 256th byte.
            $directory . '/' . str_repeat('a', 255 - strlen($directory) - 1) . "\u{20AC}.ini",
            // Escaped, this name is far longer than the limit.
            $directory . '/' . str_repeat("\xFC", 200) . '.ini',
        ];
        self::assertSame(255, strpos($names[0], "\u{20AC}"));
        mkdir($this->root . $directory, 0777, true);
        foreach ($names as $name) {
            self::assertNotFalse(file_put_contents($this->root . $name, "memory_limit = 128M\n"));
        }
        $inventory = $this->collect();

        foreach ($inventory['sources'] as $source) {
            self::assertLessThanOrEqual(256, strlen($source['locator']));
            self::assertSame(1, preg_match('//u', $source['locator']));
        }
        self::assertContains(substr($names[0], 0, 255), array_column($inventory['sources'], 'locator'));
        $this->assertReportIsValidJson($inventory);
    }

    /** @param RuntimeInventory $inventory */
    private function assertReportIsValidJson(array $inventory): void
    {
        $report = (new RuntimeAuditReportBuilder())->build($inventory, (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load()));
        self::assertJson(json_encode($inventory, JSON_THROW_ON_ERROR));
        self::assertJson(json_encode($report, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }

    /** @param RuntimeInventory $inventory */
    private function sessionExposure(array $inventory): mixed
    {
        $workerId = null;
        foreach ($inventory['workers'] as $worker) {
            if ($worker['fpm_pool_name'] === 'www') {
                $workerId = $worker['id'];
            }
        }
        self::assertIsString($workerId);
        foreach ((new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load())['facts'] as $fact) {
            if ($fact['key'] === 'advisory.CVE-2026-115560.' . $workerId . '.configuration_exposure') {
                self::assertIsArray($fact['value']);

                return $fact['value']['state'];
            }
        }

        self::fail('The worker has no configuration exposure.');
    }

    /** @param RuntimeInventory $inventory */
    private function sourceDigest(array $inventory, string $locator): ?string
    {
        foreach ($inventory['sources'] as $source) {
            if ($source['locator'] === $locator) {
                return $source['captured_digest'];
            }
        }

        return null;
    }

    /**
     * @param list<string> $path "*" stands for every entry of a list
     * @return list<mixed>
     */
    private function valuesAt(mixed $data, array $path): array
    {
        if ($path === []) {
            return [$data];
        }
        if (!is_array($data)) {
            return [];
        }
        $key = array_shift($path);
        $values = [];
        foreach ($key === '*' ? $data : [$data[$key] ?? null] as $entry) {
            array_push($values, ...$this->valuesAt($entry, $path));
        }

        return $values;
    }

    /**
     * @param null|\Closure(string): string $changeOutput
     * @return RuntimeInventory
     */
    private function collect(?string $commandId = null, ?\Closure $changeOutput = null): array
    {
        $runner = new FixtureProcessRunner($this->root);

        return (new RuntimeInventoryCollector(
            $changeOutput === null ? $runner : new class ($runner, $commandId, $changeOutput) implements ProcessRunner {
                /** @param \Closure(string): string $changeOutput */
                public function __construct(
                    private readonly ProcessRunner $runner,
                    private readonly ?string $commandId,
                    private readonly \Closure $changeOutput,
                ) {}

                public function run(ProcessCommandSpec $command): ProcessResult
                {
                    $result = $this->runner->run($command);

                    return $command->id() === $this->commandId
                        ? new ProcessResult($result->exitCode, ($this->changeOutput)($result->stdout))
                        : $result;
                }
            },
            $this->root,
            '2026-10-25T00:00:00Z',
            is_dir($this->root . "/opt/\xFC") ? "/usr/local/bin:/opt/\xFC" : '/usr/local/bin',
        ))->collect();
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
                self::assertTrue(symlink((string) readlink($entry->getPathname()), $target));
            } elseif ($entry->isDir()) {
                $this->copyDirectory($entry->getPathname(), $target);
            } else {
                self::assertTrue(copy($entry->getPathname(), $target));
            }
        }
    }

    private function removeDirectory(string $directory): void
    {
        foreach (new \DirectoryIterator($directory) as $entry) {
            if ($entry->isDot()) {
                continue;
            }
            if ($entry->isDir() && !$entry->isLink()) {
                $this->removeDirectory($entry->getPathname());
            } else {
                unlink($entry->getPathname());
            }
        }
        rmdir($directory);
    }
}
