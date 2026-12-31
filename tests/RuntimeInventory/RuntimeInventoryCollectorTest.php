<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests\RuntimeInventory;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpRuntimeAudit\RuntimeInventory\FixtureProcessRunner;
use voku\PhpRuntimeAudit\RuntimeInventory\DiscoveredPhpCommand;
use voku\PhpRuntimeAudit\RuntimeInventory\ProcessCommand;
use voku\PhpRuntimeAudit\RuntimeInventory\ProcessCommandSpec;
use voku\PhpRuntimeAudit\RuntimeInventory\ProcessResult;
use voku\PhpRuntimeAudit\RuntimeInventory\ProcessRunner;
use voku\PhpRuntimeAudit\RuntimeInventory\RuntimeInventoryCollector;
use voku\PhpRuntimeAudit\RuntimeInventory\SystemProcessRunner;

/** @phpstan-import-type RuntimeInventory from RuntimeInventoryCollector */
final class RuntimeInventoryCollectorTest extends TestCase
{
    public function test_debian_fpm_records_cli_package_and_running_worker_separately(): void
    {
        $inventory = $this->collect('debian-fpm');

        self::assertSame('debian', $inventory['distribution']);
        self::assertSame('bookworm', $inventory['distribution_codename']);
        self::assertSame('8.2.35', $inventory['runtimes'][0]['version']);
        self::assertSame('cli', $inventory['runtimes'][0]['sapi']);
        self::assertSame('8.2.35', $inventory['workers'][0]['version']);
        self::assertSame(12345, $inventory['workers'][0]['process_start_ticks_since_boot']);
        self::assertSame('php8.2-fpm', $inventory['packages'][1]['name']);
        self::assertSame('8.2.35-1~deb12u1', $inventory['packages'][1]['version']);
        self::assertSame('observed', $inventory['configuration']['session.upload_progress.enabled']['state']);
        self::assertSame('0', $inventory['configuration']['session.upload_progress.enabled']['value']);
        self::assertSame('observed', $inventory['configuration_by_sapi']['fpm']['session.upload_progress.enabled']['state']);
        self::assertSame('unknown', $inventory['configuration_by_sapi']['cli']['session.upload_progress.enabled']['state']);
        self::assertSame([['name' => 'opcache', 'file' => '/etc/php/8.2/fpm/conf.d/20-opcache.ini']], $inventory['configuration']['configured_extensions']);
        self::assertSame(
            ['/etc/php/8.2/fpm/php.ini'],
            $inventory['configuration']['session.upload_progress.enabled']['files'],
        );
    }

    public function test_fpm_executable_probe_is_preserved_as_a_separate_runtime_subject(): void
    {
        $inventory = $this->collect('debian-fpm');

        self::assertCount(1, $inventory['fpm_executables']);
        self::assertSame('fpm-executable-' . substr(hash('sha256', '/usr/sbin/php-fpm8.2'), 0, 20), $inventory['fpm_executables'][0]['id']);
        self::assertSame('/usr/sbin/php-fpm8.2', $inventory['fpm_executables'][0]['binary_path']);
        self::assertSame('8.2.35', $inventory['fpm_executables'][0]['version']);
        self::assertNotSame($inventory['workers'][0]['id'], $inventory['fpm_executables'][0]['id']);
        self::assertSame('8.2.35', $this->factValue($inventory, 'runtime.fpm_executable.1.version'));
    }

    /** @return iterable<string, array{string}> */
    public static function malformedSuccessfulFpmProbeOutputs(): iterable
    {
        yield 'unrecognized output' => ['unrecognized successful FPM output'];
        yield 'valid banner followed by unexpected output' => ["PHP 8.2.35 (fpm-fcgi) (built: fixture)\nunexpected FPM output\n"];
        $php86 = "PHP 8.6.1 (fpm-fcgi) (built: fixture) (NTS)\n";
        $group86 = "Copyright \u{A9} The PHP Group and Contributors\n";
        $engine86 = "Zend Engine v4.6.1, Copyright \u{A9} Zend by Perforce\n";
        yield 'PHP 8.6 banner followed by unexpected output' => [$php86 . $group86 . $engine86 . "unexpected FPM output\n"];
        yield 'PHP 8.6 banner with a repeated line' => [$php86 . $group86 . $group86 . $engine86];
        yield 'PHP 8.6 banner with text after the copyright line' => [$php86 . "Copyright \u{A9} The PHP Group and Contributors and others\n" . $engine86];
        yield 'PHP 8.6 banner with text after the OPcache line' => [$php86 . $group86 . $engine86 . "    with Zend OPcache v8.6.1, Copyright \u{A9}, by Zend by Perforce and others\n"];
        yield 'PHP 8.6 banner with text after the engine line' => [$php86 . $group86 . "Zend Engine v4.6.1, Copyright \u{A9} Zend by Perforce and others\n"];
        yield 'PHP 8.6 banner with a line of the older wording' => [$php86 . $group86 . "Zend Engine v4.6.1, Copyright (c) Zend Technologies\n"];
        yield 'PHP 8.6 banner with a control character' => [$php86 . "Copyright \u{A9} The PHP Group\x1B and Contributors\n" . $engine86];
    }

    #[DataProvider('malformedSuccessfulFpmProbeOutputs')]
    public function test_malformed_successful_inactive_fpm_probe_keeps_discovery_incomplete(string $stdout): void
    {
        $root = sys_get_temp_dir() . '/pra-fpm-probe-incomplete-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/sbin', 0777, true);
        file_put_contents($root . '/usr/sbin/php-fpm8.2', 'fixture PHP FPM executable');
        chmod($root . '/usr/sbin/php-fpm8.2', 0755);
        $commandId = ProcessCommand::Fpm82->value;
        file_put_contents($root . '/commands.json', json_encode([
            'commands' => [
                $commandId => ['exit_code' => 0, 'stdout' => $stdout],
            ],
        ], JSON_THROW_ON_ERROR));

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-10-27T00:00:00Z',
                '/usr/sbin',
            ))->collect();
            $coverage = array_values(array_filter(
                $inventory['coverage'],
                static fn(array $entry): bool => $entry['check_id'] === 'runtime.discovery',
            ))[0];

            self::assertCount(1, $inventory['fpm_executables']);
            self::assertNull($inventory['fpm_executables'][0]['version']);
            self::assertTrue($this->factValue($inventory, 'runtime.discovery.incomplete'));
            self::assertTrue($this->factValue($inventory, 'runtime.discovery.fpm_probe_incomplete'));
            self::assertSame('blocked', $coverage['status']);
            self::assertStringContainsString('successful PHP FPM probes returned malformed or ambiguous runtime data', $coverage['gap'] ?? '');
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    /** @return iterable<string, array{string, string}> */
    public static function validSuccessfulFpmProbeOutputs(): iterable
    {
        yield 'PHP 5.6' => [
            "PHP 5.6.40 (fpm-fcgi) (built: Jan 23 2019 00:16:23)\nCopyright (c) 1997-2016 The PHP Group\nZend Engine v2.6.0, Copyright (c) 1998-2016 Zend Technologies\n",
            '5.6.40',
        ];
        yield 'PHP 7.4 with spaced thread mode' => [
            "PHP 7.4.33 (fpm-fcgi) (built: Sep 29 2022 11:09:22) ( NTS )\nCopyright (c) The PHP Group\nZend Engine v3.4.0, Copyright (c) Zend Technologies\n",
            '7.4.33',
        ];
        yield 'PHP 8.5' => [
            "PHP 8.5.12 (fpm-fcgi) (built: Oct 21 2026 15:49:51) (NTS)\nCopyright (c) The PHP Group\nBuilt by https://github.com/php/php-src\nZend Engine v4.5.12, Copyright (c) Zend Technologies\n    with Zend OPcache v8.5.12, Copyright (c), by Zend Technologies\n",
            '8.5.12',
        ];
        yield 'PHP 8.6' => [
            "PHP 8.6.1 (fpm-fcgi) (built: Dec 19 2026 02:20:30) (ZTS)\nCopyright \u{A9} The PHP Group and Contributors\nBuilt by https://github.com/docker-library/php\nZend Engine v4.6.1, Copyright \u{A9} Zend by Perforce\n    with Zend OPcache v8.6.1, Copyright \u{A9}, by Zend by Perforce\n",
            '8.6.1',
        ];
        yield 'PHP 8.6 release candidate' => [
            "PHP 8.6.1RC1 (fpm-fcgi) (built: Dec 19 2026 02:20:30) (ZTS)\nCopyright \u{A9} The PHP Group and Contributors\nBuilt by https://github.com/docker-library/php\nZend Engine v4.6.1RC1, Copyright \u{A9} Zend by Perforce\n    with Zend OPcache v8.6.1RC1, Copyright \u{A9}, by Zend by Perforce\n",
            '8.6.1RC1',
        ];
    }

    #[DataProvider('validSuccessfulFpmProbeOutputs')]
    public function test_standard_successful_fpm_output_is_parsed_as_a_complete_probe(string $stdout, string $expectedVersion): void
    {
        $root = sys_get_temp_dir() . '/pra-fpm-standard-banner-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/sbin', 0777, true);
        file_put_contents($root . '/usr/sbin/php-fpm', 'fixture PHP FPM executable');
        chmod($root . '/usr/sbin/php-fpm', 0755);
        file_put_contents($root . '/commands.json', json_encode([
            'commands' => [
                ProcessCommand::FpmUsrSbin->value => ['exit_code' => 0, 'stdout' => $stdout],
            ],
        ], JSON_THROW_ON_ERROR));

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-10-27T00:00:00Z',
                '/usr/sbin',
            ))->collect();

            self::assertCount(1, $inventory['fpm_executables']);
            self::assertSame($expectedVersion, $inventory['fpm_executables'][0]['version']);
            self::assertFalse($this->factValue($inventory, 'runtime.discovery.fpm_probe_incomplete'));
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    public function test_conflicting_successful_fpm_version_banners_keep_discovery_incomplete(): void
    {
        $root = sys_get_temp_dir() . '/pra-fpm-conflicting-banner-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/sbin', 0777, true);
        file_put_contents($root . '/usr/sbin/php-fpm8.2', 'fixture PHP FPM executable');
        chmod($root . '/usr/sbin/php-fpm8.2', 0755);
        $commandId = ProcessCommand::Fpm82->value;
        file_put_contents($root . '/commands.json', json_encode([
            'commands' => [
                $commandId => ['exit_code' => 0, 'stdout' => "PHP 8.2.35 (fpm-fcgi)\nPHP 8.3.36 (fpm-fcgi)\n"],
            ],
        ], JSON_THROW_ON_ERROR));

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-10-27T00:00:00Z',
                '/usr/sbin',
            ))->collect();
            $coverage = array_values(array_filter(
                $inventory['coverage'],
                static fn(array $entry): bool => $entry['check_id'] === 'runtime.discovery',
            ))[0];

            self::assertCount(1, $inventory['fpm_executables']);
            self::assertNull($inventory['fpm_executables'][0]['version']);
            self::assertTrue($this->factValue($inventory, 'runtime.discovery.incomplete'));
            self::assertTrue($this->factValue($inventory, 'runtime.discovery.fpm_probe_incomplete'));
            self::assertSame('blocked', $coverage['status']);
            self::assertStringContainsString('successful PHP FPM probes returned malformed or ambiguous runtime data', $coverage['gap'] ?? '');
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    public function test_cli_version_probes_use_php_5_3_compatible_array_syntax(): void
    {
        $fixedProbe = ProcessCommand::PhpUsrBin->argv()[3];
        $discoveredProbe = DiscoveredPhpCommand::fromPath('/usr/bin/php5.3', 'cli')->argv()[3];

        self::assertSame($fixedProbe, $discoveredProbe);
        $code = array_column(\PhpToken::tokenize('<?php ' . $fixedProbe), 'text');
        self::assertNotContains('[', $code, 'short array syntax needs PHP 5.4');
        self::assertNotContains(']', $code);
    }

    public function test_the_cli_version_probe_works_without_the_json_extension(): void
    {
        $probe = ProcessCommand::PhpUsrBin->argv()[3];
        $jsonEncode = 'echo json_encode(array("version" => PHP_VERSION, "sapi" => PHP_SAPI, "extensions" => get_loaded_extensions()));';
        $withoutJson = '-d disable_functions=json_encode';

        self::assertNotSame(0, self::runPhp($withoutJson, $jsonEncode)[0], 'json_encode() is really missing');
        [$exitCode, $output] = self::runPhp($withoutJson, $probe);

        self::assertSame(0, $exitCode);
        $data = json_decode($output, true, 8, JSON_THROW_ON_ERROR);
        self::assertIsArray($data);
        self::assertSame(PHP_VERSION, $data['version']);
        self::assertSame('cli', $data['sapi']);
        self::assertIsArray($data['extensions']);
        self::assertContains('Core', $data['extensions']);
        self::assertSame(self::runPhp('', $jsonEncode), [$exitCode, $output], 'the same bytes as json_encode()');
    }

    /** @return array{int, string} */
    private static function runPhp(string $options, string $code): array
    {
        ob_start();
        passthru(escapeshellarg(PHP_BINARY) . ' -n ' . $options . ' -r ' . escapeshellarg($code) . ' 2>/dev/null', $exitCode);

        return [$exitCode, (string) ob_get_clean()];
    }

    public function test_safe_fixed_php_symlink_is_probed_when_no_versioned_command_exists(): void
    {
        $root = sys_get_temp_dir() . '/pra-fixed-php-link-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/bin', 0777, true);
        file_put_contents($root . '/usr/bin/php-cli', 'fixture PHP executable');
        self::assertTrue(symlink('php-cli', $root . '/usr/bin/php'));
        file_put_contents($root . '/commands.json', json_encode([
            'commands' => [
                'php-usr-bin' => ['exit_code' => 0, 'stdout' => '{"version":"8.2.35","sapi":"cli","extensions":[]}'],
            ],
        ], JSON_THROW_ON_ERROR));

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-10-27T00:00:00Z',
                '/usr/bin',
            ))->collect();

            self::assertCount(1, $inventory['runtimes']);
            self::assertSame('/usr/bin/php', $inventory['runtimes'][0]['binary_path']);
            self::assertSame('8.2.35', $inventory['runtimes'][0]['version']);
            self::assertFalse($this->factValue($inventory, 'runtime.discovery.incomplete'));
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    public function test_fixed_php_symlink_to_versioned_binary_uses_one_runtime_probe(): void
    {
        $root = sys_get_temp_dir() . '/pra-fixed-php-versioned-link-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/bin', 0777, true);
        file_put_contents($root . '/usr/bin/php8.2', 'fixture PHP executable');
        self::assertTrue(symlink('php8.2', $root . '/usr/bin/php'));
        file_put_contents($root . '/commands.json', json_encode([
            'commands' => [
                ProcessCommand::Php82->value => ['exit_code' => 0, 'stdout' => '{"version":"8.2.35","sapi":"cli","extensions":[]}'],
            ],
        ], JSON_THROW_ON_ERROR));

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-10-27T00:00:00Z',
                '/usr/bin',
            ))->collect();

            self::assertCount(1, $inventory['runtimes']);
            self::assertSame('/usr/bin/php8.2', $inventory['runtimes'][0]['binary_path']);
            self::assertFalse($this->factValue($inventory, 'runtime.discovery.incomplete'));
            self::assertNull($this->factValue($inventory, 'command.php-usr-bin.result'));
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    public function test_bin_and_sbin_path_aliases_to_scanned_runtime_directories_do_not_block_discovery(): void
    {
        $root = sys_get_temp_dir() . '/pra-standard-path-aliases-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/bin', 0777, true);
        mkdir($root . '/usr/sbin', 0777, true);
        file_put_contents($root . '/usr/bin/php8.2', 'fixture PHP CLI');
        self::assertTrue(symlink('usr/bin', $root . '/bin'));
        self::assertTrue(symlink('usr/sbin', $root . '/sbin'));
        $commandId = ProcessCommand::Php82->value;
        file_put_contents($root . '/commands.json', json_encode([
            'commands' => [
                $commandId => ['exit_code' => 0, 'stdout' => '{"version":"8.2.35","sapi":"cli","extensions":[]}'],
            ],
        ], JSON_THROW_ON_ERROR));

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-10-27T00:00:00Z',
                '/bin:/sbin',
            ))->collect();

            self::assertCount(1, $inventory['runtimes']);
            self::assertSame('/usr/bin/php8.2', $inventory['runtimes'][0]['binary_path']);
            self::assertFalse($this->factValue($inventory, 'runtime.discovery.incomplete'));
            self::assertSame('attempted', $inventory['coverage'][4]['status']);
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    public function test_unknown_path_directory_symlink_still_blocks_discovery(): void
    {
        $root = sys_get_temp_dir() . '/pra-unknown-path-alias-' . bin2hex(random_bytes(6));
        mkdir($root . '/opt/php/bin', 0777, true);
        self::assertTrue(symlink('opt/php/bin', $root . '/bin'));
        file_put_contents($root . '/commands.json', '{"commands":{}}');

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-10-27T00:00:00Z',
                '/bin',
            ))->collect();

            self::assertTrue($this->factValue($inventory, 'runtime.discovery.incomplete'));
            self::assertSame('blocked', $inventory['coverage'][4]['status']);
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    public function test_fixed_php_symlink_outside_runtime_directories_is_not_probed(): void
    {
        $root = sys_get_temp_dir() . '/pra-unsafe-php-link-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/bin', 0777, true);
        mkdir($root . '/etc', 0777, true);
        file_put_contents($root . '/etc/php-source', 'must not be probed');
        self::assertTrue(symlink('../../etc/php-source', $root . '/usr/bin/php'));
        file_put_contents($root . '/commands.json', json_encode([
            'commands' => [
                'php-usr-bin' => ['exit_code' => 0, 'stdout' => '{"version":"8.2.35","sapi":"cli","extensions":[]}'],
            ],
        ], JSON_THROW_ON_ERROR));

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-10-27T00:00:00Z',
                '/usr/bin',
            ))->collect();

            self::assertSame([], $inventory['runtimes']);
            self::assertTrue($this->factValue($inventory, 'runtime.discovery.incomplete'));
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    public function test_malformed_php_runtime_names_are_not_probed_and_block_discovery_coverage(): void
    {
        $root = sys_get_temp_dir() . '/pra-malformed-php-name-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/bin', 0777, true);
        file_put_contents($root . '/usr/bin/php7..4', 'malformed PHP executable name');
        file_put_contents($root . '/commands.json', '{"commands":{}}');

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-10-27T00:00:00Z',
                '/usr/bin',
            ))->collect();

            self::assertSame([], $inventory['runtimes']);
            self::assertTrue($this->factValue($inventory, 'runtime.discovery.incomplete'));
            $coverage = array_values(array_filter(
                $inventory['coverage'],
                static fn(array $entry): bool => $entry['check_id'] === 'runtime.discovery',
            ));
            self::assertCount(1, $coverage);
            self::assertSame('blocked', $coverage[0]['status']);
            self::assertStringNotContainsString('command.discovered-', json_encode($inventory['facts'], JSON_THROW_ON_ERROR));
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    /** @return iterable<string, array{string}> */
    public static function malformedSuccessfulCliProbeOutputs(): iterable
    {
        yield 'malformed JSON' => ['not-json'];
        yield 'duplicate JSON key' => ['{"version":"7.4.33","version":"7.4.34","sapi":"cli","extensions":[]}'];
    }

    #[DataProvider('malformedSuccessfulCliProbeOutputs')]
    public function test_malformed_successful_cli_probe_keeps_mixed_discovery_incomplete(string $invalidOutput): void
    {
        $root = sys_get_temp_dir() . '/pra-cli-probe-incomplete-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/bin', 0777, true);
        file_put_contents($root . '/usr/bin/php', 'fixture PHP CLI');
        file_put_contents($root . '/usr/bin/php7.4', 'fixture PHP 7.4 CLI');
        $invalidCommandId = DiscoveredPhpCommand::fromPath('/usr/bin/php7.4', 'cli')->id();
        file_put_contents($root . '/commands.json', json_encode([
            'commands' => [
                ProcessCommand::PhpUsrBin->value => [
                    'exit_code' => 0,
                    'stdout' => '{"version":"8.2.35","sapi":"cli","extensions":[]}',
                ],
                $invalidCommandId => ['exit_code' => 0, 'stdout' => $invalidOutput],
            ],
        ], JSON_THROW_ON_ERROR));

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-10-27T00:00:00Z',
                '/usr/bin',
            ))->collect();
            $coverage = array_values(array_filter(
                $inventory['coverage'],
                static fn(array $entry): bool => $entry['check_id'] === 'runtime.discovery',
            ))[0];

            self::assertCount(1, $inventory['runtimes']);
            self::assertSame('/usr/bin/php', $inventory['runtimes'][0]['binary_path']);
            self::assertTrue($this->factValue($inventory, 'runtime.discovery.incomplete'));
            self::assertTrue($this->factValue($inventory, 'runtime.discovery.cli_probe_incomplete'));
            self::assertSame('blocked', $coverage['status']);
            self::assertStringContainsString('successful PHP CLI probes returned malformed or ambiguous runtime data', $coverage['gap'] ?? '');
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    /** @return iterable<string, array{string, list<string>|null}> */
    public static function probedExtensionNames(): iterable
    {
        yield 'built-in OPcache' => ['["Core","Zend OPcache","standard"]', ['core', 'opcache', 'standard']];
        yield 'both OPcache names' => ['["opcache","Zend OPcache"]', ['opcache']];
        yield 'a name that starts like OPcache' => ['["Core","Zend OPcache2"]', null];
        yield 'a name that ends like OPcache' => ['["Core","The Zend OPcache"]', null];
        yield 'OPcache with a line break' => ['["Core","Zend OPcache\\n"]', null];
        yield 'another name with a space' => ['["Core","Other Name"]', null];
        yield 'not a string' => ['["Core",1]', null];
    }

    /** @param list<string>|null $expected */
    #[DataProvider('probedExtensionNames')]
    public function test_only_the_built_in_opcache_name_may_contain_a_space(string $extensions, ?array $expected): void
    {
        $root = sys_get_temp_dir() . '/pra-extension-names-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/bin', 0777, true);
        file_put_contents($root . '/usr/bin/php', 'fixture PHP CLI');
        file_put_contents($root . '/commands.json', json_encode([
            'commands' => [
                ProcessCommand::PhpUsrBin->value => [
                    'exit_code' => 0,
                    'stdout' => '{"version":"8.5.12","sapi":"cli","extensions":' . $extensions . '}',
                ],
            ],
        ], JSON_THROW_ON_ERROR));

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-12-22T00:00:00Z',
                '/usr/bin',
            ))->collect();
        } finally {
            $this->removeTemporaryTree($root);
        }
        $coverage = array_values(array_filter(
            $inventory['coverage'],
            static fn(array $entry): bool => $entry['check_id'] === 'runtime.discovery',
        ))[0];

        self::assertSame('8.5.12', $inventory['runtimes'][0]['version']);
        self::assertSame($expected, $inventory['runtimes'][0]['extensions']);
        self::assertSame($expected === null, $this->factValue($inventory, 'runtime.discovery.cli_probe_incomplete'));
        self::assertSame($expected === null, str_contains($coverage['gap'] ?? '', 'PHP CLI probes returned malformed'));
        if ($expected !== null) {
            self::assertNull($coverage['gap']);
            self::assertSame('attempted', $coverage['status']);
        }
    }

    public function test_legacy_cli_installations_are_discovered_as_separate_versioned_runtimes(): void
    {
        $root = sys_get_temp_dir() . '/pra-legacy-cli-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/bin', 0777, true);
        mkdir($root . '/var/lib/dpkg', 0777, true);
        file_put_contents($root . '/usr/bin/php5.6', 'fixture PHP 5.6');
        file_put_contents($root . '/usr/bin/php7.4', 'fixture PHP 7.4');
        file_put_contents($root . '/usr/bin/dpkg-query', 'fixture package query');
        file_put_contents($root . '/var/lib/dpkg/status', "Package: php5.6-cli\nStatus: install ok installed\nArchitecture: amd64\n\nPackage: php7.4-cli\nStatus: install ok installed\nArchitecture: amd64\n");
        $php56 = DiscoveredPhpCommand::fromPath('/usr/bin/php5.6', 'cli')->id();
        $php74 = DiscoveredPhpCommand::fromPath('/usr/bin/php7.4', 'cli')->id();
        file_put_contents($root . '/commands.json', json_encode([
            'commands' => [
                $php56 => ['exit_code' => 0, 'stdout' => '{"version":"5.6.40","sapi":"cli","extensions":[]}'],
                $php74 => ['exit_code' => 0, 'stdout' => '{"version":"7.4.33","sapi":"cli","extensions":[]}'],
                'dpkg-packages' => ['exit_code' => 0, 'stdout' => "php5.6-cli\t5.6.40-0+deb.sury.org+1\tinstall ok installed\tamd64\nphp7.4-cli\t7.4.33-1+deb.sury.org+1\tinstall ok installed\tamd64\n"],
            ],
        ], JSON_THROW_ON_ERROR));
        symlink('/usr/bin/php5.6', $root . '/usr/bin/php8.1');

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-10-27T00:00:00Z',
            ))->collect();

            $runtimes = [];
            foreach ($inventory['runtimes'] as $runtime) {
                $runtimes[$runtime['binary_path']] = $runtime;
            }
            self::assertSame('5.6.40', $runtimes['/usr/bin/php5.6']['version']);
            self::assertSame('7.4.33', $runtimes['/usr/bin/php7.4']['version']);
            self::assertNotSame($runtimes['/usr/bin/php5.6']['id'], $runtimes['/usr/bin/php7.4']['id']);
            self::assertCount(2, $inventory['packages']);
            self::assertTrue($this->factValue($inventory, 'runtime.discovery.incomplete'));
            self::assertSame('blocked', $inventory['coverage'][4]['status']);
            self::assertStringContainsString('safely', is_string($inventory['coverage'][4]['gap']) ? $inventory['coverage'][4]['gap'] : '');
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    public function test_versioned_cli_candidate_in_custom_path_is_recorded_without_execution(): void
    {
        $root = sys_get_temp_dir() . '/pra-path-cli-' . bin2hex(random_bytes(6));
        mkdir($root . '/opt/php74/bin', 0777, true);
        file_put_contents($root . '/opt/php74/bin/php7.4', 'fixture PHP 7.4');
        file_put_contents($root . '/commands.json', '{"commands":{}}');

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-10-27T00:00:00Z',
                '/opt/php74/bin',
            ))->collect();

            $candidate = $this->factValue($inventory, 'runtime.discovery.path_candidate.1');
            self::assertSame([], $inventory['runtimes']);
            self::assertIsArray($candidate);
            self::assertSame('/opt/php74/bin/php7.4', $candidate['path']);
            self::assertSame('7.4', $candidate['version_hint']);
            self::assertSame('not_attempted_untrusted_path', $candidate['execution']);
            self::assertTrue($this->factValue($inventory, 'runtime.discovery.incomplete'));
            self::assertSame('blocked', $inventory['coverage'][4]['status']);
        } finally {
            unlink($root . '/commands.json');
            unlink($root . '/opt/php74/bin/php7.4');
            rmdir($root . '/opt/php74/bin');
            rmdir($root . '/opt/php74');
            rmdir($root . '/opt');
            rmdir($root);
        }
    }

    public function test_relative_path_entry_is_rejected_and_reported_as_a_discovery_gap(): void
    {
        $root = sys_get_temp_dir() . '/pra-path-invalid-' . bin2hex(random_bytes(6));
        mkdir($root . '/opt/php74/bin', 0777, true);
        file_put_contents($root . '/opt/php74/bin/php7.4', 'must not be executed');
        file_put_contents($root . '/commands.json', '{"commands":{}}');

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-10-27T00:00:00Z',
                '../opt/php74/bin',
            ))->collect();

            self::assertSame([], $inventory['runtimes']);
            self::assertTrue($this->factValue($inventory, 'runtime.discovery.incomplete'));
            self::assertSame('blocked', $inventory["coverage"][4]['status']);
        } finally {
            unlink($root . '/commands.json');
            unlink($root . '/opt/php74/bin/php7.4');
            rmdir($root . '/opt/php74/bin');
            rmdir($root . '/opt/php74');
            rmdir($root . '/opt');
            rmdir($root);
        }
    }

    public function test_package_record_limit_marks_inventory_coverage_incomplete(): void
    {
        $root = sys_get_temp_dir() . '/pra-package-cap-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/bin', 0777, true);
        mkdir($root . '/var/lib/dpkg', 0777, true);
        file_put_contents($root . '/usr/bin/dpkg-query', 'fixture package query');
        file_put_contents($root . '/var/lib/dpkg/status', 'fixture package status');
        $lines = [];
        for ($index = 0; $index < 257; ++$index) {
            $lines[] = 'php' . $index . '-cli' . "\t" . '7.4.33-' . $index . "\tinstall ok installed\tamd64";
        }
        file_put_contents($root . '/commands.json', json_encode([
            'commands' => ['dpkg-packages' => ['exit_code' => 0, 'stdout' => implode("\n", $lines) . "\n"]],
        ], JSON_THROW_ON_ERROR));

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-10-27T00:00:00Z',
                '',
            ))->collect();
            $packageCoverage = array_values(array_filter(
                $inventory['coverage'],
                static fn(array $coverage): bool => $coverage['check_id'] === 'runtime.packages',
            ))[0];

            self::assertCount(256, $inventory['packages']);
            self::assertSame(257, $this->factValue($inventory, 'packages.inventory_count'));
            self::assertTrue($this->factValue($inventory, 'packages.truncated'));
            self::assertSame('blocked', $packageCoverage['status']);
            self::assertStringContainsString('omitted package subjects remain unknown', $packageCoverage['gap'] ?? '');
        } finally {
            unlink($root . '/commands.json');
            unlink($root . '/var/lib/dpkg/status');
            unlink($root . '/usr/bin/dpkg-query');
            rmdir($root . '/var/lib/dpkg');
            rmdir($root . '/var/lib');
            rmdir($root . '/var');
            rmdir($root . '/usr/bin');
            rmdir($root . '/usr');
            rmdir($root);
        }
    }

    /** @return iterable<string, array{array<string, mixed>, string, int|null}> */
    public static function dpkgQueryOutcomes(): iterable
    {
        yield 'no package matches the PHP pattern' => [['exit_code' => 1, 'stdout' => '', 'stderr' => "dpkg-query: no packages found matching *php*\n"], 'attempted', 0];
        yield 'exit 1 with a different message' => [['exit_code' => 1, 'stdout' => '', 'stderr' => "dpkg-query: error: cannot access archive\n"], 'unknown', null];
        yield 'exit 1 with output' => [['exit_code' => 1, 'stdout' => "php8.2-cli\t8.2.35-1\tinstall ok installed\tamd64\n", 'stderr' => "dpkg-query: no packages found matching *php*\n"], 'unknown', null];
        yield 'exit 2 with the no-match message' => [['exit_code' => 2, 'stdout' => '', 'stderr' => "dpkg-query: no packages found matching *php*\n"], 'unknown', null];
        yield 'timed out no-match' => [['exit_code' => 1, 'stdout' => '', 'stderr' => "dpkg-query: no packages found matching *php*\n", 'timed_out' => true], 'unknown', null];
    }

    public function test_an_empty_dpkg_php_match_from_the_sandbox_is_a_complete_empty_inventory(): void
    {
        $root = sys_get_temp_dir() . '/pra-dpkg-sandbox-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/bin', 0777, true);
        mkdir($root . '/var/lib/dpkg', 0777, true);
        file_put_contents($root . '/usr/bin/dpkg-query', 'fixture package query');
        file_put_contents($root . '/var/lib/dpkg/status', "Package: libc6\nStatus: install ok installed\nArchitecture: amd64\n");
        $runner = new class implements ProcessRunner {
            public function run(ProcessCommandSpec $command): ProcessResult
            {
                return SystemProcessRunner::resultFromSandbox($command, new ProcessResult(1, '', "dpkg-query: no packages found matching *php*\n"));
            }
        };

        try {
            $inventory = (new RuntimeInventoryCollector($runner, $root, '2026-12-17T00:00:00Z', ''))->collect();
        } finally {
            $this->removeTemporaryTree($root);
        }

        self::assertSame('attempted', $inventory['package_inventory_state']);
        self::assertSame(0, $this->factValue($inventory, 'packages.php_named_record_count'));
        self::assertSame(
            ['succeeded' => true, 'exit_code' => 1, 'timed_out' => false, 'truncated' => false, 'error_category' => null],
            $this->factValue($inventory, 'command.dpkg-packages.result'),
        );
    }

    /** @param array<string, mixed> $result */
    #[DataProvider('dpkgQueryOutcomes')]
    public function test_an_empty_dpkg_php_match_is_a_complete_empty_inventory(array $result, string $state, ?int $recordCount): void
    {
        $root = sys_get_temp_dir() . '/pra-dpkg-empty-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/bin', 0777, true);
        mkdir($root . '/var/lib/dpkg', 0777, true);
        file_put_contents($root . '/usr/bin/dpkg-query', 'fixture package query');
        file_put_contents($root . '/var/lib/dpkg/status', "Package: libc6\nStatus: install ok installed\nArchitecture: amd64\n");
        file_put_contents($root . '/commands.json', json_encode(['commands' => ['dpkg-packages' => $result]], JSON_THROW_ON_ERROR));

        try {
            $inventory = (new RuntimeInventoryCollector(new FixtureProcessRunner($root), $root, '2026-12-17T00:00:00Z', ''))->collect();

            self::assertSame('dpkg', $inventory['package_manager']);
            self::assertSame($state, $inventory['package_inventory_state']);
            self::assertSame([], $inventory['packages']);
            self::assertSame($recordCount, $this->factValue($inventory, 'packages.php_named_record_count'));
            $commandResult = $this->factValue($inventory, 'command.dpkg-packages.result');
            self::assertIsArray($commandResult);
            self::assertSame($result['exit_code'], $commandResult['exit_code'], 'the raw exit code stays visible');
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    /** @return iterable<string, array{string, string|null, list<string>}> */
    public static function commandIsolationOutcomes(): iterable
    {
        yield 'the sandbox self-test was refused' => [
            SystemProcessRunner::ERROR_SANDBOX_REFUSED,
            RuntimeInventoryCollector::COMMAND_ISOLATION_GAP,
            ['self-test exited non-zero', 'host policy that restricts unprivileged user namespaces', 'as root on the host'],
        ];
        yield 'setpriv or unshare is not installed' => [
            SystemProcessRunner::ERROR_SANDBOX_TOOLS_MISSING,
            RuntimeInventoryCollector::COMMAND_ISOLATION_TOOLS_MISSING_GAP,
            ['setpriv (/usr/bin or /bin) or /usr/bin/unshare is missing or not executable', 'Debian and Ubuntu: apt install util-linux.', 'RHEL: dnf install util-linux.', 'Alpine: apk add busybox, or /bin/busybox --install -s when only its links are missing.', 'as root on the host'],
        ];
        yield 'the query failed inside the sandbox' => ['network isolation or isolated command failed; facts are unavailable', null, []];
    }

    /** @param list<string> $mentions */
    #[DataProvider('commandIsolationOutcomes')]
    public function test_an_unavailable_command_sandbox_is_named_in_its_own_coverage_entry(string $error, ?string $gap, array $mentions): void
    {
        $root = sys_get_temp_dir() . '/pra-isolation-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/bin', 0777, true);
        mkdir($root . '/var/lib/dpkg', 0777, true);
        file_put_contents($root . '/usr/bin/dpkg-query', 'fixture package query');
        file_put_contents($root . '/var/lib/dpkg/status', "Package: php8.2-cli\nStatus: install ok installed\nVersion: 8.2.37-1~deb12u1\nArchitecture: amd64\n");
        file_put_contents($root . '/commands.json', json_encode(['commands' => ['dpkg-packages' => [
            'exit_code' => null, 'stdout' => '', 'error' => $error,
        ]]], JSON_THROW_ON_ERROR));

        try {
            $inventory = (new RuntimeInventoryCollector(new FixtureProcessRunner($root), $root, '2026-12-17T00:00:00Z', ''))->collect();

            self::assertSame('unknown', $inventory['package_inventory_state']);
            $isolation = array_values(array_filter(
                $inventory['coverage'],
                static fn(array $entry): bool => $entry['check_id'] === 'runtime.command_isolation',
            ));
            if ($gap === null) {
                self::assertSame([], $isolation, 'a query that failed inside the sandbox is not a missing sandbox');

                return;
            }
            self::assertCount(1, $isolation);
            self::assertSame('blocked', $isolation[0]['status']);
            self::assertSame(['fact.command.dpkg-packages.result'], $isolation[0]['evidence_ids']);
            self::assertSame($gap, $isolation[0]['gap']);
            self::assertStringContainsString('--network none', $gap);
            self::assertStringContainsString('--security-opt no-new-privileges', $gap);
            foreach ($mentions as $mention) {
                self::assertStringContainsString($mention, $gap);
            }
            $result = array_values(array_filter($inventory['facts'], static fn(array $fact): bool => $fact['key'] === 'command.dpkg-packages.result'));
            self::assertIsArray($result[0]['value']);
            self::assertSame('network_isolation_unavailable', $result[0]['value']['error_category'], 'both causes keep one stable category');
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    public function test_an_absent_package_as_the_last_dpkg_record_keeps_the_inventory_complete(): void
    {
        $root = sys_get_temp_dir() . '/pra-dpkg-last-absent-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/bin', 0777, true);
        mkdir($root . '/var/lib/dpkg', 0777, true);
        file_put_contents($root . '/usr/bin/dpkg-query', 'fixture package query');
        file_put_contents($root . '/var/lib/dpkg/status', 'fixture package status');
        // Real dpkg-query output on Ubuntu 24.04: an absent package has empty version and
        // architecture fields, so the last line ends with a tab.
        file_put_contents($root . '/commands.json', json_encode(['commands' => ['dpkg-packages' => [
            'exit_code' => 0,
            'stdout' => "php8.3-cli\t8.3.6-0ubuntu0.24.04.14\tinstall ok installed\tamd64\npkg-php-tools\t\tunknown ok not-installed\t\n",
        ]]], JSON_THROW_ON_ERROR));

        try {
            $inventory = (new RuntimeInventoryCollector(new FixtureProcessRunner($root), $root, '2026-12-17T00:00:00Z', ''))->collect();

            self::assertSame('attempted', $inventory['package_inventory_state']);
            self::assertSame([['name' => 'php8.3-cli', 'version' => '8.3.6-0ubuntu0.24.04.14', 'architecture' => 'amd64']], $inventory['packages']);
            self::assertSame(2, $this->factValue($inventory, 'packages.php_named_record_count'));
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    public function test_php_named_records_are_counted_before_the_php_package_name_filter(): void
    {
        $root = sys_get_temp_dir() . '/pra-dpkg-named-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/bin', 0777, true);
        mkdir($root . '/var/lib/dpkg', 0777, true);
        file_put_contents($root . '/usr/bin/dpkg-query', 'fixture package query');
        file_put_contents($root . '/var/lib/dpkg/status', 'fixture package status');
        file_put_contents($root . '/commands.json', json_encode(['commands' => ['dpkg-packages' => [
            'exit_code' => 0,
            'stdout' => "ea-php82\t8.2.35-1\tinstall ok installed\tamd64\nphpmyadmin\t5.2.1-1\tinstall ok installed\tall\n",
        ]]], JSON_THROW_ON_ERROR));

        try {
            $inventory = (new RuntimeInventoryCollector(new FixtureProcessRunner($root), $root, '2026-12-17T00:00:00Z', ''))->collect();

            self::assertSame([], $inventory['packages']);
            self::assertSame(0, $this->factValue($inventory, 'packages.inventory_count'));
            self::assertSame(2, $this->factValue($inventory, 'packages.php_named_record_count'));
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    public function test_discovered_runtime_command_rejects_paths_outside_approved_roots(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        DiscoveredPhpCommand::fromPath('/usr/bin/../tmp/php7.4', 'cli');
    }

    public function test_discovered_runtime_command_cannot_be_created_for_a_custom_path_directory(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        DiscoveredPhpCommand::fromPath('/opt/php74/bin/php7.4', 'cli');
    }

    public function test_runtime_command_discovery_reports_its_command_limit(): void
    {
        $root = sys_get_temp_dir() . '/pra-runtime-cap-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/bin', 0777, true);
        for ($index = 0; $index < 130; ++$index) {
            file_put_contents($root . '/usr/bin/php5.' . $index, 'fixture PHP executable');
        }
        file_put_contents($root . '/commands.json', '{"commands":{}}');
        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-10-27T00:00:00Z',
            ))->collect();

            self::assertTrue($this->factValue($inventory, 'runtime.discovery.truncated'));
            $coverage = array_values(array_filter(
                $inventory['coverage'],
                static fn(array $check): bool => $check['check_id'] === 'runtime.discovery',
            ));
            self::assertCount(1, $coverage);
            self::assertSame('blocked', $coverage[0]['status']);
            self::assertStringContainsString('limit', strtolower(is_string($coverage[0]['gap']) ? $coverage[0]['gap'] : ''));
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    public function test_absent_configuration_and_worker_evidence_remain_unknown(): void
    {
        $inventory = $this->collect('container-fpm');

        self::assertTrue($inventory['container']);
        self::assertSame('unknown', $inventory['configuration']['session.upload_progress.enabled']['state']);
        self::assertNull($inventory['configuration']['session.upload_progress.enabled']['value']);
        self::assertSame('unknown', $inventory['configuration']['session.serialize_handler']['state']);
        self::assertSame('unknown', $inventory['configuration_by_sapi']['fpm']['session.serialize_handler']['state']);
        self::assertNull($inventory['runtimes'][0]['extensions']);
        self::assertNull($inventory['configuration']['configured_extensions']);
        self::assertSame(12350, $inventory['workers'][0]['process_start_ticks_since_boot']);
        self::assertSame('blocked', $inventory['coverage'][3]['status']);
        self::assertNotNull($inventory['coverage'][3]['gap']);
        self::assertStringContainsString('configuration files', $inventory['coverage'][3]['gap']);
    }

    public function test_duplicate_and_hostile_process_output_does_not_become_runtime_evidence(): void
    {
        $inventory = $this->collect('hostile-output');

        self::assertSame([], $inventory['runtimes']);
        self::assertNull($inventory['workers'][0]['version']);
        self::assertSame('/usr/sbin/php-fpm8.2', $inventory['workers'][0]['executable_path']);
    }

    public function test_inconsistent_proc_identity_does_not_resolve_a_running_fpm_version(): void
    {
        $inventory = $this->collect('alpine-fpm-mismatched-process');
        $workerState = array_values(array_filter(
            $inventory['facts'],
            static fn(array $fact): bool => $fact['key'] === 'workers.state',
        ));

        self::assertSame('php-fpm82', $inventory['workers'][0]['process_name']);
        self::assertNull($inventory['workers'][0]['executable_path']);
        self::assertNull($inventory['workers'][0]['version']);
        self::assertNull($inventory['workers'][0]['process_start_ticks_since_boot']);
        self::assertCount(1, $workerState);
        self::assertSame('partial', $workerState[0]['value']);
        self::assertSame('attempted', $inventory['coverage'][2]['status']);
        self::assertNotNull($inventory['coverage'][2]['gap']);
    }

    public function test_versioned_process_name_must_match_the_fpm_executable(): void
    {
        $inventory = $this->collect('debian-fpm-process-executable-mismatch');

        self::assertSame('php-fpm8.3', $inventory['workers'][0]['process_name']);
        self::assertNull($inventory['workers'][0]['executable_path']);
        self::assertNull($inventory['workers'][0]['version']);
        self::assertNull($inventory['workers'][0]['process_start_ticks_since_boot']);
        self::assertSame('partial', $this->factValue($inventory, 'workers.state'));
        self::assertNotNull($inventory['coverage'][2]['gap']);
    }

    public function test_malformed_cli_extension_list_remains_unknown_without_discarding_version(): void
    {
        $root = sys_get_temp_dir() . '/pra-runtime-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/bin', 0777, true);
        file_put_contents($root . '/usr/bin/php', 'fixture executable');
        file_put_contents($root . '/commands.json', json_encode([
            'commands' => [
                'php-usr-bin' => [
                    'exit_code' => 0,
                    'stdout' => '{"version":"8.2.35","sapi":"cli","extensions":["Core",7]}',
                ],
            ],
        ], JSON_THROW_ON_ERROR));

        try {
            $inventory = (new RuntimeInventoryCollector(new FixtureProcessRunner($root), $root, '2026-10-25T00:00:00Z'))->collect();
            $coverage = array_values(array_filter(
                $inventory['coverage'],
                static fn(array $entry): bool => $entry['check_id'] === 'runtime.discovery',
            ))[0];

            self::assertSame('8.2.35', $inventory['runtimes'][0]['version']);
            self::assertNull($inventory['runtimes'][0]['extensions']);
            self::assertTrue($this->factValue($inventory, 'runtime.discovery.incomplete'));
            self::assertTrue($this->factValue($inventory, 'runtime.discovery.cli_probe_incomplete'));
            self::assertSame('blocked', $coverage['status']);
            self::assertStringContainsString('successful PHP CLI probes returned malformed or ambiguous runtime data', $coverage['gap'] ?? '');
        } finally {
            unlink($root . '/commands.json');
            unlink($root . '/usr/bin/php');
            rmdir($root . '/usr/bin');
            rmdir($root . '/usr');
            self::assertSame(['.', '..'], scandir($root));
            rmdir($root);
        }
    }

    public function test_apache_mapping_reports_loaded_module_and_deleted_state_without_inventing_version(): void
    {
        $inventory = $this->collect('ubuntu-apache');

        self::assertSame('apache', $inventory['workers'][0]['kind']);
        self::assertSame(['/usr/lib/apache2/modules/libphp8.3.so'], $inventory['workers'][0]['apache_php_modules']);
        self::assertFalse($inventory['workers'][0]['apache_php_module_deleted']);
        self::assertNull($inventory['workers'][0]['version']);
        self::assertSame('8.3.6-0ubuntu0.24.04.13', $inventory['packages'][1]['version']);
        self::assertSame(
            '/etc/php/8.3/apache2',
            $inventory['configuration_by_sapi']['apache2']['session.upload_progress.enabled']['observations'][0]['configuration_root'],
        );
    }

    /** @return iterable<string, array{list<string>, array<string, string>, bool}> */
    public static function fpmWorkerLinkAccess(): iterable
    {
        yield 'every link readable' => [[], [], false];
        yield 'exe, ns/mnt and root denied' => [['exe', 'ns/mnt', 'root'], [], true];
        yield 'exe and ns/mnt denied' => [['exe', 'ns/mnt'], [], true];
        yield 'exe and root denied' => [['exe', 'root'], [], true];
        yield 'only exe denied, namespace and root readable' => [['exe'], [], false];
        yield 'worker exited: links and stat gone' => [['exe', 'ns/mnt', 'root', 'stat'], [], false];
        yield 'zombie worker: links gone, stat state Z' => [['exe', 'ns/mnt', 'root'], ['stat' => "123 (php-fpm8.2) Z 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 12345\n"], false];
        yield 'dead worker: links gone, stat state X' => [['exe', 'ns/mnt', 'root'], ['stat' => "123 (php-fpm8.2) X 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 12345\n"], false];
        yield 'sleeping worker: links denied, stat state S' => [['exe', 'ns/mnt', 'root'], ['stat' => "123 (php-fpm8.2) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 12345\n"], true];
        yield 'readable but different mount namespace' => [[], ['ns/mnt' => 'mnt:[4026532999]'], false];
        yield 'readable but different namespace, exe denied' => [['exe'], ['ns/mnt' => 'mnt:[4026532999]'], false];
        yield 'readable but different namespace, exe and root denied' => [['exe', 'root'], ['ns/mnt' => 'mnt:[4026532999]'], false];
        yield 'readable but different root, exe and ns/mnt denied' => [['exe', 'ns/mnt'], ['root' => 'fixture-root:another-root'], false];
    }

    /**
     * @param list<string> $deniedLinks
     * @param array<string, string> $replacedLinks
     */
    #[DataProvider('fpmWorkerLinkAccess')]
    public function test_denied_fpm_worker_proc_links_name_the_access_cause_only_when_they_are_unreadable(
        array $deniedLinks,
        array $replacedLinks,
        bool $expectAccessGap,
    ): void {
        $fixtureRoot = dirname(__DIR__) . '/fixtures/runtime/debian-fpm';
        $root = sys_get_temp_dir() . '/pra-fpm-links-' . bin2hex(random_bytes(6));
        $this->copyDirectory($fixtureRoot, $root);
        foreach ($deniedLinks as $link) {
            unlink($root . '/proc/123/' . $link);
        }
        foreach ($replacedLinks as $link => $content) {
            file_put_contents($root . '/proc/123/' . $link, $content);
        }

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-10-25T00:00:00Z',
            ))->collect();
            $workerCoverage = array_values(array_filter(
                $inventory['coverage'],
                static fn(array $entry): bool => $entry['check_id'] === 'runtime.workers',
            ));
            self::assertCount(1, $workerCoverage);
            $gap = $workerCoverage[0]['gap'] ?? '';

            if ($deniedLinks === [] && $replacedLinks === []) {
                self::assertSame('8.2.35', $inventory['workers'][0]['version']);
            } else {
                self::assertNull($inventory['workers'][0]['version']);
                self::assertStringContainsString('its active runtime version could not be resolved', $gap);
            }
            self::assertSame(
                $expectAccessGap,
                str_contains($gap, RuntimeInventoryCollector::FPM_WORKER_ACCESS_DENIED_GAP),
            );
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    public function test_the_longest_possible_runtime_workers_gap_fits_the_coverage_schema(): void
    {
        $source = file_get_contents(dirname(__DIR__, 2) . '/src/RuntimeInventory/RuntimeInventoryCollector.php');
        self::assertIsString($source);
        self::assertSame(8, preg_match_all('/\$workerGaps\[\] = \'([^\']+)\';/', $source, $matches));
        self::assertSame(2, preg_match_all('/\$workerGaps\[\] = self::[A-Z_]+;/', $source));
        $sentences = [...$matches[1], RuntimeInventoryCollector::WORKER_LIMIT_GAP, RuntimeInventoryCollector::FPM_WORKER_ACCESS_DENIED_GAP];
        // workers.state is either unknown or partial, never both; "No PHP-FPM process" excludes every FPM sentence.
        $unknownState = array_values(array_filter($sentences, static fn(string $s): bool => str_contains($s, 'could not be read completely')));
        $partialState = array_values(array_filter($sentences, static fn(string $s): bool => str_contains($s, 'inaccessible or incomplete')));
        self::assertCount(1, $unknownState);
        self::assertCount(1, $partialState);
        $longest = array_values(array_filter(
            $sentences,
            static fn(string $s): bool => !str_starts_with($s, 'No PHP-FPM process')
                && $s !== (strlen($unknownState[0]) >= strlen($partialState[0]) ? $partialState[0] : $unknownState[0]),
        ));
        self::assertCount(8, $longest);

        $schema = json_decode((string) file_get_contents(dirname(__DIR__, 2) . '/resources/schemas/evidence/v1/coverage.schema.json'), true);
        self::assertIsArray($schema);
        $limit = $this->schemaMaxLength($schema, 'gap');
        self::assertSame(1000, $limit);
        self::assertLessThanOrEqual($limit, strlen(implode(' ', $longest)), 'every worker gap sentence that can occur together must fit the coverage schema, or the inventory command exits without a report');
    }

    /** @param array<mixed> $node */
    private function schemaMaxLength(array $node, string $property): ?int
    {
        foreach ($node as $key => $value) {
            if (!is_array($value)) {
                continue;
            }
            if ($key === $property) {
                $alternatives = $value['oneOf'] ?? [];
                foreach (is_array($alternatives) ? [$value, ...$alternatives] : [$value] as $candidate) {
                    if (is_array($candidate) && is_int($candidate['maxLength'] ?? null)) {
                        return $candidate['maxLength'];
                    }
                }
            }
            $found = $this->schemaMaxLength($value, $property);
            if ($found !== null) {
                return $found;
            }
        }

        return null;
    }

    public function test_apache_module_deleted_paths_are_recorded_individually(): void
    {
        $fixtureRoot = dirname(__DIR__) . '/fixtures/runtime/ubuntu-apache';
        $root = sys_get_temp_dir() . '/pra-apache-module-deleted-' . bin2hex(random_bytes(6));
        $this->copyDirectory($fixtureRoot, $root);
        $mapsPath = $root . '/proc/456/maps';
        $maps = file_get_contents($mapsPath);
        self::assertIsString($maps);
        file_put_contents(
            $mapsPath,
            $maps . "7f000100-7f001000 r-xp 00000000 08:01 12346 /usr/lib/apache2/modules/libphp8.2.so (deleted)\n",
        );

        try {
            $inventory = (new RuntimeInventoryCollector(
                new FixtureProcessRunner($root),
                $root,
                '2026-10-25T00:00:00Z',
            ))->collect();

            self::assertSame(
                ['/usr/lib/apache2/modules/libphp8.2.so', '/usr/lib/apache2/modules/libphp8.3.so'],
                $inventory['workers'][0]['apache_php_modules'],
            );
            self::assertTrue($inventory['workers'][0]['apache_php_module_deleted']);
            self::assertSame(
                ['/usr/lib/apache2/modules/libphp8.2.so'],
                $inventory['workers'][0]['apache_php_module_deleted_paths'],
            );
            self::assertSame(
                ['/usr/lib/apache2/modules/libphp8.2.so'],
                $this->factValue($inventory, 'worker.1.apache_php_module_deleted_paths'),
            );
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    public function test_config_file_discovery_is_bounded_and_does_not_follow_symlinked_directories(): void
    {
        $root = sys_get_temp_dir() . '/pra-runtime-' . bin2hex(random_bytes(6));
        mkdir($root . '/etc/php/8.2/fpm/conf.d', 0777, true);
        mkdir($root . '/outside', 0777, true);
        file_put_contents($root . '/outside/zz-escaped.ini', "session.upload_progress.enabled=1\n");
        symlink($root . '/outside', $root . '/etc/php/8.2/fpm/conf.d/external');
        file_put_contents($root . '/etc/php/8.2/fpm/php.ini', "session.upload_progress.enabled=0\n");
        file_put_contents($root . '/commands.json', '{"commands":{}}');

        try {
            $inventory = (new RuntimeInventoryCollector(new FixtureProcessRunner($root), $root, '2026-10-25T00:00:00Z'))->collect();
            self::assertSame('unknown', $inventory['configuration']['session.upload_progress.enabled']['state']);
            self::assertNull($inventory['configuration']['session.upload_progress.enabled']['value']);
            self::assertSame(['/etc/php/8.2/fpm/php.ini'], $inventory['configuration']['session.upload_progress.enabled']['files']);
            self::assertSame('blocked', $inventory['coverage'][3]['status']);
            self::assertNotNull($inventory['coverage'][3]['gap']);
            self::assertStringContainsString('symlinked files remain unknown', $inventory['coverage'][3]['gap']);
        } finally {
            unlink($root . '/etc/php/8.2/fpm/conf.d/external');
            unlink($root . '/etc/php/8.2/fpm/php.ini');
            unlink($root . '/outside/zz-escaped.ini');
            rmdir($root . '/etc/php/8.2/fpm/conf.d');
            rmdir($root . '/etc/php/8.2/fpm');
            rmdir($root . '/etc/php/8.2');
            rmdir($root . '/etc/php');
            rmdir($root . '/etc');
            rmdir($root . '/outside');
            unlink($root . '/commands.json');
            rmdir($root);
        }
    }

    /**
     * @param \Closure(string): void $change
     * @param list<string> $expected
     */
    #[DataProvider('fpmPoolFiles')]
    public function test_fpm_pools_count_as_read_only_when_every_pool_file_was_read(\Closure $change, array $expected): void
    {
        $root = sys_get_temp_dir() . '/pra-fpm-pools-' . bin2hex(random_bytes(6));
        mkdir($root . '/etc/php/8.3/fpm/pool.d', 0777, true);
        mkdir($root . '/etc/php/8.3/fpm/conf.d', 0777, true);
        file_put_contents($root . '/commands.json', '{"commands":{}}');
        mkdir($root . '/etc/php/8.3/cli/conf.d', 0777, true);
        mkdir($root . '/etc/php/8.3/mods-available');
        file_put_contents($root . '/etc/php/8.3/fpm/pool.d/a.conf', "[www]\nuser = www-data\n[Api]\nphp_value[memory_limit] = 1M\n");
        // Debian links every ini file of an extension; that says nothing about the pools.
        file_put_contents($root . '/etc/php/8.3/mods-available/opcache.ini', "zend_extension=opcache.so\n");
        file_put_contents($root . '/etc/php/8.3/mods-available/sessions.ini', "session.save_path = /srv/shared\n");
        symlink('/etc/php/8.3/mods-available/opcache.ini', $root . '/etc/php/8.3/fpm/conf.d/10-opcache.ini');
        symlink('../../mods-available/opcache.ini', $root . '/etc/php/8.3/fpm/conf.d/11-relative.ini');

        try {
            $change($root);
            $collector = new RuntimeInventoryCollector(new FixtureProcessRunner($root), $root, '2026-10-27T00:00:00Z', '/usr/bin');
            $pools = array_map(static fn(string $name): array => ['configuration_root' => '/etc/php/8.3/fpm', 'name' => $name], $expected);

            self::assertSame($pools, $collector->collect()['fpm_pools']);
            self::assertSame($pools, $collector->collect()['fpm_pools'], 'A second run starts again.');
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    /** @return iterable<string, array{\Closure(string): void, list<string>}> */
    public static function fpmPoolFiles(): iterable
    {
        $folder = '/etc/php/8.3/fpm/pool.d';
        $file = static fn(string $contents): \Closure => static function (string $root) use ($folder, $contents): void {
            file_put_contents($root . $folder . '/b.conf', $contents);
        };

        yield 'pools with and without settings' => [static function (): void {}, ['www', 'Api']];
        yield 'a second file' => [$file("[jobs]\n[www]\n"), ['www', 'Api', 'jobs', 'www']];
        yield 'a linked ini file with a session setting for the command line' => [static function (string $root): void {
            symlink('/etc/php/8.3/mods-available/sessions.ini', $root . '/etc/php/8.3/cli/conf.d/99-sessions.ini');
        }, ['www', 'Api']];
        yield 'a linked ini file with a session setting' => [static function (string $root): void {
            symlink('/etc/php/8.3/mods-available/sessions.ini', $root . '/etc/php/8.3/fpm/conf.d/99-sessions.ini');
        }, []];
        yield 'a linked ini file with a value that cannot be read' => [static function (string $root): void {
            file_put_contents($root . '/etc/php/8.3/mods-available/broken.ini', "session.save_path = \"/srv/shared\n");
            symlink('/etc/php/8.3/mods-available/broken.ini', $root . '/etc/php/8.3/fpm/conf.d/99-broken.ini');
        }, []];
        yield 'a linked ini file without a target' => [static function (string $root): void {
            symlink('/etc/php/8.3/mods-available/missing.ini', $root . '/etc/php/8.3/fpm/conf.d/99-missing.ini');
        }, []];
        $mainFile = static fn(string $contents, string $path = '/etc/php/8.3/fpm'): \Closure => static function (string $root) use ($contents, $path): void {
            is_dir($root . $path) || mkdir($root . $path, 0777, true);
            file_put_contents($root . $path . '/php-fpm.conf', $contents);
        };
        yield 'the main file of Debian' => [$mainFile(";[www]\n;include=/srv/*.conf\n[global]\npid = /run/php.pid\ninclude=/etc/php/8.3/fpm/pool.d/*.conf\n"), ['www', 'Api']];
        yield 'the main file of the container images' => [$mainFile("[global]\ninclude=etc/php-fpm.d/*.conf ; pools\n", '/usr/local/etc'), ['www', 'Api']];
        yield 'a main file with a pool' => [$mainFile("[global]\ninclude=/etc/php/8.3/fpm/pool.d/*.conf\n[www]\nphp_value[session.save_path] = /srv/shared\n"), []];
        yield 'a main file with another include' => [$mainFile("include=/etc/php/8.3/fpm/pool.d/*.conf\ninclude=/srv/pools/*.conf\n"), []];
        yield 'a main file in /etc with another include' => [$mainFile("include=/srv/pools/*.conf\n", '/etc'), []];
        yield 'a main file in /etc' => [$mainFile("[global]\ninclude = \"/etc/php-fpm.d/*.conf\"\n", '/etc'), ['www', 'Api']];
        yield 'a main file with a folder that is not read' => [$mainFile("include=/etc/php/8.3/fpm/fpm.d/*.conf\n"), []];
        yield 'a main file with the same folder of another install' => [$mainFile("include=/opt/etc/php-fpm.d/*.conf\n", '/etc'), []];
        yield 'a main file with a folder that is only read for other systems' => [$mainFile("include=/etc/pool.d/*.conf\n", '/etc'), []];
        yield 'a main file with another folder whose name ends the same' => [$mainFile("include=fpm.d/*.conf\n"), []];
        yield 'a main file with the folder of another version' => [$mainFile("include=/etc/php/8.2/fpm/pool.d/*.conf\n"), []];
        yield 'a main file with files that are not in the folder' => [$mainFile("include=*.conf\n"), []];
        yield 'a main file with one file of the folder' => [$mainFile("include=/etc/php/8.3/fpm/pool.d/a.conf\n"), []];
        yield 'a main file that does not include the folder' => [$mainFile("[global]\npid = /run/php.pid\n"), []];
        yield 'a main file that does not include the folder, which has no pool' => [static function (string $root) use ($mainFile): void {
            mkdir($root . '/usr/local/etc/php-fpm.d', 0777, true);
            file_put_contents($root . '/usr/local/etc/php-fpm.d/www.conf.default', "[www]\n");
            $mainFile("[global]\npid = /run/php.pid\n", '/usr/local/etc')($root);
        }, ['www', 'Api']];
        yield 'a main file above the size limit' => [$mainFile(str_repeat(";\n", 140_000)), []];
        yield 'a linked main file' => [static function (string $root): void {
            symlink('/srv/php-fpm.conf', $root . '/etc/php/8.3/fpm/php-fpm.conf');
        }, []];
        yield 'an ini file above the size limit' => [static function (string $root): void {
            file_put_contents($root . '/etc/php/8.3/fpm/conf.d/99-large.ini', str_repeat(";\n", 140_000));
        }, []];
        yield 'a linked pool file' => [static function (string $root) use ($folder): void {
            mkdir($root . '/srv');
            file_put_contents($root . '/srv/jobs.conf', "[jobs]\n");
            symlink('/srv/jobs.conf', $root . $folder . '/b.conf');
        }, []];
        yield 'a linked folder' => [static function (string $root): void {
            mkdir($root . '/srv');
            symlink('/etc/php/8.3/fpm/pool.d', $root . '/etc/php-fpm.d');
        }, []];
        yield 'a pool file above the size limit' => [$file("[jobs]\n" . str_repeat(";\n", 140_000)), []];
        yield 'more pools than the limit' => [$file(implode("\n", array_map(static fn(int $number): string => '[p' . $number . ']', range(1, 33)))), []];
        yield 'a pool name above the size limit' => [$file('[' . str_repeat('a', 129) . "]\n"), []];
        yield 'a section without an end' => [$file("[jobs\n"), []];
        // PHP-FPM resolves these names itself; the process title shows the result.
        yield 'a name from the environment' => [$file("[\${APP_POOL}]\n"), []];
        yield 'all usual lines of a pool' => [$file("; comment\n\n[jobs] ; name\nuser = www-data\n  pm.max_children=5\nsecurity.limit_extensions = .php .phar\naccess.format = \"%R - %u %t\"\nenv[PATH] = /bin\nphp_admin_value[error_log] = /var/log/php.log\nphp_flag[display_errors] = off\nenv[TMPDIR] = /tmp\nchroot =\n;chroot = /srv\n;env[TMPDIR] = /srv/tmp\n;include=x\n"), ['www', 'Api', 'jobs']];
        // Each of these lines can give a pool another session store than the settings that are shown.
        $lines = [
            'an included file' => 'include = /srv/sessions.conf',
            'an included folder that only a main file has' => 'include = php-fpm.d/*.conf',
            'a quoted name of a variable' => 'env["TMPDIR"] = /srv/tmp',
            'an unknown variable' => 'php_value[session.save_path] = /srv/$other',
            'a very long path' => 'php_value[session.save_path] = /srv/' . str_repeat('a', 130),
            'a long path that is not shown' => 'php_value[session.save_path] = /srv/' . str_repeat('a', 116),
            'a chroot' => 'chroot = /srv',
            'another temporary folder' => 'env[TMPDIR] = /srv/tmp',
            'another temporary folder for PHP' => 'php_admin_value[sys_temp_dir] = /srv/tmp',
            'another temporary folder and an empty path' => "env[TMPDIR] = /srv/tmp\nphp_value[session.save_path] =",
            'a quoted name of a setting' => 'php_value["session.save_path"] = /srv/shared',
            'a line that is not a setting' => 'php_value[session.save_path]',
            'the same setting twice' => "php_value[session.save_path] = /srv/a\nphp_value[session.save_path] = /srv/b",
            'a repeated slash' => 'php_value[session.save_path] = /srv//shared',
            'a parent folder' => 'php_value[session.save_path] = "2;/srv/own/../shared"',
            'a number sign' => 'php_value[session.save_path] = tcp://127.0.0.1:6379?auth=a#b',
            'a variable in the name of the handler' => 'php_value[session.save_handler] = ${HANDLER}',
            'a word that PHP reads as empty' => 'php_value[session.save_path] = none',
            'a value of several strings' => 'php_value[session.save_path] = "/srv/" "shared"',
        ];
        foreach ($lines as $name => $line) {
            yield $name . ' in a pool' => [$file("[jobs]\n" . $line . "\n"), []];
        }
        yield 'a setting before the first pool of a file' => [$file("php_value[session.save_path] = /srv/shared\n[jobs]\n"), []];
        yield 'a setting for all pools' => [$file("[global]\nphp_value[session.save_path] = /srv/shared\n"), []];
        $ini = static fn(string $contents): \Closure => static function (string $root) use ($contents): void {
            file_put_contents($root . '/etc/php/8.3/fpm/conf.d/99-local.ini', $contents);
        };
        yield 'the usual lines of an ini file' => [$ini("; session.save_path = none\n[Session]\nsession.save_path = \"/srv/shared\"\nsession.gc_maxlifetime = 1440\nerror_reporting = E_ALL & ~E_NOTICE\nsys_temp_dir = \"/tmp\"\n"), ['www', 'Api']];
        yield 'an ini file with a session server' => [$ini("session.save_handler = redis\nsession.save_path = \"tcp://127.0.0.1:6379?database=1\"\n"), ['www', 'Api']];
        yield 'an ini file with other values from the environment' => [$ini("post_max_size = \"8M\nupload_max_filesize = 1M # text\nmemory_limit = \${LIMIT}\nsession.serialize_handler = \${NAME}\n"), ['www', 'Api']];
        yield 'a linked ini file with another setting' => [static function (string $root): void {
            file_put_contents($root . '/etc/php/8.3/mods-available/limit.ini', "memory_limit = 1G\n");
            symlink('/etc/php/8.3/mods-available/limit.ini', $root . '/etc/php/8.3/fpm/conf.d/99-limit.ini');
        }, ['www', 'Api']];
        yield 'a pool file in a folder below' => [static function (string $root) use ($folder): void {
            mkdir($root . $folder . '/disabled');
            file_put_contents($root . $folder . '/disabled/b.conf', "[jobs]\n");
        }, []];
        yield 'an ini file in a folder below' => [static function (string $root): void {
            mkdir($root . '/etc/php/8.3/fpm/conf.d/disabled');
            file_put_contents($root . '/etc/php/8.3/fpm/conf.d/disabled/b.ini', "session.save_path = /srv/own\n");
        }, []];
        yield 'an ini file with settings for one folder' => [$ini("[PATH=/srv/www]\nsession.save_path = /srv/own\n"), []];
        yield 'an ini file with settings for one host' => [$ini("[HOST=example.com]\nsession.save_path = /srv/own\n"), []];
        // PHP uses the temporary folder only for a pool without a path.
        yield 'another temporary folder beside a path' => [$file("[jobs]\nenv[TMP] = /srv/tmp\nenv[TMPDIR] = /srv/tmp\nphp_admin_value[session.save_path] = /srv/tmp\nphp_admin_value[sys_temp_dir] = /srv/tmp\n"), ['www', 'Api', 'jobs']];
        yield 'another temporary folder before the first pool of a file' => [$file("env[TMPDIR] = /srv/tmp\n[jobs]\n"), []];
        yield 'another temporary folder and a path for all pools' => [static function (string $root) use ($file): void {
            $file("[jobs]\nenv[TMPDIR] = /srv/tmp\n")($root);
            file_put_contents($root . '/etc/php/8.3/fpm/conf.d/99-local.ini', "session.save_path = /srv/shared\nsys_temp_dir = /srv/tmp\n");
        }, ['www', 'Api', 'jobs']];
        yield 'another temporary folder in a linked ini file' => [static function (string $root): void {
            file_put_contents($root . '/etc/php/8.3/mods-available/local.ini', "sys_temp_dir = /srv/tmp\n");
            symlink('/etc/php/8.3/mods-available/local.ini', $root . '/etc/php/8.3/fpm/conf.d/99-local.ini');
        }, []];
        $linked = static fn(string $path, string $settings = ''): \Closure => static function (string $root) use ($file, $path, $settings): void {
            mkdir($root . '/data');
            is_dir(dirname($root . $path)) || mkdir(dirname($root . $path), 0777, true);
            symlink('/data', $root . $path);
            $settings === '' || $file($settings)($root);
        };
        yield 'a linked temporary folder' => [$linked('/tmp'), []];
        yield 'a linked default folder of Debian' => [$linked('/var/lib/php/sessions'), []];
        yield 'a linked temporary folder beside paths for all pools' => [
            static function (string $root) use ($linked): void {
                $linked('/tmp')($root);
                file_put_contents($root . '/etc/php/8.3/fpm/conf.d/99-local.ini', "session.save_path = /srv/shared\n");
            },
            ['www', 'Api'],
        ];
        yield 'an ini file with another temporary folder' => [$ini("sys_temp_dir = /srv/tmp\n"), []];
        yield 'an ini file with a setting that is not read' => [$ini("\"session.save_path\" = /srv/own\n"), []];
        yield 'an ini file of the command line' => [static function (string $root): void {
            file_put_contents($root . '/etc/php/8.3/cli/conf.d/99-local.ini', "session.save_path = \${STORE}\nsys_temp_dir = /srv/tmp\n");
        }, ['www', 'Api']];
        yield 'a session folder' => [static function (string $root) use ($file): void {
            mkdir($root . '/srv/shared', 0777, true);
            $file("[jobs]\nphp_value[session.save_path] = \"2;0600;/srv/shared/\"\n")($root);
        }, ['www', 'Api', 'jobs']];
        yield 'a linked session folder' => [static function (string $root) use ($file): void {
            mkdir($root . '/srv/shared', 0777, true);
            symlink('shared', $root . '/srv/link');
            $file("[jobs]\nphp_value[session.save_path] = /srv/link\n")($root);
        }, []];
        yield 'a session folder below a linked folder' => [static function (string $root) use ($file): void {
            mkdir($root . '/srv/shared/www', 0777, true);
            symlink('shared', $root . '/srv/link');
            $file("[jobs]\nphp_value[session.save_path] = /srv/link/www\n")($root);
        }, []];
        yield 'a session folder below a link without a target' => [static function (string $root) use ($file): void {
            mkdir($root . '/srv');
            symlink('missing', $root . '/srv/link');
            $file("[jobs]\nphp_value[session.save_path] = /srv/link/www\n")($root);
        }, []];
        yield 'another temporary folder that ends like /tmp' => [$file("[jobs]\nenv[TMPDIR] = /srv/a=/tmp\n"), []];
        yield 'a value from the environment' => [$file("[jobs]\nphp_value[session.save_path] = \${STORE}\n"), []];
        yield 'a value without an end' => [$file("[jobs]\nphp_value[session.save_path] = \"/srv/shared\n"), []];
        yield 'a value above the length limit' => [$file("[jobs]\nphp_value[session.save_handler] = " . str_repeat('a', 129) . "\n"), []];
        yield 'a value with a control character' => [$file("[jobs]\nphp_value[session.save_path] = /srv/\x01\n"), []];
        yield 'a quoted name' => [$file("[\"jobs\"]\n"), []];
        yield 'a name in single quotes' => [$file("['jobs']\n"), []];
    }

    public function test_pools_of_the_main_file_are_read_and_their_name_is_a_part_of_their_values(): void
    {
        $root = sys_get_temp_dir() . '/pra-fpm-main-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/local/etc', 0777, true);
        file_put_contents($root . '/commands.json', '{"commands":{}}');
        file_put_contents($root . '/usr/local/etc/php-fpm.conf', "[global]\ndaemonize = no\n[www]\nphp_value[memory_limit] = 1M\nphp_value[session.save_path] = /srv/\$pool\n[api]\nphp_value[session.save_path] = \"2;/srv/\$pool/x\"\n");

        try {
            $inventory = (new RuntimeInventoryCollector(new FixtureProcessRunner($root), $root, '2026-10-27T00:00:00Z', '/usr/bin'))->collect();

            self::assertSame([['configuration_root' => '/usr/local/etc', 'name' => 'www'], ['configuration_root' => '/usr/local/etc', 'name' => 'api']], $inventory['fpm_pools']);
            self::assertSame(
                ['pool:www' => '/srv/www', 'pool:api' => '2;/srv/api/x'],
                array_column($inventory['configuration_by_sapi']['fpm']['session.save_path']['observations'], 'value', 'context'),
            );
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    public function test_the_name_of_a_pool_is_only_used_when_everything_was_read(): void
    {
        $root = sys_get_temp_dir() . '/pra-fpm-name-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/local/etc/php-fpm.d', 0777, true);
        file_put_contents($root . '/commands.json', '{"commands":{}}');
        file_put_contents($root . '/usr/local/etc/php-fpm.d/www.conf', "[www]\nphp_value[session.save_path] = /srv/\$pool\n[api]\nphp_value[session.save_path] = /srv/\$pool\n[one]\nphp_value[session.save_path] = /srv/www\n");
        $collect = static fn(): array => (new RuntimeInventoryCollector(new FixtureProcessRunner($root), $root, '2026-10-27T00:00:00Z', '/usr/bin'))->collect();

        try {
            foreach (['configuration', 'configuration_by_sapi'] as $part) {
                $inventory = $collect();
                $setting = $part === 'configuration' ? $inventory['configuration']['session.save_path'] : $inventory['configuration_by_sapi']['fpm']['session.save_path'];
                self::assertSame(['/srv/www', '/srv/api', '/srv/www'], array_column($setting['observations'], 'value'));
            }

            file_put_contents($root . '/usr/local/etc/php-fpm.d/www.conf', "include = /srv/more.conf\n", FILE_APPEND);
            foreach (['configuration', 'configuration_by_sapi'] as $part) {
                $inventory = $collect();
                $setting = $part === 'configuration' ? $inventory['configuration']['session.save_path'] : $inventory['configuration_by_sapi']['fpm']['session.save_path'];
                $values = array_column($setting['observations'], 'value');
                self::assertStringStartsWith('redacted:opaque:', $values[0]);
                self::assertSame([$values[0], $values[0], '/srv/www'], $values);
            }
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    public function test_another_temporary_folder_only_counts_for_the_run_that_found_it(): void
    {
        $root = sys_get_temp_dir() . '/pra-fpm-temporary-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/local/etc/php-fpm.d', 0777, true);
        file_put_contents($root . '/commands.json', '{"commands":{}}');
        $file = $root . '/usr/local/etc/php-fpm.d/www.conf';
        $collector = new RuntimeInventoryCollector(new FixtureProcessRunner($root), $root, '2026-10-27T00:00:00Z', '/usr/bin');

        try {
            file_put_contents($file, "[www]\nenv[TMPDIR] = /srv/tmp\n");
            self::assertSame([], $collector->collect()['fpm_pools']);
            file_put_contents($file, "[www]\n");
            self::assertSame(['www'], array_column($collector->collect()['fpm_pools'], 'name'));
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    public function test_a_session_folder_has_one_value_for_each_of_its_spellings(): void
    {
        $root = sys_get_temp_dir() . '/pra-fpm-spelling-' . bin2hex(random_bytes(6));
        mkdir($root . '/usr/local/etc/php-fpm.d', 0777, true);
        file_put_contents($root . '/commands.json', '{"commands":{}}');
        $paths = ['/srv/a@b.de', '/srv/a@b.de/', '"2;/srv/a@b.de"', '"2;0600;/srv/a@b.de/"', '/srv/a@b', 'tcp://a@b.de:1/', 'tcp://a@b.de:1'];
        file_put_contents($root . '/usr/local/etc/php-fpm.d/www.conf', implode('', array_map(static fn(int $number, string $path): string => "[p{$number}]\nphp_value[session.save_path] = {$path}\n", array_keys($paths), $paths)));

        try {
            $inventory = (new RuntimeInventoryCollector(new FixtureProcessRunner($root), $root, '2026-10-27T00:00:00Z', '/usr/bin'))->collect();
            $values = array_column($inventory['configuration_by_sapi']['fpm']['session.save_path']['observations'], 'value');

            self::assertCount(7, $values);
            self::assertSame([$values[0]], array_values(array_unique(array_slice($values, 0, 4))));
            self::assertCount(4, array_unique($values));
            self::assertStringNotContainsString('a@b', implode('', $values));
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    public function test_oversized_relevant_configuration_file_keeps_settings_unknown(): void
    {
        $root = sys_get_temp_dir() . '/pra-runtime-' . bin2hex(random_bytes(6));
        $configurationDirectory = $root . '/etc/php/8.2/fpm';
        mkdir($configurationDirectory . '/conf.d', 0777, true);
        file_put_contents($configurationDirectory . '/php.ini', "session.upload_progress.enabled=0\n");
        file_put_contents(
            $configurationDirectory . '/conf.d/99-oversized.ini',
            "session.upload_progress.enabled=1\n" . str_repeat(';', 262_145),
        );
        file_put_contents($root . '/commands.json', '{"commands":{}}');

        try {
            $inventory = (new RuntimeInventoryCollector(new FixtureProcessRunner($root), $root, '2026-10-25T00:00:00Z'))->collect();

            self::assertSame('unknown', $inventory['configuration']['session.upload_progress.enabled']['state']);
            self::assertSame('unknown', $inventory['configuration_by_sapi']['fpm']['session.upload_progress.enabled']['state']);
            self::assertNull($inventory['configuration']['configured_extensions']);
            self::assertSame('blocked', $inventory['coverage'][3]['status']);
            self::assertNotNull($inventory['coverage'][3]['gap']);
            self::assertStringContainsString('bounded or incomplete', $inventory['coverage'][3]['gap']);
        } finally {
            unlink($configurationDirectory . '/conf.d/99-oversized.ini');
            unlink($configurationDirectory . '/php.ini');
            rmdir($configurationDirectory . '/conf.d');
            rmdir($configurationDirectory);
            $versionDirectory = dirname($configurationDirectory);
            $phpDirectory = dirname($versionDirectory);
            $etcDirectory = dirname($phpDirectory);
            rmdir($versionDirectory);
            rmdir($phpDirectory);
            rmdir($etcDirectory);
            unlink($root . '/commands.json');
            rmdir($root);
        }
    }

    public function test_rhel_php_fpm_pool_and_shared_php_d_fragments_are_discovered(): void
    {
        $inventory = $this->collect('rhel10-fpm-pool-override');
        $uploadProgress = $inventory['configuration_by_sapi']['fpm']['session.upload_progress.enabled'];
        $serializeHandler = $inventory['configuration_by_sapi']['fpm']['session.serialize_handler'];

        self::assertSame('conflict', $uploadProgress['state']);
        self::assertSame('conflict', $serializeHandler['state']);
        self::assertContains('/etc/php-fpm.d/www.conf', $uploadProgress['files']);
        self::assertContains(
            [
                'value' => '1',
                'file' => '/etc/php-fpm.d/www.conf',
                'context' => 'pool:www',
                'configuration_root' => '/etc',
            ],
            $uploadProgress['observations'],
        );
        self::assertContains('/etc/php.d/20-base.ini', $inventory['configuration']['post_max_size']['files']);
        self::assertSame('observed', $inventory['configuration_by_sapi']['fpm']['post_max_size']['state']);
        self::assertSame('attempted', $inventory['coverage'][3]['status']);
        self::assertNull($inventory['coverage'][3]['gap']);
    }

    public function test_capped_configuration_discovery_keeps_partial_settings_unknown(): void
    {
        $root = sys_get_temp_dir() . '/pra-runtime-' . bin2hex(random_bytes(6));
        $configurationDirectory = $root . '/etc/php/8.2/fpm';
        mkdir($configurationDirectory . '/conf.d', 0777, true);
        file_put_contents($configurationDirectory . '/php.ini', "session.upload_progress.enabled=0\n");
        for ($index = 0; $index < 70; ++$index) {
            file_put_contents(
                $configurationDirectory . '/conf.d/' . sprintf('%02d-extension-%d.ini', $index, $index),
                'extension=fixture' . $index . ".so\n",
            );
        }
        file_put_contents($root . '/commands.json', '{"commands":{}}');

        try {
            $inventory = (new RuntimeInventoryCollector(new FixtureProcessRunner($root), $root, '2026-10-25T00:00:00Z'))->collect();

            self::assertSame('unknown', $inventory['configuration']['session.upload_progress.enabled']['state']);
            self::assertSame('unknown', $inventory['configuration_by_sapi']['fpm']['session.upload_progress.enabled']['state']);
            self::assertNull($inventory['configuration']['configured_extensions']);
            self::assertSame('blocked', $inventory['coverage'][3]['status']);
            self::assertNotNull($inventory['coverage'][3]['gap']);
            self::assertStringContainsString('bounded or incomplete', $inventory['coverage'][3]['gap']);
        } finally {
            foreach (glob($configurationDirectory . '/conf.d/*.ini') ?: [] as $file) {
                unlink($file);
            }
            rmdir($configurationDirectory . '/conf.d');
            unlink($configurationDirectory . '/php.ini');
            rmdir($configurationDirectory);
            $versionDirectory = dirname($configurationDirectory);
            $phpDirectory = dirname($versionDirectory);
            $etcDirectory = dirname($phpDirectory);
            rmdir($versionDirectory);
            rmdir($phpDirectory);
            rmdir($etcDirectory);
            unlink($root . '/commands.json');
            rmdir($root);
        }
    }

    public function test_configured_extension_count_is_bounded_per_file(): void
    {
        $root = sys_get_temp_dir() . '/pra-runtime-extension-file-cap-' . bin2hex(random_bytes(6));
        $configurationDirectory = $root . '/etc/php/8.2/fpm/conf.d';
        mkdir($configurationDirectory, 0777, true);
        $lines = [];
        for ($index = 0; $index < 600; ++$index) {
            $lines[] = 'extension=fixture' . $index . ".so\n";
        }
        file_put_contents($configurationDirectory . '/20-many-extensions.ini', implode('', $lines));
        file_put_contents($root . '/commands.json', '{"commands":{}}');

        try {
            $inventory = (new RuntimeInventoryCollector(new FixtureProcessRunner($root), $root, '2026-10-27T00:00:00Z'))->collect();

            self::assertNull($inventory['configuration']['configured_extensions']);
            self::assertSame('unknown', $inventory['configuration']['session.upload_progress.enabled']['state']);
            self::assertSame('blocked', $inventory['coverage'][3]['status']);
            self::assertStringContainsString('bounded or incomplete', $inventory['coverage'][3]['gap'] ?? '');
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    public function test_configured_extension_count_is_bounded_across_files(): void
    {
        $root = sys_get_temp_dir() . '/pra-runtime-extension-total-cap-' . bin2hex(random_bytes(6));
        $configurationDirectory = $root . '/etc/php/8.2/fpm/conf.d';
        mkdir($configurationDirectory, 0777, true);
        for ($fileIndex = 0; $fileIndex < 9; ++$fileIndex) {
            $lines = [];
            for ($extensionIndex = 0; $extensionIndex < 64; ++$extensionIndex) {
                $index = ($fileIndex * 64) + $extensionIndex;
                $lines[] = 'extension=fixture' . $index . ".so\n";
            }
            file_put_contents($configurationDirectory . '/' . sprintf('%02d-many-extensions.ini', $fileIndex), implode('', $lines));
        }
        file_put_contents($root . '/commands.json', '{"commands":{}}');

        try {
            $inventory = (new RuntimeInventoryCollector(new FixtureProcessRunner($root), $root, '2026-10-27T00:00:00Z'))->collect();

            self::assertNull($inventory['configuration']['configured_extensions']);
            self::assertSame('unknown', $inventory['configuration_by_sapi']['fpm']['session.upload_progress.enabled']['state']);
            self::assertSame('blocked', $inventory['coverage'][3]['status']);
            self::assertStringContainsString('bounded or incomplete', $inventory['coverage'][3]['gap'] ?? '');
        } finally {
            $this->removeTemporaryTree($root);
        }
    }

    public function test_inaccessible_proc_entries_do_not_become_a_claim_that_no_web_worker_exists(): void
    {
        $root = sys_get_temp_dir() . '/pra-runtime-' . bin2hex(random_bytes(6));
        mkdir($root . '/proc/123', 0777, true);
        file_put_contents($root . '/commands.json', '{"commands":{}}');
        symlink('/etc/hostname', $root . '/proc/123/comm');

        try {
            $inventory = (new RuntimeInventoryCollector(new FixtureProcessRunner($root), $root, '2026-10-25T00:00:00Z'))->collect();
            $workerState = array_values(array_filter(
                $inventory['facts'],
                static fn(array $fact): bool => $fact['key'] === 'workers.state',
            ));

            self::assertSame([], $inventory['workers']);
            self::assertCount(1, $workerState);
            self::assertSame('unknown', $workerState[0]['value']);
            self::assertSame('blocked', $inventory['coverage'][2]['status']);
            self::assertNotNull($inventory['coverage'][2]['gap']);
            self::assertStringContainsString('worker absence is unverified', $inventory['coverage'][2]['gap']);
        } finally {
            unlink($root . '/proc/123/comm');
            rmdir($root . '/proc/123');
            rmdir($root . '/proc');
            unlink($root . '/commands.json');
            rmdir($root);
        }
    }

    /** @return RuntimeInventory */
    private function collect(string $name): array
    {
        $root = dirname(__DIR__) . '/fixtures/runtime/' . $name;

        return (new RuntimeInventoryCollector(
            new FixtureProcessRunner($root),
            $root,
            '2026-10-25T00:00:00Z',
        ))->collect();
    }

    private function copyDirectory(string $source, string $destination): void
    {
        mkdir($destination, 0777, true);
        foreach (new \DirectoryIterator($source) as $entry) {
            if ($entry->isDot()) {
                continue;
            }
            $path = $entry->getPathname();
            $target = $destination . '/' . $entry->getFilename();
            if ($entry->isLink()) {
                $linkTarget = readlink($path);
                self::assertIsString($linkTarget);
                symlink($linkTarget, $target);
            } elseif ($entry->isDir()) {
                $this->copyDirectory($path, $target);
            } else {
                copy($path, $target);
            }
        }
    }

    /** @param RuntimeInventory $inventory */
    private function factValue(array $inventory, string $key): mixed
    {
        foreach ($inventory['facts'] as $fact) {
            if ($fact['key'] === $key) {
                return $fact['value'];
            }
        }

        return null;
    }

    private function removeTemporaryTree(string $root): void
    {
        foreach (new \DirectoryIterator($root) as $entry) {
            if ($entry->isDot()) {
                continue;
            }
            if ($entry->isLink() || $entry->isFile()) {
                unlink($entry->getPathname());
            } elseif ($entry->isDir()) {
                $this->removeTemporaryTree($entry->getPathname());
            }
        }
        rmdir($root);
    }
}
