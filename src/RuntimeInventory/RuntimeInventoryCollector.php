<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\RuntimeInventory;

use DateTimeImmutable;
use DateTimeZone;
use RuntimeException;
use voku\PhpRuntimeAudit\Evidence\DuplicateJsonKeyGuard;

/**
 * Collects bounded local facts without contacting or changing the audited host.
 *
 * @phpstan-type RuntimeCli array{id: string, kind: 'cli', binary_path: string, version: string, sapi: 'cli', extensions: list<string>|null, package_provenance?: PackageProvenance}
 * @phpstan-type RuntimeFpmExecutable array{id: string, binary_path: string, version: string|null}
 * @phpstan-type RuntimePackage array{name: string, version: string, architecture?: string|null}
 * @phpstan-import-type PackageProvenance from RuntimePackageProvenance
 * @phpstan-type RuntimeWorker array{id: string, pid: int, parent_pid: int|null, kind: 'fpm'|'apache', process_name: string|null, executable_path: string|null, executable_deleted: bool|null, version: string|null, fpm_configuration_path: string|null, fpm_configuration_state: 'default'|'observed'|'pool'|'unavailable', fpm_pool_name: string|null, apache_php_modules: list<string>|null, apache_php_module_deleted: bool|null, apache_php_module_deleted_paths: list<string>|null, process_start_ticks_since_boot: int|null, package_provenance: PackageProvenance, worker_namespace_verified: bool, apache_namespace_verified?: bool}
 * @phpstan-type RuntimeSource array{source_id: string, kind: string, locator: string, captured_at: string, captured_digest: string|null, current_digest: string|null, freshness: string}
 * @phpstan-type RuntimeFact array{fact_id: string, key: string, value: mixed, source_id: string}
 * @phpstan-type RuntimeConfigObservation array{value: string, file: string, context: string, configuration_root: string|null}
 * @phpstan-type RuntimeFpmPool array{configuration_root: string, name: string}
 * @phpstan-type RuntimeConfigSetting array{value: string|null, state: string, files: list<string>, observations: list<RuntimeConfigObservation>, evidence_source_ids?: list<string>}
 * @phpstan-type RuntimeConfigSettings array{'session.upload_progress.enabled': RuntimeConfigSetting, 'session.serialize_handler': RuntimeConfigSetting, 'session.save_handler': RuntimeConfigSetting, 'session.save_path': RuntimeConfigSetting, memory_limit: RuntimeConfigSetting, post_max_size: RuntimeConfigSetting, upload_max_filesize: RuntimeConfigSetting, fatal_error_backtraces: RuntimeConfigSetting}
 * @phpstan-type RuntimeSapiConfiguration array{cli: RuntimeConfigSettings, fpm: RuntimeConfigSettings, apache2: RuntimeConfigSettings}
 * @phpstan-type ProcessIdentity array{pid: int, parent_pid: int, command: string, start_ticks: int}
 * @phpstan-type RuntimeConfiguration array{'session.upload_progress.enabled': RuntimeConfigSetting, 'session.serialize_handler': RuntimeConfigSetting, 'session.save_handler': RuntimeConfigSetting, 'session.save_path': RuntimeConfigSetting, memory_limit: RuntimeConfigSetting, post_max_size: RuntimeConfigSetting, upload_max_filesize: RuntimeConfigSetting, fatal_error_backtraces: RuntimeConfigSetting, configured_extensions: list<array{name: string, file: string}>|null}
 * @phpstan-type RuntimeCoverage array{check_id: string, status: 'attempted'|'blocked', evidence_ids: list<string>, gap: string|null}
 * @phpstan-type RuntimeConfigurationCollection array{configuration: RuntimeConfiguration, by_sapi: RuntimeSapiConfiguration}
 * @phpstan-type RuntimeInventory array{schema_version: '1.0', asset_id: string, observed_at: string, distribution: string|null, distribution_version: string|null, distribution_codename: string|null, container: bool|null, runtimes: list<RuntimeCli>, fpm_executables: list<array{id: string, binary_path: string, version: string|null}>, packages: list<RuntimePackage>, package_manager: string|null, package_inventory_state: string, workers: list<RuntimeWorker>, configuration: RuntimeConfiguration, configuration_by_sapi: RuntimeSapiConfiguration, fpm_pools: list<RuntimeFpmPool>, sources: list<RuntimeSource>, facts: list<RuntimeFact>, coverage: list<RuntimeCoverage>}
 */
final class RuntimeInventoryCollector
{
    /** The sandbox tools exist, but establishing the sandbox failed (a clean non-zero self-test exit). */
    public const COMMAND_ISOLATION_GAP = 'Commands were not run because the command sandbox (setpriv and unshare with a new user and network namespace) could not be established: its self-test exited non-zero, most often because user namespaces were refused, for example by a container seccomp profile or a host policy that restricts unprivileged user namespaces. Run the audit as root on the host, or in a container started with --network none and --security-opt no-new-privileges.';

    /** setpriv or unshare is not installed (or not executable), so no sandbox was attempted. */
    public const COMMAND_ISOLATION_TOOLS_MISSING_GAP = 'Commands were not run because setpriv (/usr/bin or /bin) or /usr/bin/unshare is missing or not executable, so the command sandbox (a new user and network namespace) could not be built. Debian and Ubuntu: apt install util-linux. RHEL: dnf install util-linux. Alpine: apk add busybox, or /bin/busybox --install -s when only its links are missing. Then run the audit as root on the host, or run it in a container started with --network none and --security-opt no-new-privileges.';

    /** The scan stopped at MAX_PROCESSES processes or MAX_WORKERS PHP-FPM and Apache processes. */
    public const WORKER_LIMIT_GAP = 'The process or worker scan reached its configured limit; some workers may be omitted.';

    /**
     * The collector could read its own /proc links but not those of a PHP-FPM worker whose version
     * stayed unresolved: after FPM drops privileges the kernel denies them to an unprivileged reader.
     */
    public const FPM_WORKER_ACCESS_DENIED_GAP = 'A PHP-FPM worker\'s /proc exe, ns/mnt or root links were denied after FPM dropped privileges, so its version stays unknown. FPM on the host: audit there as root. FPM in a container: audit a disposable copy run with --network none, --security-opt no-new-privileges and --cap-add SYS_PTRACE, never the live one.';

    private const MAX_FILE_BYTES = 1_048_576;
    private const MAX_CONFIG_FILE_BYTES = 262_144;
    private const APK_DATABASE = '/lib/apk/db/installed';
    private const MAX_APK_DATABASE_BYTES = 8_388_608;
    private const MAX_CONFIG_FILES = 64;
    private const MAX_CONFIGURED_EXTENSIONS = 512;
    private const MAX_CONFIG_TREE_ENTRIES = 2048;
    private const MAX_FPM_POOL_SECTIONS = 32;
    /** An ini line that can move the sessions without being read here. */
    private const UNREAD_SESSION_STORE = '/\A\s*+(?!;)(?:\[\s*(?:PATH|HOST)\s*=|.*session\.save_(?:handler|path))/i';
    /** A line that gives PHP another temporary folder than /tmp. */
    private const MOVED_TEMPORARY_FOLDER = '/^\s*+(?!;)(?![^=\n]*=\h*"?\/tmp"?\s*$).*(?:env\[TMPDIR\]|sys_temp_dir)/mi';
    public const MAX_PROCESSES = 4096;
    public const MAX_WORKERS = 16;
    private const MAX_RUNTIME_DIRECTORY_ENTRIES = 2048;
    private const MAX_RUNTIME_COMMANDS = 128;
    private const MAX_PATH_ENTRIES = 64;
    private const MAX_PATH_BYTES = 8192;
    /** PHP loads such a file instead of a php.ini in the same folder, for this one SAPI. */
    private const SAPI_CONFIGURATION_FILES = [
        'php-cli.ini' => 'cli',
        'php-fpm-fcgi.ini' => 'fpm',
        'php-apache2handler.ini' => 'apache2',
    ];

    private const CONFIG_KEYS = [
        'session.upload_progress.enabled',
        'session.serialize_handler',
        'session.save_handler',
        'session.save_path',
        'memory_limit',
        'post_max_size',
        'upload_max_filesize',
        'fatal_error_backtraces',
    ];

    /** Per-run key: redacted session stores stay comparable within one report only. */
    private readonly string $storeIdentityKey;
    /** @var list<RuntimeSource> */
    private array $sources = [];
    /** @var list<RuntimeFact> */
    private array $facts = [];
    /** @var array<string, string> */
    private array $sourceByLocator = [];
    /** @var array<string, ProcessResult> */
    private array $processResults = [];
    /** @var list<ProcessCommandSpec> */
    private array $phpCommands = [];
    private string $rootRealPath;
    private string $observedAt;
    private string $workerDiscoveryState = 'unknown';
    private bool $workerDiscoveryTruncated = false;
    private bool $fpmWorkerLinksDenied = false;
    private bool $workerDiscoveryIncomplete = false;
    private bool $runtimeDiscoveryTruncated = false;
    private bool $runtimeDiscoveryIncomplete = false;
    /** @var list<string> fact keys of commands the runner withheld because the sandbox was unavailable */
    private array $isolationUnavailableFactKeys = [];
    private bool $isolationToolsMissing = false;
    /** @var array<string, array{version: string, sha256: string}> read from the file, by the id of a command that was withheld */
    private array $fileVersions = [];
    private bool $cliProbeIncomplete = false;
    private bool $fpmProbeIncomplete = false;
    private int $pathDirectoriesInspected = 0;
    private int $pathCandidateCount = 0;
    private bool $packageInventoryTruncated = false;
    private bool $packageInventoryIncomplete = false;
    private bool $packageIdentityAmbiguous = false;
    private bool $configurationDiscoveryIncomplete = false;
    private int $configurationFilesFound = 0;
    /** @var list<string> */
    private array $fpmConfigurationSymlinkRoots = [];
    /** @var array<string, true> configuration roots with a php-fpm-fcgi.ini, usable or not */
    private array $fpmFileRoots = [];
    /** @var array<string, string> name of each FPM pool as the host spells it, by its context in the report */
    private array $fpmPoolContexts = [];
    /** @var list<RuntimeFpmPool> */
    private array $fpmPools = [];
    /** Something that can hold an FPM pool, or a setting that a pool uses, was found but not read. */
    private bool $fpmPoolsIncomplete = false;
    /** @var array<string, array<string, true>> contexts with another temporary folder, by configuration root */
    private array $movedTemporaryFolders = [];

    public function __construct(
        private readonly ProcessRunner $processRunner,
        private readonly string $root = '/',
        ?string $observedAt = null,
        private readonly ?string $pathValue = null,
    ) {
        $rootRealPath = realpath($root);
        if ($rootRealPath === false || !is_dir($rootRealPath)) {
            throw new RuntimeException('Inventory root must be an existing directory.');
        }
        $this->rootRealPath = rtrim($rootRealPath, DIRECTORY_SEPARATOR) ?: DIRECTORY_SEPARATOR;
        $this->storeIdentityKey = random_bytes(32);
        $this->observedAt = $observedAt ?? (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s\Z');
    }

    /** @return RuntimeInventory */
    public function collect(): array
    {
        $this->facts = [];
        $this->sources = [];
        $this->sourceByLocator = [];
        $this->processResults = [];
        $this->phpCommands = [];
        $this->workerDiscoveryState = 'unknown';
        $this->workerDiscoveryTruncated = false;
        $this->fpmWorkerLinksDenied = false;
        $this->workerDiscoveryIncomplete = false;
        $this->runtimeDiscoveryTruncated = false;
        $this->runtimeDiscoveryIncomplete = false;
        $this->isolationUnavailableFactKeys = [];
        $this->isolationToolsMissing = false;
        $this->fileVersions = [];
        $this->cliProbeIncomplete = false;
        $this->fpmProbeIncomplete = false;
        $this->pathDirectoriesInspected = 0;
        $this->pathCandidateCount = 0;
        $this->packageInventoryTruncated = false;
        $this->packageInventoryIncomplete = false;
        $this->packageIdentityAmbiguous = false;
        $this->configurationDiscoveryIncomplete = false;
        $this->configurationFilesFound = 0;
        $this->fpmConfigurationSymlinkRoots = [];
        $this->fpmFileRoots = [];
        $this->fpmPoolContexts = [];
        $this->fpmPools = [];
        $this->fpmPoolsIncomplete = false;
        $this->movedTemporaryFolders = [];

        $osRelease = $this->readFile('/etc/os-release', 65_536);
        $osSource = $this->addSource('file', '/etc/os-release', $osRelease);
        $os = $this->parseOsRelease($osRelease);
        foreach ([
            'ID' => 'os.id',
            'VERSION_ID' => 'os.version_id',
            'VERSION_CODENAME' => 'os.version_codename',
            'PRETTY_NAME' => 'os.pretty_name',
            'ID_LIKE' => 'os.id_like',
        ] as $key => $factKey) {
            $this->addFact($factKey, $os[$key] ?? null, $osSource);
        }

        $container = $this->containerEvidence();
        $containerSource = $this->addSource('other', '/.dockerenv, /run/.containerenv, /proc/1/cgroup', $container['evidence']);
        $this->addFact('container.detected', $container['detected'], $containerSource);

        $this->collectCommands();
        $runtimes = $this->collectCliRuntimes();
        $fpmExecutables = $this->collectFpmExecutables();
        $packageState = $this->collectPackages();
        $runtimes = $this->recordCliProvenance($runtimes, $packageState['manager'], $packageState['packages'], $os['ID'] ?? null);
        $workers = $this->collectWorkers($packageState['manager'], $packageState['packages'], $os['ID'] ?? null);
        $configurationState = $this->collectConfiguration();
        $configuration = $configurationState['configuration'];
        $this->recordRuntimeDiscoveryFacts();
        $coverage = $this->buildCoverage($runtimes, $packageState, $workers, $configuration);

        // Everything above compares the text of the host as it is; only the report needs UTF-8.
        return HostText::printable([
            'schema_version' => '1.0',
            'asset_id' => 'local-host',
            'observed_at' => $this->observedAt,
            'distribution' => $os['ID'] ?? null,
            'distribution_version' => $os['VERSION_ID'] ?? null,
            'distribution_codename' => $os['VERSION_CODENAME'] ?? null,
            'container' => $container['detected'],
            'runtimes' => $runtimes,
            'fpm_executables' => $fpmExecutables,
            'packages' => $packageState['packages'],
            'package_manager' => $packageState['manager'],
            'package_inventory_state' => $packageState['state'],
            'workers' => $workers,
            'configuration' => $configuration,
            'configuration_by_sapi' => $configurationState['by_sapi'],
            // Empty when a file or a value that can change a pool was found but not read: then no pool
            // is known well enough to be judged without the others.
            'fpm_pools' => $this->fpmPoolsIncomplete ? [] : $this->fpmPools,
            'sources' => $this->sources,
            'facts' => $this->facts,
            'coverage' => $coverage,
        ]);
    }

    /** @return array<string, string> */
    private function parseOsRelease(?string $content): array
    {
        if ($content === null) {
            return [];
        }
        $values = [];
        $conflicts = [];
        foreach (preg_split('/\r?\n/', $content) ?: [] as $line) {
            if (preg_match('/\A([A-Z][A-Z0-9_]*)=(.*)\z/', trim($line), $matches) !== 1) {
                continue;
            }
            $value = trim($matches[2]);
            if (strlen($value) >= 2 && (($value[0] === '"' && str_ends_with($value, '"')) || ($value[0] === "'" && str_ends_with($value, "'")))) {
                $value = substr($value, 1, -1);
            }
            $key = $matches[1];
            if (strlen($value) > 256 || preg_match('/[\x00-\x1F\x7F]/', $value) === 1 || isset($conflicts[$key])) {
                continue;
            }
            if (isset($values[$key]) && $values[$key] !== $value) {
                unset($values[$key]);
                $conflicts[$key] = true;
                continue;
            }
            $values[$key] = $value;
        }

        return $values;
    }

    /** @return array{detected: bool|null, evidence: string} */
    private function containerEvidence(): array
    {
        $signals = [];
        foreach (['/.dockerenv', '/run/.containerenv'] as $marker) {
            if ($this->isFile($marker)) {
                $signals[] = $marker;
            }
        }
        $cgroup = $this->readFile('/proc/1/cgroup', 65_536);
        if ($cgroup !== null && preg_match('/(?:docker|kubepods|containerd|libpod|podman|lxc)/i', $cgroup) === 1) {
            $signals[] = '/proc/1/cgroup:container-token';
        }

        return ['detected' => $signals === [] ? null : true, 'evidence' => implode(',', $signals)];
    }

    private function collectCommands(): void
    {
        $commands = ProcessCommand::cases();
        $knownPaths = [];
        foreach ($commands as $command) {
            if ($command->isPhpCli() || $command->isFpm()) {
                $knownPaths[$command->executablePath()] = true;
                $this->phpCommands[] = $command;
            }
        }
        $pathDirectories = $this->pathDirectories();
        $this->pathDirectoriesInspected = count($pathDirectories);
        foreach ($this->discoverPhpCommands(array_keys($knownPaths), $pathDirectories) as $command) {
            $commands[] = $command;
            $this->phpCommands[] = $command;
        }

        $probedRuntimePaths = [];
        foreach ($commands as $command) {
            $path = $command->executablePath();
            if (!$this->isFile($path)) {
                continue;
            }
            $isRuntimeProbe = $command->isPhpCli() || $command->isFpm();
            $pathInRoot = $this->path($path);
            $realPath = realpath($pathInRoot);
            if ($realPath === false) {
                if ($isRuntimeProbe) {
                    $this->runtimeDiscoveryIncomplete = true;
                }
                continue;
            }
            if (is_link($pathInRoot)) {
                $kind = $command->isFpm() ? 'fpm' : 'cli';
                if (!$isRuntimeProbe || !$this->isSafeRuntimeSymlink($path, $kind)) {
                    if ($isRuntimeProbe) {
                        $this->runtimeDiscoveryIncomplete = true;
                    }
                    continue;
                }
                if ($this->hasRegularRuntimeCommandForRealPath($commands, $realPath)) {
                    continue;
                }
            }
            if ($isRuntimeProbe && isset($probedRuntimePaths[$realPath])) {
                continue;
            }
            $result = $this->processRunner->run($command);
            $rawExitCode = $result->exitCode;
            if ($command instanceof ProcessCommand && $command->isEmptyPackageMatch($result)) {
                // A complete (empty) inventory, not a failed query.
                $result = new ProcessResult(0, '');
            }
            $errorCategory = $this->commandErrorCategory($result);
            if ($isRuntimeProbe) {
                $probedRuntimePaths[$realPath] = true;
                // Only a command that was withheld is replaced by its file: one that ran and failed is a contradiction.
                $fileVersion = $errorCategory === 'network_isolation_unavailable'
                    ? PhpBinaryVersion::read($realPath, $command->isFpm() ? 'fpm' : 'cli')
                    : null;
                if ($fileVersion !== null && self::safePhpVersion($fileVersion['version']) !== null) {
                    $this->fileVersions[$command->id()] = $fileVersion;
                } elseif (!$result->succeeded()) {
                    $this->runtimeDiscoveryIncomplete = true;
                }
            }
            $this->processResults[$command->id()] = $result;
            $source = $this->addSource(
                $command instanceof ProcessCommand && in_array($command, [ProcessCommand::DpkgPackages, ProcessCommand::RpmPackages, ProcessCommand::ApkPackages], true)
                    ? 'package_database'
                    : 'runtime_report',
                'argv:' . $command->id(),
                $result->stdout,
            );
            if ($command instanceof DiscoveredPhpCommand) {
                $this->addFact('command.' . $command->id() . '.path', $path, $source);
            }
            $this->addFact('command.' . $command->id() . '.result', [
                'succeeded' => $result->succeeded(),
                'exit_code' => $rawExitCode,
                'timed_out' => $result->timedOut,
                'truncated' => $result->truncated,
                'error_category' => $errorCategory,
            ], $source);
            if ($errorCategory === 'network_isolation_unavailable') {
                $this->isolationUnavailableFactKeys[] = 'command.' . $command->id() . '.result';
                if ($result->error === SystemProcessRunner::ERROR_SANDBOX_TOOLS_MISSING) {
                    $this->isolationToolsMissing = true;
                }
            }
        }
    }

    private function recordRuntimeDiscoveryFacts(): void
    {
        $discoverySource = $this->addSource('other', 'runtime-command-discovery', json_encode([
            'truncated' => $this->runtimeDiscoveryTruncated,
            'incomplete' => $this->runtimeDiscoveryIncomplete,
            'cli_probe_incomplete' => $this->cliProbeIncomplete,
            'fpm_probe_incomplete' => $this->fpmProbeIncomplete,
            'candidate_count' => count($this->phpCommands),
            'path_directories_inspected' => $this->pathDirectoriesInspected,
        ], JSON_THROW_ON_ERROR));
        $this->addFact('runtime.discovery.truncated', $this->runtimeDiscoveryTruncated, $discoverySource);
        $this->addFact('runtime.discovery.incomplete', $this->runtimeDiscoveryIncomplete, $discoverySource);
        $this->addFact('runtime.discovery.cli_probe_incomplete', $this->cliProbeIncomplete, $discoverySource);
        $this->addFact('runtime.discovery.fpm_probe_incomplete', $this->fpmProbeIncomplete, $discoverySource);
        $this->addFact('runtime.discovery.path_directories_inspected', $this->pathDirectoriesInspected, $discoverySource);
        $this->addFact('runtime.discovery.path_candidate_count', $this->pathCandidateCount, $discoverySource);
    }

    /**
     * Find versioned CLI/FPM names in a finite set of system directories. Remi's
     * side-by-side layout is handled by inspecting only known versioned roots.
     *
     * @param list<string> $knownPaths
     * @param list<string> $pathDirectories
     * @return list<DiscoveredPhpCommand>
     */
    private function discoverPhpCommands(array $knownPaths, array $pathDirectories): array
    {
        $known = array_fill_keys($knownPaths, true);
        $found = [];
        $visited = 0;
        foreach (['/usr/bin', '/usr/local/bin', '/usr/sbin', '/usr/local/sbin'] as $directory) {
            $this->scanRuntimeDirectory($directory, $directory, $known, $found, $visited);
        }
        foreach ($pathDirectories as $directory) {
            if ($this->isSupportedRuntimeDirectory($directory) || $this->isKnownSystemPathAlias($directory)) {
                continue;
            }
            $this->scanRuntimeDirectory($directory, $directory, $known, $found, $visited, $pathDirectories, false);
        }

        $remiRoot = $this->path('/opt/remi');
        if (is_link($remiRoot)) {
            $this->runtimeDiscoveryIncomplete = true;
        } elseif (is_dir($remiRoot)) {
            try {
                foreach (new \DirectoryIterator($remiRoot) as $entry) {
                    if ($entry->isDot()) {
                        continue;
                    }
                    if (++$visited > self::MAX_RUNTIME_DIRECTORY_ENTRIES) {
                        $this->runtimeDiscoveryTruncated = true;
                        break;
                    }
                    if ($entry->isLink()) {
                        if (preg_match('/\Aphp[0-9]{2,3}\z/', $entry->getFilename()) === 1) {
                            $this->runtimeDiscoveryIncomplete = true;
                        }
                        continue;
                    }
                    if (!$entry->isDir() || preg_match('/\Aphp[0-9]{2,3}\z/', $entry->getFilename()) !== 1) {
                        continue;
                    }
                    $prefix = '/opt/remi/' . $entry->getFilename() . '/root/usr';
                    $this->scanRuntimeDirectory($prefix . '/bin', $prefix . '/bin', $known, $found, $visited);
                    $this->scanRuntimeDirectory($prefix . '/sbin', $prefix . '/sbin', $known, $found, $visited);
                    if (count($found) >= self::MAX_RUNTIME_COMMANDS) {
                        $this->runtimeDiscoveryTruncated = true;
                        break;
                    }
                }
            } catch (\Throwable) {
                $this->runtimeDiscoveryIncomplete = true;
            }
        }

        return array_values($found);
    }

    /** @return list<string> */
    private function pathDirectories(): array
    {
        $value = $this->pathValue ?? getenv('PATH');
        if (!is_string($value) || $value === '') {
            $this->runtimeDiscoveryIncomplete = true;
            return [];
        }
        if (strlen($value) > self::MAX_PATH_BYTES) {
            $this->runtimeDiscoveryTruncated = true;
            $this->runtimeDiscoveryIncomplete = true;
            $value = substr($value, 0, self::MAX_PATH_BYTES);
        }

        $entries = explode(PATH_SEPARATOR, $value);
        if (count($entries) > self::MAX_PATH_ENTRIES) {
            $this->runtimeDiscoveryTruncated = true;
            $this->runtimeDiscoveryIncomplete = true;
            $entries = array_slice($entries, 0, self::MAX_PATH_ENTRIES);
        }

        $directories = [];
        foreach ($entries as $entry) {
            if ($entry === '' || strlen($entry) > 512 || !str_starts_with($entry, '/')
                || preg_match('/[\x00-\x1F\x7F]/', $entry) === 1) {
                $this->runtimeDiscoveryIncomplete = true;
                continue;
            }
            $segments = explode('/', trim($entry, '/'));
            if (in_array('.', $segments, true) || in_array('..', $segments, true)) {
                $this->runtimeDiscoveryIncomplete = true;
                continue;
            }
            $directory = rtrim($entry, '/') ?: '/';
            if (isset($directories[$directory])) {
                continue;
            }
            $directories[$directory] = true;
        }

        return array_keys($directories);
    }

    /**
     * @param array<string, true> $known
     * @param array<string, DiscoveredPhpCommand> $found
     * @param list<string> $pathDirectories
     */
    private function scanRuntimeDirectory(
        string $absoluteDirectory,
        string $commandDirectory,
        array $known,
        array &$found,
        int &$visited,
        array $pathDirectories = [],
        bool $probeCommands = true,
    ): void {
        $directory = $this->path($absoluteDirectory);
        if (is_link($directory)) {
            $this->runtimeDiscoveryIncomplete = true;
            return;
        }
        if (!is_dir($directory)) {
            return;
        }
        $realDirectory = realpath($directory);
        if ($realDirectory === false || !$this->withinRoot($realDirectory) || !is_dir($realDirectory)) {
            $this->runtimeDiscoveryIncomplete = true;
            return;
        }
        try {
            foreach (new \DirectoryIterator($realDirectory) as $entry) {
                if ($entry->isDot()) {
                    continue;
                }
                if (++$visited > self::MAX_RUNTIME_DIRECTORY_ENTRIES) {
                    $this->runtimeDiscoveryTruncated = true;
                    return;
                }
                $name = $entry->getFilename();
                $kind = preg_match('/\Aphp(?:[0-9]+(?:\.[0-9]+){0,2})?\z/', $name) === 1
                    ? 'cli'
                    : (preg_match('/\Aphp-fpm(?:[0-9]+(?:\.[0-9]+){0,2})?\z/', $name) === 1 ? 'fpm' : null);
                if ($kind === null) {
                    if (self::isMalformedPhpRuntimeName($name)) {
                        $this->runtimeDiscoveryIncomplete = true;
                    }
                    continue;
                }
                $path = $commandDirectory . '/' . $name;
                if ($entry->isLink()) {
                    if (!isset($known[$path]) || !$this->isSafeRuntimeSymlink($path, $kind)) {
                        $this->runtimeDiscoveryIncomplete = true;
                    }
                    continue;
                }
                if (!$entry->isFile() || isset($known[$path]) || isset($found[$path])) {
                    continue;
                }
                if (!$probeCommands) {
                    $this->recordUnprobedPathCandidate($path, $kind);
                    continue;
                }
                if (count($found) >= self::MAX_RUNTIME_COMMANDS) {
                    $this->runtimeDiscoveryTruncated = true;
                    return;
                }
                try {
                    $found[$path] = DiscoveredPhpCommand::fromPath($path, $kind);
                } catch (\InvalidArgumentException) {
                    $this->runtimeDiscoveryIncomplete = true;
                }
            }
        } catch (\Throwable) {
            $this->runtimeDiscoveryIncomplete = true;
        }
    }

    /** @param list<ProcessCommandSpec> $commands */
    private function hasRegularRuntimeCommandForRealPath(array $commands, string $realPath): bool
    {
        foreach ($commands as $command) {
            if (!$command->isPhpCli() && !$command->isFpm()) {
                continue;
            }
            $candidatePath = $this->path($command->executablePath());
            if (is_link($candidatePath) || realpath($candidatePath) !== $realPath) {
                continue;
            }

            return true;
        }

        return false;
    }

    private function isSafeRuntimeSymlink(string $path, string $kind): bool
    {
        $realPath = realpath($this->path($path));
        if ($realPath === false || !$this->withinRoot($realPath) || !is_file($realPath)) {
            return false;
        }
        $relativePath = $this->rootRealPath === DIRECTORY_SEPARATOR
            ? $realPath
            : substr($realPath, strlen($this->rootRealPath));
        $basenamePattern = $kind === 'fpm'
            ? '/\Aphp-fpm(?:[0-9]+(?:\.[0-9]+){0,2})?(?:-[A-Za-z0-9._+-]{1,64})?\z/'
            : '/\Aphp(?:[0-9]+(?:\.[0-9]+){0,2})?(?:-[A-Za-z0-9._+-]{1,64})?\z/';

        return $this->isSupportedRuntimeDirectory(dirname($relativePath))
            && preg_match($basenamePattern, basename($relativePath)) === 1;
    }

    private function isSupportedRuntimeDirectory(string $directory): bool
    {
        return preg_match('~\A/(?:usr/bin|usr/local/bin|usr/sbin|usr/local/sbin|opt/remi/php[0-9]{2,3}/root/usr/(?:bin|sbin))\z~', $directory) === 1;
    }

    private function isKnownSystemPathAlias(string $directory): bool
    {
        $expectedTarget = match ($directory) {
            '/bin' => '/usr/bin',
            '/sbin' => '/usr/sbin',
            default => null,
        };
        if ($expectedTarget === null) {
            return false;
        }

        $path = $this->path($directory);
        if (!is_link($path)) {
            return false;
        }
        $realPath = realpath($path);
        if ($realPath === false || !$this->withinRoot($realPath) || !is_dir($realPath)) {
            return false;
        }
        $relativePath = $this->rootRealPath === DIRECTORY_SEPARATOR
            ? $realPath
            : substr($realPath, strlen($this->rootRealPath));
        $canonicalPath = '/' . ltrim(str_replace(DIRECTORY_SEPARATOR, '/', $relativePath), '/');

        return $canonicalPath === $expectedTarget;
    }

    private static function isMalformedPhpRuntimeName(string $name): bool
    {
        return preg_match('/\A(?:php[0-9.]+|php-fpm[0-9.]+)/', $name) === 1;
    }

    private function recordUnprobedPathCandidate(string $path, string $kind): void
    {
        $this->runtimeDiscoveryIncomplete = true;
        ++$this->pathCandidateCount;
        $source = $this->addSource('other', 'path-candidate:' . $path, $path);
        $basename = basename($path);
        $versionHint = null;
        $pattern = $kind === 'cli' ? '/\Aphp([0-9]+\.[0-9]+)\z/' : '/\Aphp-fpm([0-9]+\.[0-9]+)\z/';
        if (preg_match($pattern, $basename, $matches) === 1) {
            $versionHint = $matches[1];
        }
        $this->addFact('runtime.discovery.path_candidate.' . $this->pathCandidateCount, [
            'path' => $path,
            'kind' => $kind,
            'version_hint' => $versionHint,
            'executable' => is_executable($this->path($path)),
            'execution' => 'not_attempted_untrusted_path',
        ], $source);
    }

    private function commandErrorCategory(ProcessResult $result): ?string
    {
        // Match only fixed runner messages; arbitrary error and stderr text stays private.
        return match (true) {
            $result->succeeded() => null,
            $result->error === SystemProcessRunner::ERROR_SANDBOX_REFUSED,
            $result->error === SystemProcessRunner::ERROR_SANDBOX_TOOLS_MISSING => 'network_isolation_unavailable',
            $result->error === 'network isolation or isolated command failed; facts are unavailable' => 'network_isolation_or_query_failed',
            $result->timedOut => 'timed_out',
            $result->truncated => 'output_truncated',
            $result->error !== null || $result->exitCode === null => 'execution_unavailable',
            default => 'query_failed',
        };
    }

    /** @return list<RuntimeCli> */
    private function collectCliRuntimes(): array
    {
        $runtimes = [];
        foreach ($this->phpCommands as $command) {
            if (!$command->isPhpCli()) {
                continue;
            }
            $result = $this->processResults[$command->id()] ?? null;
            if (isset($this->fileVersions[$command->id()])) {
                $this->addCliRuntime($runtimes, $command, $this->fileVersions[$command->id()]['version'], 'cli', null);
                continue;
            }
            if ($result === null || !$result->succeeded()) {
                continue;
            }
            try {
                DuplicateJsonKeyGuard::assertNoDuplicates($result->stdout);
                $data = json_decode($result->stdout, true, 8, JSON_THROW_ON_ERROR);
            } catch (\Throwable) {
                $this->runtimeDiscoveryIncomplete = true;
                $this->cliProbeIncomplete = true;
                continue;
            }
            if (!is_array($data) || !is_string($data['version'] ?? null) || !is_string($data['sapi'] ?? null)) {
                $this->runtimeDiscoveryIncomplete = true;
                $this->cliProbeIncomplete = true;
                continue;
            }
            $version = self::safePhpVersion($data['version']);
            $sapi = self::safeToken($data['sapi'], 32);
            if ($version === null || $sapi === null || $sapi !== 'cli') {
                $this->runtimeDiscoveryIncomplete = true;
                $this->cliProbeIncomplete = true;
                continue;
            }
            $extensions = $this->safeExtensions($data['extensions'] ?? null);
            if ($extensions === null) {
                $this->runtimeDiscoveryIncomplete = true;
                $this->cliProbeIncomplete = true;
            }
            $this->addCliRuntime($runtimes, $command, $version, $sapi, $extensions);
        }

        return $runtimes;
    }

    /**
     * @param list<RuntimeCli> $runtimes
     * @param 'cli' $sapi
     * @param list<string>|null $extensions
     */
    private function addCliRuntime(array &$runtimes, ProcessCommandSpec $command, string $version, string $sapi, ?array $extensions): void
    {
        $sourceId = $this->versionSourceId($command);
        $runtime = [
            'id' => 'cli-' . substr(hash('sha256', $command->executablePath()), 0, 20),
            'kind' => 'cli',
            'binary_path' => $command->executablePath(),
            'version' => $version,
            'sapi' => $sapi,
            'extensions' => $extensions,
        ];
        $runtimes[] = $runtime;
        $prefix = 'runtime.cli.' . count($runtimes);
        $this->addFact($prefix . '.version', $version, $sourceId);
        $this->addFact($prefix . '.id', $runtime['id'], $sourceId);
        $this->addFact($prefix . '.sapi', $sapi, $sourceId);
        $this->addFact($prefix . '.binary_path', $command->executablePath(), $sourceId);
        $this->addFact($prefix . '.extensions', $extensions, $sourceId);
        $this->recordVersionReadFromFile($prefix, $command, $sourceId);
    }

    /** The output of the command, or the file when the command was withheld and the file was read instead. */
    private function versionSourceId(ProcessCommandSpec $command): string
    {
        $fileVersion = $this->fileVersions[$command->id()] ?? null;

        return $fileVersion === null
            ? $this->sourceIdFor('argv:' . $command->id())
            : $this->addSource('file', 'file:' . $command->executablePath(), null, 'sha256:' . $fileVersion['sha256']);
    }

    private function recordVersionReadFromFile(string $prefix, ProcessCommandSpec $command, string $sourceId): void
    {
        if (isset($this->fileVersions[$command->id()])) {
            $this->addFact($prefix . '.version_origin', 'read_from_file', $sourceId);
        }
    }

    /**
     * Binds each CLI binary to its dpkg package when the local package database proves it, so a
     * sourced vendor rule can decide the CLI's verdict the way it does for a proven FPM worker.
     *
     * @param list<RuntimeCli> $runtimes
     * @param list<RuntimePackage> $packages
     * @return list<RuntimeCli>
     */
    private function recordCliProvenance(array $runtimes, ?string $manager, array $packages, ?string $distribution): array
    {
        $integrity = new RuntimePackageProvenance($this->rootRealPath);
        foreach ($runtimes as $index => $runtime) {
            $result = $integrity->checkCliBinary($distribution, $manager, $packages, $runtime['binary_path']);
            $provenance = $result['provenance'];
            foreach ($result['sources'] as $integritySource) {
                $provenance['evidence_source_ids'][] = $this->addSource('file', $integritySource['locator'], $integritySource['content']);
            }
            $runtimes[$index]['package_provenance'] = $provenance;
            $source = $this->addSource('other', 'runtime.cli.' . ($index + 1) . ':package-provenance', json_encode(HostText::printable($provenance), JSON_THROW_ON_ERROR));
            $this->addFact('runtime.cli.' . ($index + 1) . '.package_provenance', $provenance, $source);
        }

        return $runtimes;
    }

    /** @return list<RuntimeFpmExecutable> */
    private function collectFpmExecutables(): array
    {
        $executables = [];
        foreach ($this->phpCommands as $command) {
            if (!$command->isFpm() || !isset($this->processResults[$command->id()])) {
                continue;
            }
            $executableId = 'fpm-executable-' . substr(hash('sha256', $command->executablePath()), 0, 20);
            $version = $this->fpmVersionForPath($command->executablePath());
            $prefix = 'runtime.fpm_executable.' . (count($executables) + 1);
            $sourceId = $this->versionSourceId($command);
            $executable = [
                'id' => $executableId,
                'binary_path' => $command->executablePath(),
                'version' => $version,
            ];
            $executables[] = $executable;
            $this->addFact($prefix . '.id', $executableId, $sourceId);
            $this->addFact($prefix . '.binary_path', $executable['binary_path'], $sourceId);
            $this->addFact($prefix . '.version', $version, $sourceId);
            $this->recordVersionReadFromFile($prefix, $command, $sourceId);
        }

        return $executables;
    }

    /** @return array{manager: string|null, state: string, packages: list<RuntimePackage>} */
    private function collectPackages(): array
    {
        $manager = null;
        $command = null;
        if ($this->isFile('/var/lib/dpkg/status')) {
            $manager = 'dpkg';
            $command = ProcessCommand::DpkgPackages;
        } elseif ($this->isFile('/usr/lib/sysimage/rpm/rpmdb.sqlite')
            || $this->isFile('/var/lib/rpm/rpmdb.sqlite')
            || $this->isFile('/var/lib/rpm/Packages')) {
            $manager = 'rpm';
            $command = ProcessCommand::RpmPackages;
        } elseif ($this->isFile(self::APK_DATABASE)) {
            $manager = 'apk';
            $command = ProcessCommand::ApkPackages;
        }

        if ($manager === null) {
            $source = $this->addSource('package_database', 'package-database:unknown', null);
            $this->addFact('packages.manager', null, $source);
            $this->addFact('packages.state', 'unknown', $source);
            return ['manager' => null, 'state' => 'unknown', 'packages' => []];
        }

        $result = $this->processResults[$command->id()] ?? null;
        $source = null;
        $database = null;
        if ($manager === 'apk' && $result !== null && $this->commandErrorCategory($result) === 'network_isolation_unavailable') {
            // "apk info -v" only prints this file, so where it must not run, the file gives the same list.
            $database = $this->readFile(self::APK_DATABASE, self::MAX_APK_DATABASE_BYTES);
            $listing = $database === null ? null : ApkInstalledDatabase::packageListing($database);
            if ($listing !== null) {
                $result = new ProcessResult(0, $listing);
                $source = $this->addSource('package_database', 'file:' . self::APK_DATABASE, $database);
            } else {
                $fileSource = $this->addSource('package_database', 'file:' . self::APK_DATABASE, null);
                $this->addFact('packages.file_observation.state', 'unknown', $fileSource);
                $this->addFact('packages.file_observation.reason', 'The file is damaged, over 8 MiB or not readable.', $fileSource);
            }
        }
        if ($result === null || !$result->succeeded()) {
            // For dpkg and rpm, a failed/blocked command cannot prove a package is installed or loaded.
            // Retain independently bounded, local-file-only facts for diagnosis without
            // feeding them into worker provenance or changing the unknown verdict.
            if ($manager === 'dpkg') {
                try {
                    $observation = (new BoundedDpkgStatusReader($this->rootRealPath))->observe();
                    $fileSource = $this->addSource('package_database', 'file:/var/lib/dpkg/status', $observation['content']);
                    $this->addFact('packages.file_observation.state', 'observed', $fileSource);
                    $this->addFact('packages.file_observation.package_count', count($observation['packages']), $fileSource);
                    foreach ($observation['packages'] as $index => $package) {
                        $this->addFact('packages.file_observation.' . $index . '.name', $package['name'], $fileSource);
                        $this->addFact('packages.file_observation.' . $index . '.version', $package['version'], $fileSource);
                    }
                } catch (\RuntimeException $exception) {
                    $fileSource = $this->addSource('package_database', 'file:/var/lib/dpkg/status', null);
                    $this->addFact('packages.file_observation.state', 'unknown', $fileSource);
                    $this->addFact('packages.file_observation.reason', $exception->getMessage(), $fileSource);
                }
            }
            $source ??= $this->sourceIdFor('argv:' . $command->id());
            $this->addFact('packages.manager', $manager, $source);
            $this->addFact('packages.state', 'unknown', $source);
            return ['manager' => $manager, 'state' => 'unknown', 'packages' => []];
        }

        $packages = [];
        $packageIdentityCounts = [];
        $ambiguousIdentities = [];
        // Only line breaks are trimmed: a record's last field can be empty (dpkg prints an absent
        // package as "name\t\tunknown ok not-installed\t"), and its tab must survive.
        $packageOutput = rtrim($result->stdout, "\r\n");
        if (trim($packageOutput) === '') {
            $packageOutput = '';
        }
        $packageLines = $packageOutput === '' ? [] : preg_split('/\r?\n/', $packageOutput);
        // Every record whose name mentions PHP, before any parsing or name filter: zero means no
        // package of any naming scheme (ea-php82, php74-php-fpm, ...) can provide a PHP runtime.
        // One exception: a virtual package of apk, such as .phpexts-rundeps in images that build PHP
        // themselves, has no files and so provides nothing. Only the database says that it has none.
        $virtualLines = [];
        if ($manager === 'apk') {
            $database ??= $this->readFile(self::APK_DATABASE, self::MAX_APK_DATABASE_BYTES);
            $virtualLines = $database === null ? [] : array_fill_keys(ApkInstalledDatabase::virtualPackageLines($database), true);
        }
        $phpNamedRecordCount = 0;
        $virtualPhpNamedRecordCount = 0;
        foreach ($packageLines ?: [] as $line) {
            if (stripos((string) strtok($line, "\t"), 'php') !== false) {
                if (isset($virtualLines[trim($line)])) {
                    ++$virtualPhpNamedRecordCount;
                } else {
                    ++$phpNamedRecordCount;
                }
            }
        }
        foreach ($packageLines ?: [] as $line) {
            if ($manager === 'apk') {
                $parts = preg_split('/-(?=[0-9]+\.[0-9]+)/', trim($line), 2);
                if (!is_array($parts) || count($parts) !== 2) {
                    continue;
                }
            } else {
                $parts = explode("\t", $line);
                if (count($parts) < 2) {
                    $this->packageInventoryIncomplete = true;
                    continue;
                }
            }
            if ($manager === 'dpkg') {
                if (count($parts) !== 4 || !DpkgPackageStatus::hasValidFields($parts[2])) {
                    $this->packageInventoryIncomplete = true;
                    continue;
                }
                if (!DpkgPackageStatus::isInstalled($parts[2])) {
                    if (!DpkgPackageStatus::isAbsent($parts[2])) {
                        $this->packageInventoryIncomplete = true;
                    }
                    continue;
                }
                if (!DpkgPackageStatus::hasVerifiedIntegrityStatus($parts[2])) {
                    $this->packageInventoryIncomplete = true;
                }
            }
            if ($manager === 'rpm') {
                if (count($parts) !== 3) {
                    $this->packageInventoryIncomplete = true;
                    continue;
                }
            }
            $name = self::safeToken(trim($parts[0]), 128);
            $version = self::safeToken(trim($parts[1]), 256);
            if ($name === null || $version === null || !self::isPhpPackageName($name)) {
                continue;
            }
            $architecture = match ($manager) {
                'dpkg' => self::safePackageArchitecture(trim($parts[3]), true),
                'rpm' => self::safePackageArchitecture(trim($parts[2]), false),
                default => null,
            };
            if (in_array($manager, ['dpkg', 'rpm'], true) && $architecture === null) {
                $this->packageInventoryIncomplete = true;
                continue;
            }
            $packages[] = ['name' => $name, 'version' => $version, 'architecture' => $architecture];
            $identity = $name . "\0" . $version . "\0" . ($architecture ?? '');
            $packageIdentityCounts[$identity] = ($packageIdentityCounts[$identity] ?? 0) + 1;
        }
        if ($packageIdentityCounts !== []) {
            $ambiguousIdentities = array_fill_keys(array_keys(array_filter(
                $packageIdentityCounts,
                static fn(int $count): bool => $count > 1,
            )), true);
            if ($ambiguousIdentities !== []) {
                $this->packageIdentityAmbiguous = true;
                $this->packageInventoryIncomplete = true;
                $packages = array_values(array_filter(
                    $packages,
                    static fn(array $package): bool => !isset(
                        $ambiguousIdentities[$package['name'] . "\0" . $package['version'] . "\0" . ($package['architecture'] ?? '')],
                    ),
                ));
            }
        }
        $source ??= $this->sourceIdFor('argv:' . $command->id());
        $inventoryState = $this->packageInventoryIncomplete ? 'incomplete' : 'attempted';
        $this->addFact('packages.state', $inventoryState, $source);
        $this->addFact('packages.incomplete', $this->packageInventoryIncomplete, $source);
        $this->addFact('packages.identity_ambiguous', $this->packageIdentityAmbiguous, $source);
        $this->addFact('packages.identity_ambiguous_count', count($ambiguousIdentities), $source);
        $this->addFact('packages.manager', $manager, $source);
        $this->addFact('packages.inventory_count', count($packages), $source);
        $this->addFact('packages.php_named_record_count', $phpNamedRecordCount, $source);
        if ($virtualPhpNamedRecordCount > 0) {
            $databaseSource = $this->addSource('package_database', 'file:' . self::APK_DATABASE, $database);
            $this->addFact('packages.virtual_php_named_record_count', $virtualPhpNamedRecordCount, $databaseSource);
        }
        $this->packageInventoryTruncated = count($packages) > 256;
        $this->addFact('packages.truncated', $this->packageInventoryTruncated, $source);
        foreach (array_slice($packages, 0, 256) as $index => $package) {
            $this->addFact('package.' . $index . '.name', $package['name'], $source);
            $this->addFact('package.' . $index . '.version', $package['version'], $source);
            $this->addFact('package.' . $index . '.architecture', $package['architecture'], $source);
        }

        return ['manager' => $manager, 'state' => $inventoryState, 'packages' => array_slice($packages, 0, 256)];
    }

    /**
     * @param list<RuntimePackage> $packages
     * @return list<RuntimeWorker>
     */
    private function collectWorkers(?string $manager, array $packages, ?string $distribution): array
    {
        $procPath = $this->path('/proc');
        $realProcPath = realpath($procPath);
        if ($realProcPath === false || is_link($procPath) || !$this->withinRoot($realProcPath) || !is_dir($realProcPath)) {
            $source = $this->addSource('other', '/proc', null);
            $this->addFact('workers.state', 'unknown', $source);
            return [];
        }

        try {
            $entries = new \DirectoryIterator($realProcPath);
        } catch (\Throwable) {
            $source = $this->addSource('other', '/proc', null);
            $this->addFact('workers.state', 'unknown', $source);
            return [];
        }

        $workers = [];
        $integrity = new RuntimePackageProvenance($this->rootRealPath);
        $seen = 0;
        foreach ($entries as $procEntry) {
            $entry = $procEntry->getFilename();
            if (preg_match('/\A[0-9]{1,10}\z/', $entry) !== 1) {
                continue;
            }
            if (++$seen > self::MAX_PROCESSES) {
                $this->workerDiscoveryTruncated = true;
                $source = $this->addSource('other', '/proc:process-limit', (string) self::MAX_PROCESSES);
                $this->addFact('workers.truncated', true, $source);
                break;
            }
            $base = '/proc/' . $entry;
            $comm = $this->readFile($base . '/comm', 4096);
            if ($comm === null) {
                $this->workerDiscoveryIncomplete = true;
                continue;
            }
            $name = trim($comm);
            $kind = str_starts_with($name, 'php-fpm') ? 'fpm' : (in_array($name, ['apache2', 'httpd'], true) ? 'apache' : null);
            if ($kind === null) {
                continue;
            }
            if (count($workers) >= self::MAX_WORKERS) {
                $this->workerDiscoveryTruncated = true;
                $source = $this->addSource('other', '/proc:worker-limit', (string) self::MAX_WORKERS);
                $this->addFact('workers.truncated', true, $source);
                break;
            }

            $statBefore = $this->readFile($base . '/stat', 8192);
            $identityBefore = $statBefore === null ? null : $this->processIdentity($statBefore);
            $identityBeforeMatches = $this->identityMatches($identityBefore, (int) $entry, $name);
            $exeLink = @readlink($this->path($base . '/exe'));
            if (!is_string($exeLink)) {
                $exeLink = $this->readFile($base . '/exe', 1024);
            }
            // Alternate roots use actual within-root proc symlinks in offline integrity fixtures.
            if ($this->rootRealPath !== '/' && is_link($this->path($base . '/exe'))) {
                $resolvedExecutable = realpath($this->path($base . '/exe'));
                if (is_string($resolvedExecutable) && $this->withinRoot($resolvedExecutable)) {
                    $exeLink = substr($resolvedExecutable, strlen($this->rootRealPath));
                }
            }
            $executableCandidate = is_string($exeLink) ? self::safeExecutablePath($exeLink) : null;
            $deletedCandidate = is_string($exeLink) ? str_ends_with($exeLink, ' (deleted)') : null;
            // An FPM worker is identified by its command line, an Apache process by its memory maps.
            $processExecutableMatches = true;
            $commandIdentity = 'unavailable';
            $fpmConfiguration = ['path' => null, 'state' => 'unavailable', 'pool_name' => null];
            $commandSource = null;
            $maps = null;
            if ($kind === 'fpm') {
                $executableMatches = $this->fpmProcessNameMatchesExecutable($name, $executableCandidate);
                $cmdline = $this->readFile($base . '/cmdline', 4096);
                $commandIdentity = $this->fpmCommandIdentity($cmdline, $executableCandidate);
                $fpmConfiguration = $this->fpmConfigurationEvidence($cmdline);
                // The kernel can deny access to a worker's exe link after FPM drops privileges.
                // Its pool title remains usable only when the evaluator can bind it to a captured master.
                $poolTitleWithoutExecutable = $executableCandidate === null
                    && $commandIdentity === 'unavailable'
                    && $fpmConfiguration['state'] === 'pool'
                    && $fpmConfiguration['pool_name'] !== null;
                $commandSource = $this->addSource('other', $base . '/cmdline', $cmdline);
                $this->addFact('worker.' . (count($workers) + 1) . '.command_identity', $commandIdentity, $commandSource);
                $processExecutableMatches = $poolTitleWithoutExecutable
                    || ($executableMatches && $commandIdentity !== 'conflict');
            } else {
                $maps = $this->readFile($base . '/maps', self::MAX_FILE_BYTES);
            }
            $moduleEvidence = $maps === null ? ['paths' => null, 'deleted' => null, 'deleted_paths' => null] : $this->apachePhpModules($maps);
            $namespaceEvidence = $this->workerNamespaceEvidence($base);
            $versionCandidate = $identityBeforeMatches && $processExecutableMatches && $kind === 'fpm'
                && $namespaceEvidence['verified']
                && $commandIdentity !== 'unknown' && $deletedCandidate === false
                ? $this->fpmVersionForPath($executableCandidate)
                : null;
            $apacheModulePath = $kind === 'apache' && is_array($moduleEvidence['paths']) && count($moduleEvidence['paths']) === 1
                ? $moduleEvidence['paths'][0]
                : null;
            $integrityResult = match (true) {
                $kind === 'fpm' && $versionCandidate !== null
                    => $integrity->check($distribution, $manager, $packages, $executableCandidate, $base),
                $kind === 'fpm' && $identityBeforeMatches && $processExecutableMatches
                    && !$namespaceEvidence['verified']
                    => ['provenance' => RuntimePackageProvenance::unknown('worker_namespace_identity_unverified'), 'sources' => []],
                $kind === 'apache' && $identityBeforeMatches && $apacheModulePath !== null
                    && $namespaceEvidence['verified']
                    => $integrity->checkApacheModule($distribution, $manager, $packages, $apacheModulePath, $moduleEvidence['deleted']),
                $kind === 'apache' && $identityBeforeMatches && $apacheModulePath !== null
                    => ['provenance' => RuntimePackageProvenance::unknown('worker_namespace_identity_unverified'), 'sources' => []],
                default => ['provenance' => RuntimePackageProvenance::unknown('runtime_identity_unavailable'), 'sources' => []],
            };
            $namespaceSource = $this->addSource(
                'file',
                '/proc/self/ns/mnt,/proc/self/root,' . $base . '/ns/mnt,' . $base . '/root',
                $namespaceEvidence['evidence'],
            );
            $provenance = $integrityResult['provenance'];
            foreach ($integrityResult['sources'] as $integritySource) {
                $provenance['evidence_source_ids'][] = $this->addSource('file', $integritySource['locator'], $integritySource['content']);
            }
            $provenance['evidence_source_ids'][] = $namespaceSource;
            $statAfter = $this->readFile($base . '/stat', 8192);
            $identityAfter = $statAfter === null ? null : $this->processIdentity($statAfter);
            $identityStable = $identityBeforeMatches
                && $processExecutableMatches
                && $this->sameProcessSnapshot($identityBefore, $identityAfter, (int) $entry, $name);
            if (!$identityStable) {
                $provenance['verified'] = false;
                $provenance['reason'] = 'process_identity_unstable';
            }
            $executable = $identityStable ? $executableCandidate : null;
            $deleted = $identityStable ? $deletedCandidate : null;
            $modules = $identityStable ? $moduleEvidence['paths'] : null;
            $moduleDeleted = $identityStable ? $moduleEvidence['deleted'] : null;
            $moduleDeletedPaths = $identityStable ? $moduleEvidence['deleted_paths'] : null;
            $startTicks = $identityStable ? ($identityBefore['start_ticks'] ?? null) : null;
            $version = $identityStable ? $versionCandidate : null;
            $workerDetailsIncomplete = !$identityStable || !is_string($exeLink) || $executable === null;
            if ($kind === 'fpm' && $version === null) {
                $workerDetailsIncomplete = true;
                // stat stays readable after FPM drops privileges. A worker that exited, or is a zombie
                // awaiting its reap, loses these links too, whoever reads them: that is no access problem.
                if (!is_string($exeLink) && $namespaceEvidence['worker_links_unreadable']
                    && $this->sameProcessSnapshot($identityBefore, $identityAfter, (int) $entry, $name)
                    && $this->processIsLive($statBefore) && $this->processIsLive($statAfter)) {
                    $this->fpmWorkerLinksDenied = true;
                }
            }
            if ($kind === 'apache' && ($maps === null || trim($maps) === '' || $moduleDeleted === true)) {
                $workerDetailsIncomplete = true;
            }
            if ($workerDetailsIncomplete) {
                $this->workerDiscoveryIncomplete = true;
            }
            $sourceContent = implode("\n", array_filter([$comm, $exeLink ?: '', $statBefore ?: '', $maps ?: '', $statAfter ?: '']));
            $source = $this->addSource('other', $base . '/comm,/exe,/stat,/maps', $sourceContent);
            $worker = [
                'id' => 'worker-' . (int) $entry . '-' . ($startTicks === null ? 'unknown' : $startTicks),
                'pid' => (int) $entry,
                'parent_pid' => $identityStable ? ($identityBefore['parent_pid'] ?? null) : null,
                'kind' => $kind,
                'process_name' => self::safeToken($name, 128),
                'executable_path' => $executable,
                'executable_deleted' => $deleted,
                'version' => $version,
                'fpm_configuration_path' => $identityStable && $kind === 'fpm' ? $fpmConfiguration['path'] : null,
                'fpm_configuration_state' => $identityStable && $kind === 'fpm' ? $fpmConfiguration['state'] : 'unavailable',
                'fpm_pool_name' => $identityStable && $kind === 'fpm' ? $fpmConfiguration['pool_name'] : null,
                'apache_php_modules' => $modules,
                'apache_php_module_deleted' => $moduleDeleted,
                'apache_php_module_deleted_paths' => $moduleDeletedPaths,
                'process_start_ticks_since_boot' => $startTicks,
                'package_provenance' => $provenance,
                'worker_namespace_verified' => $namespaceEvidence['verified'],
            ];
            if ($kind === 'apache') {
                $worker['apache_namespace_verified'] = $namespaceEvidence['verified'];
            }
            $workers[] = $worker;
            $prefix = 'worker.' . count($workers);
            $this->addFact($prefix . '.id', $worker['id'], $source);
            $this->addFact($prefix . '.parent_pid', $worker['parent_pid'], $source);
            $this->addFact($prefix . '.kind', $kind, $source);
            $this->addFact($prefix . '.process_name', $worker['process_name'], $source);
            $this->addFact($prefix . '.executable_path', $executable, $source);
            $this->addFact($prefix . '.executable_deleted', $deleted, $source);
            $this->addFact($prefix . '.version', $version, $source);
            $fpmCommand = $version === null ? null : $this->fpmCommandForPath($executable);
            if ($fpmCommand !== null) {
                $this->recordVersionReadFromFile($prefix, $fpmCommand, $this->versionSourceId($fpmCommand));
            }
            if (is_string($commandSource)) {
                $this->addFact($prefix . '.fpm_configuration_path', $worker['fpm_configuration_path'], $commandSource);
                $this->addFact($prefix . '.fpm_configuration_state', $worker['fpm_configuration_state'], $commandSource);
                $this->addFact($prefix . '.fpm_pool_name', $worker['fpm_pool_name'], $commandSource);
            }
            $this->addFact($prefix . '.apache_php_modules', $modules, $source);
            $this->addFact($prefix . '.apache_php_module_deleted', $moduleDeleted, $source);
            $this->addFact($prefix . '.apache_php_module_deleted_paths', $moduleDeletedPaths, $source);
            $this->addFact($prefix . '.namespace_verified', $namespaceEvidence['verified'], $namespaceSource);
            if ($kind === 'apache') {
                $this->addFact($prefix . '.apache_namespace_verified', $namespaceEvidence['verified'], $namespaceSource);
            }
            $this->addFact($prefix . '.start_ticks_since_boot', $startTicks, $source);
            $provenanceSource = $this->addSource('other', $base . ':package-provenance', json_encode(HostText::printable($provenance), JSON_THROW_ON_ERROR));
            $this->addFact($prefix . '.package_provenance', $provenance, $provenanceSource);
        }
        $stateSource = $this->addSource('other', '/proc:worker-discovery', (string) count($workers));
        $this->workerDiscoveryState = match (true) {
            $this->workerDiscoveryIncomplete && $workers === [] => 'unknown',
            $this->workerDiscoveryIncomplete => 'partial',
            $workers === [] => 'none_detected',
            default => 'attempted',
        };
        if ($this->workerDiscoveryIncomplete) {
            $this->addFact('workers.incomplete', true, $stateSource);
        }
        $this->addFact('workers.state', $this->workerDiscoveryState, $stateSource);

        return $workers;
    }

    /**
     * @param list<RuntimeCli> $runtimes
     * @param array{manager: string|null, state: string, packages: list<RuntimePackage>} $packageState
     * @param list<RuntimeWorker> $workers
     * @param RuntimeConfiguration $configuration
     * @return list<RuntimeCoverage>
     */
    private function buildCoverage(array $runtimes, array $packageState, array $workers, array $configuration): array
    {
        $configurationFiles = $configuration['configured_extensions'] === null
            ? []
            : array_column($configuration['configured_extensions'], 'file');
        foreach (self::CONFIG_KEYS as $key) {
            $configurationFiles = array_merge($configurationFiles, $configuration[$key]['files']);
        }
        $configurationFiles = array_values(array_unique($configurationFiles));
        $workerGaps = [];
        if ($this->workerDiscoveryState === 'unknown') {
            $workerGaps[] = 'The local /proc process table could not be read completely; worker absence is unverified.';
        }
        if ($this->workerDiscoveryTruncated) {
            $workerGaps[] = self::WORKER_LIMIT_GAP;
        }
        if ($this->workerDiscoveryState === 'partial') {
            $workerGaps[] = 'Some process or worker details were inaccessible or incomplete; unobserved runtimes remain unknown.';
        }
        $phpRuntimeDetected = false;
        foreach ($workers as $worker) {
            if ($worker['kind'] === 'fpm'
                || ($worker['apache_php_modules'] !== null && $worker['apache_php_modules'] !== [])) {
                $phpRuntimeDetected = true;
            }
        }
        if (!$phpRuntimeDetected && $this->workerDiscoveryState !== 'unknown') {
            $workerGaps[] = 'No PHP-FPM process or Apache PHP module mapping was detected.';
        }
        foreach ($workers as $worker) {
            if ($worker['kind'] === 'fpm' && ($worker['version'] === null || $worker['executable_deleted'])) {
                $workerGaps[] = 'A PHP-FPM worker was found, but its active runtime version could not be resolved.';
                if ($this->fpmWorkerLinksDenied) {
                    $workerGaps[] = self::FPM_WORKER_ACCESS_DENIED_GAP;
                }
            }
            if ($worker['kind'] === 'apache' && $worker['apache_php_modules'] === null) {
                $workerGaps[] = 'An Apache worker was found, but its loaded PHP module mapping could not be read.';
            } elseif ($worker['kind'] === 'apache' && $worker['apache_php_modules'] === []) {
                $workerGaps[] = 'An Apache worker was found, but no loaded libphp module was detected.';
            } elseif ($worker['kind'] === 'apache' && $worker['apache_php_modules'] !== []) {
                $workerGaps[] = 'An Apache PHP module path was found, but the mapped running module version is not established.';
            }
            if ($worker['process_start_ticks_since_boot'] === null) {
                $workerGaps[] = 'A worker start time could not be read, so its restart state is unverified.';
            }
        }
        $workerGap = $workerGaps === [] ? null : implode(' ', array_values(array_unique($workerGaps)));
        $cliEvidenceIds = $this->factIdsForPrefixAndSuffix('runtime.cli.', '.id');
        $discoveryEvidenceIds = $this->factIdsForKeys([
            'runtime.discovery.truncated',
            'runtime.discovery.incomplete',
            'runtime.discovery.cli_probe_incomplete',
            'runtime.discovery.fpm_probe_incomplete',
            'runtime.discovery.path_directories_inspected',
            'runtime.discovery.path_candidate_count',
        ]);
        $discoveryGaps = [];
        if ($this->runtimeDiscoveryTruncated) {
            $discoveryGaps[] = 'Runtime binary discovery reached its configured PATH, directory, or command limit; additional PHP installations may be omitted.';
        }
        if ($this->runtimeDiscoveryIncomplete) {
            $discoveryGaps[] = 'One or more PATH entries, runtime directories, or candidate binaries could not be inspected safely; unobserved installations remain unknown.';
        }
        if ($this->cliProbeIncomplete) {
            $discoveryGaps[] = 'One or more successful PHP CLI probes returned malformed or ambiguous runtime data; those subjects remain unknown.';
        }
        if ($this->fpmProbeIncomplete) {
            $discoveryGaps[] = 'One or more successful PHP FPM probes returned malformed or ambiguous runtime data; those subjects remain unknown.';
        }
        if ($this->packageInventoryTruncated) {
            $packageCoverageGap = 'The package inventory exceeded its configured record limit; omitted package subjects remain unknown.';
        } elseif ($this->packageIdentityAmbiguous) {
            $packageCoverageGap = 'Multiple package rows shared the same name, version, and architecture; ambiguous package subjects were omitted.';
        } elseif ($this->packageInventoryIncomplete) {
            $packageCoverageGap = 'One or more package rows had an unverified or transitional status, malformed metadata, or could not be assigned a trusted identity; affected subjects remain unknown.';
        } else {
            $packageCoverageGap = $packageState['state'] === 'attempted'
                ? null
                : 'No supported package database query produced a complete package inventory.';
        }

        $coverage = [
            [
                'check_id' => 'runtime.cli',
                'status' => $runtimes === [] ? 'blocked' : 'attempted',
                // One stable identity fact per runtime keeps coverage bounded while all runtime facts remain in observations.
                'evidence_ids' => $runtimes === [] ? [] : $cliEvidenceIds,
                'gap' => $runtimes === [] ? $this->missingCliGap() : null,
            ],
            [
                'check_id' => 'runtime.packages',
                'status' => $packageState['state'] === 'attempted' && !$this->packageInventoryTruncated ? 'attempted' : 'blocked',
                // Per-package file-observation details stay in observations only: up to 256
                // accepted packages would add 512 detail IDs and break the 512-ID coverage schema.
                'evidence_ids' => $this->packageCoverageFactIds(),
                'gap' => $packageCoverageGap,
            ],
            [
                'check_id' => 'runtime.workers',
                'status' => $this->workerDiscoveryState === 'unknown' ? 'blocked' : 'attempted',
                'evidence_ids' => $this->factIdsForPrefix('workers.'),
                'gap' => $workerGap,
            ],
            [
                'check_id' => 'runtime.configuration',
                'status' => $this->configurationFilesFound === 0 || $this->configurationDiscoveryIncomplete ? 'blocked' : 'attempted',
                'evidence_ids' => $this->factIdsForPrefix('configuration.'),
                'gap' => $this->configurationFilesFound === 0
                    ? 'No supported PHP INI or FPM pool configuration files were accessible.'
                    : ($this->configurationDiscoveryIncomplete
                        ? 'Configuration discovery was bounded or incomplete; omitted or symlinked files remain unknown.'
                        : null),
            ],
            [
                'check_id' => 'runtime.discovery',
                'status' => $this->runtimeDiscoveryIncomplete || $this->runtimeDiscoveryTruncated ? 'blocked' : 'attempted',
                // Detailed path candidates remain in observations; the bounded summary facts support this host-level check.
                'evidence_ids' => $discoveryEvidenceIds,
                'gap' => $discoveryGaps === [] ? null : implode(' ', $discoveryGaps),
            ],
        ];
        if ($this->isolationUnavailableFactKeys !== []) {
            // Named on its own so the report can say why every other check came back empty.
            $coverage[] = [
                'check_id' => 'runtime.command_isolation',
                'status' => 'blocked',
                'evidence_ids' => array_slice($this->factIdsForKeys($this->isolationUnavailableFactKeys), 0, 64),
                'gap' => $this->isolationToolsMissing ? self::COMMAND_ISOLATION_TOOLS_MISSING_GAP : self::COMMAND_ISOLATION_GAP,
            ];
        }

        return $coverage;
    }

    private function missingCliGap(): string
    {
        foreach ($this->phpCommands as $command) {
            if ($command->isPhpCli() && isset($this->processResults[$command->id()])) {
                return 'A PHP CLI binary was found, but its version could not be read.';
            }
        }

        return 'No PHP CLI binary was found that the audit accepts.';
    }

    /** @return list<string> */
    private function factIdsForPrefix(string $prefix): array
    {
        $ids = [];
        foreach ($this->facts as $fact) {
            if (str_starts_with($fact['key'], $prefix)) {
                $ids[] = $fact['fact_id'];
            }
        }

        return $ids;
    }

    /** @return list<string> */
    private function packageCoverageFactIds(): array
    {
        $ids = [];
        foreach ($this->facts as $fact) {
            if (str_starts_with($fact['key'], 'packages.')
                && preg_match('/^packages\.file_observation\.\d+\./', $fact['key']) !== 1) {
                $ids[] = $fact['fact_id'];
            }
        }

        return $ids;
    }

    /** @return list<string> */
    private function factIdsForPrefixAndSuffix(string $prefix, string $suffix): array
    {
        $ids = [];
        foreach ($this->facts as $fact) {
            if (str_starts_with($fact['key'], $prefix) && str_ends_with($fact['key'], $suffix)) {
                $ids[] = $fact['fact_id'];
            }
        }

        return $ids;
    }

    /** @param non-empty-list<string> $keys
     * @return list<string>
     */
    private function factIdsForKeys(array $keys): array
    {
        $wanted = array_fill_keys($keys, true);
        $ids = [];
        foreach ($this->facts as $fact) {
            if (isset($wanted[$fact['key']])) {
                $ids[] = $fact['fact_id'];
            }
        }

        return $ids;
    }

    /** @return RuntimeConfigurationCollection */
    private function collectConfiguration(): array
    {
        $files = $this->configurationFiles();
        $this->configurationFilesFound = count($files);
        $fpmSymlinkRoots = array_values(array_unique($this->fpmConfigurationSymlinkRoots));
        sort($fpmSymlinkRoots, SORT_STRING);
        if ($fpmSymlinkRoots !== []) {
            $source = $this->addSource(
                'other',
                'configuration:fpm-entrypoint-symlinks',
                json_encode(HostText::printable($fpmSymlinkRoots), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
            );
            $this->addFact('configuration.fpm_entrypoint_symlink_roots', $fpmSymlinkRoots, $source);
        }
        $values = [];
        $sapiValues = ['cli' => [], 'fpm' => [], 'apache2' => []];
        $extensions = [];
        $extensionKeys = [];
        $readableFiles = 0;
        $apacheIsAbsent = $this->fpmRunsWithItsOwnFileAndWithoutApache();
        foreach ($files as $file) {
            $contents = $this->readFile($file, self::MAX_CONFIG_FILE_BYTES);
            if ($contents === null) {
                $this->recordUnreadConfiguration($file);
                continue;
            }
            ++$readableFiles;
            $sapis = $this->sapisLoadingConfigurationFile($file, $files);
            if ($apacheIsAbsent && isset($this->fpmFileRoots[$this->configurationRoot($file)])) {
                // This folder no longer means the same for FPM and Apache. Without this, FPM would be
                // compared with the settings of an Apache that does not run.
                $sapis = array_values(array_diff($sapis, ['apache2']));
            }
            if ($sapis === []) {
                continue;
            }
            $isPoolFile = $sapis === ['fpm'] && str_ends_with($file, '.conf');
            $isFpmFile = in_array('fpm', $sapis, true);
            $poolsIncomplete = $this->fpmPoolsIncomplete;
            if ($isFpmFile
                && (!$this->isLoadedFromItsFolder($file) || ($isPoolFile && !$this->isUnderstoodFpmFile($file, $contents)))) {
                $this->fpmPoolsIncomplete = true;
            }
            $source = $this->addSource('file', $file, $contents);
            $configurationRoot = $isFpmFile || in_array('apache2', $sapis, true)
                ? $this->configurationRoot($file)
                : null;
            if ($isPoolFile) {
                $settingsByContext = $this->parseSafeFpmPools($contents, $this->configurationRoot($file));
            } else {
                $settings = $this->parseSafeIni($contents);
                $settingsByContext = [['context' => 'global', 'settings' => $settings, 'as_written' => $settings]];
            }
            if (!$isFpmFile) {
                // PHP-FPM does not load this file, so it says nothing about a pool.
                $this->fpmPoolsIncomplete = $poolsIncomplete;
            } elseif (!$isPoolFile && preg_match(self::MOVED_TEMPORARY_FOLDER, $contents) === 1) {
                $this->movedTemporaryFolders[(string) $configurationRoot]['global'] = true;
            }
            foreach ($settingsByContext as $contextSettings) {
                $settings = $contextSettings['settings'];
                foreach ($settings as $name => $value) {
                    $entry = [
                        'value' => $value,
                        'as_written' => $contextSettings['as_written'][$name] ?? $value,
                        'file' => $file,
                        'context' => $contextSettings['context'],
                        'configuration_root' => $configurationRoot,
                        'source_id' => $source,
                    ];
                    $values[$name][] = $entry;
                    foreach ($sapis as $sapi) {
                        $sapiValues[$sapi][$name][] = $entry;
                    }
                }
            }
            foreach ($this->parseConfiguredExtensions($contents) as $extension) {
                $extensionKey = $file . "\0" . $extension;
                if (isset($extensionKeys[$extensionKey])) {
                    continue;
                }
                if (count($extensions) >= self::MAX_CONFIGURED_EXTENSIONS) {
                    $this->recordUnreadConfiguration();
                    break 2;
                }
                $extensionKeys[$extensionKey] = true;
                $extensions[] = ['name' => $extension, 'file' => $file];
            }
        }

        if ($this->isDefaultSessionStoreMoved($sapiValues['fpm']['session.save_path'] ?? [])) {
            $this->fpmPoolsIncomplete = true;
        }
        if ($this->fpmPoolsIncomplete) {
            // The pools are judged together, so $pool must not split them either.
            foreach ($values as $name => $entries) {
                foreach ($entries as $index => $entry) {
                    $values[$name][$index] = [...$entry, 'value' => $entry['as_written']];
                }
            }
            foreach ($sapiValues['fpm'] as $name => $entries) {
                foreach ($entries as $index => $entry) {
                    $sapiValues['fpm'][$name][$index] = [...$entry, 'value' => $entry['as_written']];
                }
            }
        }

        /** @var RuntimeConfiguration $result */
        $result = [];
        foreach (self::CONFIG_KEYS as $name) {
            $entries = $values[$name] ?? [];
            $distinct = array_unique(array_column($entries, 'value'));
            $state = count($distinct) > 1
                ? 'conflict'
                : ($this->configurationDiscoveryIncomplete || $distinct === [] ? 'unknown' : 'observed');
            $value = $state === 'observed' ? $distinct[0] : null;
            $observations = array_map(
                static fn(array $entry): array => [
                    'value' => $entry['value'],
                    'file' => $entry['file'],
                    'context' => $entry['context'],
                    'configuration_root' => $entry['configuration_root'],
                ],
                $entries,
            );
            $result[$name] = [
                'value' => $value,
                'state' => $state,
                'files' => array_column($entries, 'file'),
                'observations' => $observations,
                'evidence_source_ids' => array_values(array_unique(array_column($entries, 'source_id'))),
            ];
            $evidence = json_encode(HostText::printable($result[$name]), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
            $sourceId = $this->addSource('other', 'configuration:' . $name, $evidence);
            $this->addFact('configuration.' . $name, $result[$name], $sourceId);
        }
        /** @var RuntimeSapiConfiguration $bySapi */
        $bySapi = [
            'cli' => $this->unknownConfigurationSettings(),
            'fpm' => $this->unknownConfigurationSettings(),
            'apache2' => $this->unknownConfigurationSettings(),
        ];
        foreach (['cli', 'fpm', 'apache2'] as $sapi) {
            foreach (self::CONFIG_KEYS as $name) {
                $entries = $sapiValues[$sapi][$name] ?? [];
                $distinct = array_unique(array_column($entries, 'value'));
                $state = count($distinct) > 1
                    ? 'conflict'
                    : ($this->configurationDiscoveryIncomplete || $distinct === [] ? 'unknown' : 'observed');
                $value = $state === 'observed' ? $distinct[0] : null;
                $observations = array_map(
                    static fn(array $entry): array => [
                        'value' => $entry['value'],
                        'file' => $entry['file'],
                        'context' => $entry['context'],
                        'configuration_root' => $entry['configuration_root'],
                    ],
                    $entries,
                );
                $bySapi[$sapi][$name] = [
                    'value' => $value,
                    'state' => $state,
                    'files' => array_column($entries, 'file'),
                    'observations' => $observations,
                    'evidence_source_ids' => array_values(array_unique(array_column($entries, 'source_id'))),
                ];
                $evidence = json_encode(HostText::printable($bySapi[$sapi][$name]), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
                $sourceId = $this->addSource('other', 'configuration:' . $sapi . ':' . $name, $evidence);
                $this->addFact(
                    'configuration.' . $sapi . '.' . $name,
                    $bySapi[$sapi][$name],
                    $sourceId,
                );
            }
        }
        $extensions = $readableFiles === 0 || $this->configurationDiscoveryIncomplete
            ? null
            : array_values(array_unique($extensions, SORT_REGULAR));
        $extensionEvidence = json_encode(HostText::printable($extensions), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $extensionSource = $this->addSource('other', 'configuration:configured-extensions', $extensionEvidence);
        $this->addFact('configuration.configured_extensions', $extensions, $extensionSource);

        $result['configured_extensions'] = $extensions;

        return ['configuration' => $result, 'by_sapi' => $bySapi];
    }

    /**
     * Whether FPM runs, has its own file, and certainly no process is an Apache with PHP. Unlike the
     * list of workers, this covers every process.
     */
    private function fpmRunsWithItsOwnFileAndWithoutApache(): bool
    {
        if ($this->fpmFileRoots === []) {
            return false;
        }
        $fpm = false;
        $processes = 0;
        try {
            foreach (new \DirectoryIterator($this->path('/proc')) as $process) {
                $pid = $process->getFilename();
                if (preg_match('/\A[0-9]{1,10}\z/', $pid) !== 1) {
                    continue;
                }
                if (++$processes > self::MAX_PROCESSES) {
                    return false;
                }
                $name = $this->readFile('/proc/' . $pid . '/comm', 4096);
                if ($name === null) {
                    clearstatcache();
                    if (is_dir($this->path('/proc/' . $pid))) {
                        return false;
                    }
                    continue; // The process has ended.
                }
                if (str_starts_with($name, 'php-fpm')) {
                    $fpm = true;
                } elseif (preg_match('/\A(?:apache2|httpd)/', $name) === 1) {
                    // The PHP module has several names (libphp.so, mod_php83.so). An Apache whose
                    // mappings cannot be read may have it loaded.
                    $maps = $this->readFile('/proc/' . $pid . '/maps', self::MAX_FILE_BYTES);
                    if ($maps === null || trim($maps) === '' || stripos($maps, 'php') !== false) {
                        return false;
                    }
                }
            }
        } catch (\Throwable) {
            return false;
        }

        return $fpm;
    }

    /** @return list<'cli'|'fpm'|'apache2'> */
    private function configurationSapisForFile(string $file): array
    {
        $path = '/' . trim(str_replace('\\', '/', $file), '/') . '/';
        if (str_contains($path, '/cli/')) {
            return ['cli'];
        }
        if (str_contains($path, '/fpm/')
            || str_contains($path, '/fpm.d/')
            || str_contains($path, '/php-fpm.d/')
            || str_contains($path, '/pool.d/')
            || str_ends_with($path, '/php-fpm.conf/')) {
            return ['fpm'];
        }
        if (str_contains($path, '/apache2/')) {
            return ['apache2'];
        }

        return ['cli', 'fpm', 'apache2'];
    }

    /**
     * The SAPIs that load this file. A php.ini is not loaded by a SAPI that has its own file beside
     * it, even if that file cannot be read here or does not contain a setting.
     *
     * @param list<string> $files
     *
     * @return list<'cli'|'fpm'|'apache2'>
     */
    private function sapisLoadingConfigurationFile(string $file, array $files): array
    {
        $sapis = $this->configurationSapisForFile($file);
        $entry = basename($file);
        if ($this->isConfigurationFragment($file, $entry)) {
            return $sapis;
        }
        if (isset(self::SAPI_CONFIGURATION_FILES[$entry])) {
            return array_values(array_intersect($sapis, [self::SAPI_CONFIGURATION_FILES[$entry]]));
        }
        if ($entry !== 'php.ini') {
            return $sapis;
        }
        foreach ($this->sapiConfigurationFilesBeside($file) as $sapi => $sapiFile) {
            $sapis = array_values(array_diff($sapis, [$sapi]));
            if (!in_array($sapiFile, $files, true)) {
                $this->recordUnreadConfiguration($sapiFile);
            }
        }

        return $sapis;
    }

    /** @return array<'cli'|'fpm'|'apache2', string> */
    private function sapiConfigurationFilesBeside(string $phpIni): array
    {
        $found = [];
        foreach (self::SAPI_CONFIGURATION_FILES as $entry => $sapi) {
            $file = rtrim(dirname($phpIni), '/') . '/' . $entry;
            $path = $this->path($file);
            if ((is_link($path) || file_exists($path)) && in_array($sapi, $this->configurationSapisForFile($file), true)) {
                $found[$sapi] = $file;
            }
        }

        return $found;
    }

    private function isMainConfigurationFile(string $file): bool
    {
        $entry = basename($file);

        return $entry === 'php.ini'
            || (isset(self::SAPI_CONFIGURATION_FILES[$entry])
                && in_array(self::SAPI_CONFIGURATION_FILES[$entry], $this->configurationSapisForFile($file), true));
    }

    private function recordFpmConfigurationFile(string $file): void
    {
        $entry = basename($file);
        if ((self::SAPI_CONFIGURATION_FILES[$entry] ?? null) === 'fpm'
            && $this->isMainConfigurationFile($file)
            && !$this->isConfigurationFragment($file, $entry)) {
            $this->fpmFileRoots[$this->configurationRoot($file)] = true;
        }
    }

    private function pathInRoot(string $path): string
    {
        return '/' . ltrim(str_replace(DIRECTORY_SEPARATOR, '/', substr($path, strlen($this->rootRealPath))), '/');
    }

    /** @return RuntimeConfigSettings */
    private function unknownConfigurationSettings(): array
    {
        $unknown = ['value' => null, 'state' => 'unknown', 'files' => [], 'observations' => []];

        return [
            'session.upload_progress.enabled' => $unknown,
            'session.serialize_handler' => $unknown,
            'session.save_handler' => $unknown,
            'session.save_path' => $unknown,
            'memory_limit' => $unknown,
            'post_max_size' => $unknown,
            'upload_max_filesize' => $unknown,
            'fatal_error_backtraces' => $unknown,
        ];
    }

    /** @return list<string> */
    private function configurationFiles(): array
    {
        $candidates = [
            '/etc/php.ini', '/etc/php.d/php.ini', '/usr/local/etc/php/php.ini',
            '/usr/local/etc/php/conf.d/99-runtime-audit.ini',
            '/etc/php-fpm.conf', '/usr/local/etc/php-fpm.conf',
        ];
        $configurationRoots = ['/etc/php', '/etc/opt/remi', '/usr/local/etc/php', '/etc/php.d', '/etc/php-fpm.d', '/usr/local/etc/php-fpm.d'];
        foreach ($this->phpCommands as $command) {
            if ($command->isFpm()
                && preg_match('~\A/usr/sbin/php-fpm([0-9]{2,3})\z~', $command->executablePath(), $matches) === 1) {
                $configurationRoots[] = '/etc/php' . $matches[1];
            }
        }
        foreach (array_values(array_unique($configurationRoots)) as $base) {
            $basePath = $this->path($base);
            if (is_link($basePath)) {
                $this->recordUnreadConfiguration();
                continue;
            }
            if (!is_dir($basePath)) {
                continue;
            }
            $pendingDirectories = [$basePath];
            $visitedEntries = 0;
            while ($pendingDirectories !== [] && count($candidates) < self::MAX_CONFIG_FILES) {
                $directory = array_pop($pendingDirectories);
                if (is_link($directory)) {
                    $this->recordUnreadConfiguration();
                    continue;
                }
                $realDirectory = realpath($directory);
                if ($realDirectory === false || !$this->withinRoot($realDirectory) || !is_dir($realDirectory)) {
                    $this->recordUnreadConfiguration();
                    continue;
                }
                try {
                    $entries = new \DirectoryIterator($realDirectory);
                    foreach ($entries as $fileInfo) {
                        if ($fileInfo->isDot()) {
                            continue;
                        }
                        if (++$visitedEntries > self::MAX_CONFIG_TREE_ENTRIES) {
                            $this->recordUnreadConfiguration();
                            break 2;
                        }
                        $path = $fileInfo->getPathname();
                        $this->recordFpmConfigurationFile($this->pathInRoot($path));
                        if ($fileInfo->isLink()) {
                            $entry = $fileInfo->getFilename();
                            if ($entry === 'php-fpm.conf') {
                                $this->recordSymlinkedFpmEntrypoint($path);
                            }
                            if ($fileInfo->isDir()
                                || $this->isMainConfigurationFile($this->pathInRoot($path))
                                || $entry === 'php-fpm.conf'
                                || $this->isConfigurationFragment($path, $entry)) {
                                $this->recordUnreadConfiguration($this->pathInRoot($path));
                            }
                            continue;
                        }
                        if ($fileInfo->isDir()) {
                            $pendingDirectories[] = $path;
                            continue;
                        }
                        if (!$fileInfo->isFile()) {
                            continue;
                        }
                        $entry = $fileInfo->getFilename();
                        if ($entry === 'php-fpm.conf') {
                            $this->recordUnreadFpmMainFile($this->pathInRoot($path));
                        }
                        $isConfig = $this->isMainConfigurationFile($this->pathInRoot($path)) || $this->isConfigurationFragment($path, $entry);
                        if ($fileInfo->getSize() > self::MAX_CONFIG_FILE_BYTES) {
                            if ($isConfig) {
                                $this->recordUnreadConfiguration($this->pathInRoot($path));
                            }
                            continue;
                        }
                        if ($isConfig) {
                            $candidates[] = $this->pathInRoot($path);
                            if (count($candidates) >= self::MAX_CONFIG_FILES) {
                                $this->recordUnreadConfiguration();
                                break 2;
                            }
                        }
                    }
                } catch (\Throwable) {
                    $this->recordUnreadConfiguration();
                }
            }
        }
        foreach (['/etc/php', '/usr/local/etc/php', '/etc/opt/remi'] as $base) {
            foreach (['cli/php.ini', 'fpm/php.ini', 'apache2/php.ini', 'php.ini'] as $suffix) {
                $candidates[] = rtrim($base, '/') . '/' . $suffix;
            }
        }
        foreach ($candidates as $candidate) {
            if (basename($candidate) === 'php.ini') {
                // Only existing files, so that the limit below counts nothing new on other systems.
                foreach ($this->sapiConfigurationFilesBeside($candidate) as $sapiFile) {
                    $this->recordFpmConfigurationFile($sapiFile);
                    $candidates[] = $sapiFile;
                }
            }
        }
        $candidates = array_values(array_unique($candidates));
        sort($candidates, SORT_STRING);
        if (count($candidates) > self::MAX_CONFIG_FILES) {
            $this->recordUnreadConfiguration();
            $candidates = array_slice($candidates, 0, self::MAX_CONFIG_FILES);
        }

        $files = [];
        foreach ($candidates as $candidate) {
            $path = $this->path($candidate);
            if (is_link($path)) {
                if (basename($candidate) === 'php-fpm.conf') {
                    $this->recordSymlinkedFpmEntrypoint($path);
                }
                $this->recordUnreadConfiguration($candidate);
                continue;
            }
            if ($this->isFile($candidate)) {
                $files[] = $candidate;
            }
        }

        return $files;
    }

    private function recordUnreadConfiguration(?string $file = null): void
    {
        $this->configurationDiscoveryIncomplete = true;
        if ($file === null
            || (in_array('fpm', $this->configurationSapisForFile($file), true) && !$this->isLinkedIniWithoutSessionStore($file))) {
            $this->fpmPoolsIncomplete = true;
        }
    }

    /** The settings of this main file are not read here. Normally it has no pool of its own. */
    private function recordUnreadFpmMainFile(string $file): void
    {
        $contents = $this->readFile($file, self::MAX_CONFIG_FILE_BYTES);
        if ($contents === null
            || preg_match('/^\s*+\[(?!\s*global\s*\])/mi', $contents) === 1
            || !$this->isUnderstoodFpmFile($file, $contents)) {
            $this->fpmPoolsIncomplete = true;
        }
    }

    /** PHP and PHP-FPM read the files of these folders, but not those of a folder below. */
    private function isLoadedFromItsFolder(string $file): bool
    {
        return !$this->isConfigurationFragment($file, basename($file))
            || in_array(basename(dirname($file)), str_ends_with($file, '.conf') ? ['pool.d', 'php-fpm.d'] : ['conf.d', 'php.d'], true);
    }

    /**
     * Whether each line of an FPM file is either read here or cannot move the sessions of a pool.
     * PHP-FPM accepts only its own directives. Of these, an included file or another root can do it,
     * and so can a setting outside of a pool or one that is set twice.
     */
    private function isUnderstoodFpmFile(string $file, string $contents): bool
    {
        $folder = dirname($file);
        $included = array_map(
            static fn(string $name): string => $folder . '/' . $name . '/*.conf',
            in_array($folder, ['/etc', '/usr/local/etc'], true) ? ['php-fpm.d'] : ['php-fpm.d', 'pool.d'],
        );
        $section = 'global';
        $isFolderLoaded = basename($file) !== 'php-fpm.conf';
        $seen = [];
        foreach (preg_split('/\r?\n/', $contents) ?: [] as $line) {
            if (preg_match('/\A\s*+(?:;.*)?\z/', $line) === 1) {
                continue;
            }
            if (preg_match('/\A\s*\[([^\]]*)\]/', $line, $matches) === 1) {
                $section = strtolower(trim($matches[1]));
                continue;
            }
            if (preg_match('/\A\s*([a-z][a-z0-9_.]*(?:\[[a-z0-9_.-]+\])?)\s*=\s*(.*?)\s*\z/i', $line, $matches) !== 1) {
                return false;
            }
            $directive = strtolower($matches[1]);
            if ($directive === 'include') {
                $target = trim((string) self::iniValueWithoutComment($matches[2]), '"\'');
                // A relative path starts at the folder in which PHP was installed.
                $isNormal = basename($file) === 'php-fpm.conf' && array_filter(
                    $included,
                    static fn(string $path): bool => $path === $target || (str_contains($target, '/') && str_ends_with($path, '/' . $target)),
                ) !== [];
                if (!$isNormal) {
                    return false;
                }
                $isFolderLoaded = true;
            } elseif ($directive === 'chroot' && $matches[2] !== '') {
                return false;
            } elseif (preg_match('/\Aphp_.*\[session\.save_(?:handler|path)\]\z/', $directive) === 1) {
                if ($section === 'global' || isset($seen[$section][$directive])) {
                    return false;
                }
                $seen[$section][$directive] = true;
            }
        }

        // The pool files that were read beside a main file count only when it includes them.
        return $isFolderLoaded || array_filter(
            $included,
            fn(string $path): bool => preg_grep('/\.conf\z/', @scandir($this->path(dirname($path))) ?: []) !== [],
        ) === [];
    }

    /**
     * Without a path, PHP keeps the sessions in its temporary folder, or in the packaged folder of
     * Debian. Whether a pool does that, and a setting or a link can lead to another place.
     *
     * @param list<array{value: string, context: string, configuration_root: ?string}> $paths
     */
    private function isDefaultSessionStoreMoved(array $paths): bool
    {
        $isLinked = false;
        foreach (['/tmp', '/var/lib/php/sessions'] as $folder) {
            $isLinked = $isLinked || $this->isLinkedFolder($folder);
        }
        $values = [];
        foreach ($paths as $path) {
            $values[(string) $path['configuration_root']][$path['context']][] = $path['value'];
        }
        foreach ($this->fpmPools as ['configuration_root' => $root, 'name' => $name]) {
            $context = $this->fpmPoolContext($name);
            $isMoved = $isLinked
                || isset($this->movedTemporaryFolders[$root]['global'])
                || isset($this->movedTemporaryFolders[$root][$context]);
            if ($isMoved && in_array('', $values[$root][$context] ?? $values[$root]['global'] ?? [''], true)) {
                return true;
            }
        }

        return false;
    }

    private function isLinkedFolder(string $folder): bool
    {
        for (; strlen($folder) > 1; $folder = dirname($folder)) {
            if (is_link($this->path($folder))) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether a value of session.save_handler or session.save_path names the store in the same way
     * wherever it is used: no variable, no constant and no link.
     */
    private function isPlainSessionStore(string $name, string $value): bool
    {
        if ($name === 'session.save_handler') {
            return preg_match('/\A[a-z0-9_]{1,128}\z/i', $value) === 1;
        }
        if ($value === '') {
            return true;
        }
        if (strlen($value) > 120 || preg_match('/["\'$\\\\\x00-\x1F\x7F]/', $value) === 1) {
            return false;
        }
        if (preg_match('~\A(?:[0-9]{1,3};(?:[0-7]{3,4};)?)?((?:/(?!\.{1,2}(?:/|\z))[^/]+)+)/?\z~', $value, $matches) !== 1) {
            // The address of a server, such as tcp://127.0.0.1:6379 or 127.0.0.1:11211.
            return preg_match('~\A[^/]*:~', $value) === 1;
        }

        return !$this->isLinkedFolder($matches[1]);
    }

    /** Debian links one ini file for each extension. Such a file says nothing about a pool. */
    private function isLinkedIniWithoutSessionStore(string $file): bool
    {
        $target = @readlink($this->path($file));
        if (!str_ends_with($file, '.ini') || $target === false) {
            return false;
        }
        $contents = $this->readFile(str_starts_with($target, '/') ? $target : dirname($file) . '/' . $target, self::MAX_CONFIG_FILE_BYTES);

        return $contents !== null
            && preg_match(self::MOVED_TEMPORARY_FOLDER, $contents) !== 1
            && array_intersect_key($this->parseSafeIni($contents), ['session.save_handler' => true, 'session.save_path' => true]) === [];
    }

    private function recordSymlinkedFpmEntrypoint(string $path): void
    {
        $this->fpmConfigurationSymlinkRoots[] = dirname($this->pathInRoot($path));
    }

    private function isConfigurationFragment(string $path, string $entry): bool
    {
        return preg_match('/\.(?:ini|conf)\z/', $entry) === 1
            && (
                str_contains($path, DIRECTORY_SEPARATOR . 'conf.d' . DIRECTORY_SEPARATOR)
                || str_contains($path, DIRECTORY_SEPARATOR . 'pool.d' . DIRECTORY_SEPARATOR)
                || str_contains($path, DIRECTORY_SEPARATOR . 'php.d' . DIRECTORY_SEPARATOR)
                || str_contains($path, DIRECTORY_SEPARATOR . 'php-fpm.d' . DIRECTORY_SEPARATOR)
            );
    }

    /** @return list<array{context: string, settings: array<string, string>, as_written: array<string, string>}> */
    private function parseSafeFpmPools(string $contents, string $configurationRoot): array
    {
        // Section identity must survive key normalization: each pool has its own values.
        // Keep directive namespaces separate because their precedence is not evaluated.
        $pools = [];
        $section = 'unscoped';
        $pool = null;
        foreach (preg_split('/\r?\n/', $contents) ?: [] as $lineNumber => $line) {
            if (str_starts_with(ltrim($line), '[')) {
                if (preg_match('/\A\s*\[([^\]\x00-\x1F\x7F]{1,128})\]\s*(?:[;#].*)?\z/', $line, $matches) === 1
                    && trim($matches[1]) !== '') {
                    $pool = trim($matches[1]);
                    $section = $this->fpmPoolContext($pool);
                    if (strcasecmp($pool, 'global') !== 0) {
                        $this->fpmPools[] = ['configuration_root' => $configurationRoot, 'name' => $pool];
                    }
                    if (preg_match('/["\']|\$\{/', $pool) === 1) {
                        // PHP-FPM resolves quotes and variables: the pool has another name than here.
                        $this->fpmPoolsIncomplete = true;
                    }
                } else {
                    // Malformed headers must not merge later settings into a known pool.
                    $pool = null;
                    $this->recordUnreadConfiguration();
                    $section = 'unknown:' . $lineNumber;
                }
                if (!isset($pools[$section])) {
                    if (count($pools) >= self::MAX_FPM_POOL_SECTIONS) {
                        $this->recordUnreadConfiguration();
                        break;
                    }
                    $pools[$section] = [];
                }
                continue;
            }
            if (preg_match(self::MOVED_TEMPORARY_FOLDER, $line) === 1) {
                $this->movedTemporaryFolders[$configurationRoot][$section === 'unscoped' ? 'global' : $section] = true;
            }
            // PHP-FPM puts the name of the pool in place of $pool.
            $namedLine = $pool === null ? $line : str_replace('$pool', $pool, $line);
            $poolsIncomplete = $this->fpmPoolsIncomplete;
            $asWritten = $this->parseSafeIni($line);
            $this->fpmPoolsIncomplete = $poolsIncomplete;
            $settings = $this->parseSafeIni($namedLine);
            if ($settings === []) {
                continue;
            }
            if (!isset($pools[$section])) {
                if (count($pools) >= self::MAX_FPM_POOL_SECTIONS) {
                    $this->recordUnreadConfiguration();
                    break;
                }
                $pools[$section] = [];
            }
            $kind = preg_match('/\A\s*(php_(?:admin_)?(?:value|flag))\[/i', $line, $matches) === 1
                ? strtolower($matches[1])
                : 'ini';
            foreach ($settings as $name => $value) {
                $pools[$section][$kind]['settings'][$name] = $value;
                $pools[$section][$kind]['as_written'][$name] = $asWritten[$name] ?? $value;
            }
        }
        $contexts = [];
        foreach ($pools as $section => $kinds) {
            foreach ($kinds as $settings) {
                $contexts[] = [
                    'context' => $section === 'unscoped' ? 'global' : $section,
                    ...$settings,
                ];
            }
        }

        return $contexts;
    }

    /** The context of a pool in the report. Two names that look the same there stay two pools. */
    private function fpmPoolContext(string $name): string
    {
        $shown = 'pool:' . HostText::printable($name);
        $context = $shown;
        for ($number = 2; ($this->fpmPoolContexts[$context] ??= $name) !== $name; ++$number) {
            $context = $shown . ' (' . $number . ')';
        }

        return $context;
    }

    private function configurationRoot(string $file): string
    {
        $normalized = '/' . trim(str_replace('\\', '/', $file), '/') . '/';
        if (preg_match('#\A(/etc/php/[^/]+/fpm)(?:/|\z)#', $normalized, $matches) === 1) {
            return $matches[1];
        }
        if (str_starts_with($normalized, '/usr/local/etc/php/')) {
            return '/usr/local/etc';
        }
        foreach (['/pool.d/', '/php-fpm.d/', '/fpm.d/', '/conf.d/', '/php.d/'] as $marker) {
            $position = strpos($normalized, $marker);
            if ($position !== false) {
                return rtrim(substr($normalized, 0, $position), '/');
            }
        }

        return dirname('/' . trim(str_replace('\\', '/', $file), '/'));
    }

    /** @return array<string, string> */
    private function parseSafeIni(string $contents): array
    {
        $wanted = array_fill_keys(self::CONFIG_KEYS, true);
        $settings = [];
        foreach (preg_split('/\r?\n/', $contents) ?: [] as $line) {
            $name = null;
            $rawValue = null;
            if (preg_match('/\A\s*([a-zA-Z0-9_.-]{1,64})\s*=\s*(.*?)\s*\z/', $line, $matches) === 1) {
                $name = strtolower($matches[1]);
                $rawValue = $matches[2];
            } elseif (preg_match('/\A\s*php_(?:admin_)?(?:value|flag)\[([a-zA-Z0-9_.-]{1,64})\]\s*=\s*(.*?)\s*\z/i', $line, $matches) === 1) {
                $name = strtolower($matches[1]);
                $rawValue = $matches[2];
            }
            if ($name === null || !isset($wanted[$name])) {
                if (preg_match(self::UNREAD_SESSION_STORE, $line) === 1) {
                    $this->fpmPoolsIncomplete = true;
                }
                continue;
            }
            $isStore = $name === 'session.save_handler' || $name === 'session.save_path';
            $value = self::iniValueWithoutComment($rawValue);
            // PHP does not see # as the start of a comment.
            if ($isStore && ($value === null || str_contains($rawValue, '#'))) {
                $this->fpmPoolsIncomplete = true;
            }
            if ($value === null) {
                continue;
            }
            if (strlen($value) >= 2 && (($value[0] === '"' && str_ends_with($value, '"')) || ($value[0] === "'" && str_ends_with($value, "'")))) {
                $value = substr($value, 1, -1);
            }
            if ($isStore && !$this->isPlainSessionStore($name, $value)) {
                $this->fpmPoolsIncomplete = true;
            }
            if (preg_match('/[\x00-\x1F\x7F]/', $value) === 1) {
                continue;
            }
            if ($name === 'session.save_path') {
                $value = $this->redactSessionSavePath($value);
            }
            if (strlen($value) <= 128) {
                $settings[$name] = $value;
            }
        }

        return $settings;
    }

    private static function iniValueWithoutComment(string $value): ?string
    {
        $quote = null;
        $escaped = false;
        $length = strlen($value);
        for ($index = 0; $index < $length; ++$index) {
            $character = $value[$index];
            if ($quote !== null) {
                if ($escaped) {
                    $escaped = false;
                    continue;
                }
                if ($character === '\\') {
                    $escaped = true;
                    continue;
                }
                if ($character === $quote) {
                    $quote = null;
                }
                continue;
            }
            if ($character === '"' || $character === "'") {
                $quote = $character;
                continue;
            }
            if ($character === ';' || $character === '#') {
                return trim(substr($value, 0, $index));
            }
        }

        return $quote === null ? trim($value) : null;
    }

    /**
     * Keep plain filesystem save paths (optionally with the files handler's "N;" / "N;MODE;"
     * prefix). Anything else (redis/memcached DSNs, URLs, query strings, user info) may carry
     * credentials, so only its scheme and a keyed per-run digest are retained; the digest lets
     * contexts be compared for store identity without exposing the value.
     */
    private function redactSessionSavePath(string $value): string
    {
        if ($value === '' || preg_match('#\A(?:[0-9]{1,3};(?:[0-7]{3,4};)?)?/[A-Za-z0-9._/~+-]{0,120}\z#', $value) === 1) {
            return $value;
        }
        if (preg_match('#\A(?:[0-9]{1,3};(?:[0-7]{3,4};)?)?(/.*?)/*\z#', $value, $matches) === 1) {
            // A folder has one digest for each of its spellings.
            $value = $matches[1];
        }
        $scheme = preg_match('#\A([A-Za-z][A-Za-z0-9+.-]{0,15})://#', $value, $matches) === 1
            ? strtolower($matches[1])
            : 'opaque';

        return 'redacted:' . $scheme . ':' . substr(hash_hmac('sha256', $value, $this->storeIdentityKey), 0, 16);
    }

    /** @return list<string> */
    private function parseConfiguredExtensions(string $contents): array
    {
        $extensions = [];
        $offset = 0;
        $length = strlen($contents);
        while ($offset < $length) {
            $newline = strpos($contents, "\n", $offset);
            $line = $newline === false
                ? substr($contents, $offset)
                : substr($contents, $offset, $newline - $offset);
            $offset = $newline === false ? $length : $newline + 1;
            if (preg_match('/\A\s*(?:zend_)?extension\s*=\s*["\']?([^\s;"\']+)["\']?/', $line, $matches) !== 1) {
                continue;
            }
            $name = basename($matches[1]);
            $name = preg_replace('/\.(?:so|dll|dylib)\z/i', '', $name) ?? $name;
            if (preg_match('/\A[a-zA-Z0-9_-]{1,64}\z/', $name) === 1) {
                $extensions[strtolower($name)] = true;
                if (count($extensions) > self::MAX_CONFIGURED_EXTENSIONS) {
                    $this->configurationDiscoveryIncomplete = true;
                    unset($extensions[array_key_last($extensions)]);
                    break;
                }
            }
        }
        $extensions = array_keys($extensions);
        sort($extensions, SORT_STRING);

        return $extensions;
    }

    private function fpmVersionForPath(?string $path): ?string
    {
        $command = $this->fpmCommandForPath($path);
        if ($command === null) {
            return null;
        }
        $result = $this->processResults[$command->id()] ?? null;
        if ($result === null || !$result->succeeded()) {
            return $this->fileVersions[$command->id()]['version'] ?? null;
        }
        $version = self::parseFpmProbeOutput($result->stdout);
        if ($version !== null) {
            return $version;
        }

        $this->fpmProbeIncomplete = true;
        $this->runtimeDiscoveryIncomplete = true;

        return null;
    }

    private function fpmCommandForPath(?string $path): ?ProcessCommandSpec
    {
        foreach ($this->phpCommands as $command) {
            if ($command->isFpm() && $command->executablePath() === $path) {
                return $command;
            }
        }

        return null;
    }

    private static function parseFpmProbeOutput(string $stdout): ?string
    {
        $stdout = preg_replace('/(?:\r\n|\n)\z/', '', $stdout, 1);
        if (!is_string($stdout) || $stdout === '') {
            return null;
        }

        $lines = preg_split('/\r\n|\n/', $stdout);
        if (!is_array($lines)) {
            return null;
        }
        foreach ($lines as $line) {
            if ($line === '' || preg_match('/[\x00-\x08\x0B-\x1F\x7F]/', $line) === 1) {
                return null;
            }
        }

        if (preg_match(
            '/\APHP\s+([0-9]+\.[0-9]+\.[0-9]+(?:[A-Za-z][A-Za-z0-9.+-]{0,31})?)\s+\(fpm-fcgi\)(?:\s+\(built: [A-Za-z0-9 ._:+\/-]{1,160}\))?(?:[ \t]+\([ \t]*(?:NTS|TS|ZTS)[ \t]*\))?\z/',
            $lines[0],
            $matches,
        ) !== 1) {
            return null;
        }

        $version = self::safePhpVersion($matches[1]);
        if ($version === null) {
            return null;
        }

        // PHP 8.6 words these lines differently. Output that mixes both wordings matches neither.
        $recognizedLines = str_contains($stdout, "\u{A9}") ? [
            'php_group_copyright' => '/\ACopyright \x{A9} The PHP Group and Contributors\z/u',
            'built_by' => '/\ABuilt by [\x20-\x7E]{1,160}\z/',
            'zend_engine' => '/\AZend Engine v[0-9]+\.[0-9]+\.[0-9]+(?:[A-Za-z][A-Za-z0-9.+-]{0,31})?, Copyright \x{A9} Zend by Perforce\z/u',
            'zend_opcache' => '/\A {4}with Zend OPcache v[0-9]+\.[0-9]+\.[0-9]+(?:[A-Za-z][A-Za-z0-9.+-]{0,31})?, Copyright \x{A9}, by Zend by Perforce\z/u',
        ] : [
            'php_group_copyright' => '/\ACopyright \(c\) (?:(?:19|20)[0-9]{2}(?:-(?:19|20)[0-9]{2})? )?The PHP Group\z/',
            'built_by' => '/\ABuilt by [\x20-\x7E]{1,160}\z/',
            'zend_engine' => '/\AZend Engine v[0-9]+\.[0-9]+\.[0-9]+, Copyright \(c\) (?:(?:19|20)[0-9]{2}(?:-(?:19|20)[0-9]{2})? )?Zend Technologies\z/',
            'zend_opcache' => '/\A {4}with Zend OPcache v[0-9]+\.[0-9]+\.[0-9]+(?:[A-Za-z][A-Za-z0-9.+-]{0,31})?, Copyright \(c\)(?: [0-9]{4}(?:-[0-9]{4})?)?, by Zend Technologies\z/',
        ];
        $seenLines = [];
        foreach (array_slice($lines, 1) as $line) {
            $recognizedLine = null;
            foreach ($recognizedLines as $name => $pattern) {
                if (preg_match($pattern, $line) === 1) {
                    $recognizedLine = $name;
                    break;
                }
            }
            if ($recognizedLine === null || isset($seenLines[$recognizedLine])) {
                return null;
            }
            $seenLines[$recognizedLine] = true;
        }

        return $version;
    }

    /** @return 'matched'|'unavailable'|'conflict'|'unknown' */
    private function fpmCommandIdentity(?string $cmdline, ?string $executablePath): string
    {
        // argv is inspected in memory only; sources retain its digest, never arguments.
        if ($cmdline === null || $cmdline === '' || !str_ends_with($cmdline, "\0")) {
            return 'unknown';
        }
        $arguments = explode("\0", $cmdline);
        $argv0 = $arguments[0];
        if ($argv0 === '' || strlen($argv0) > 1024 || preg_match('/[\x00-\x1F\x7F]/', $argv0) === 1) {
            return 'unknown';
        }
        // FPM rewrites argv into a title and pads the original argument region with NULs.
        if (preg_match('/\Aphp-fpm: (?:master process \([^\r\n]{1,960}\)|pool [a-zA-Z0-9_.-]{1,128})\z/', $argv0) === 1
            && trim(substr($cmdline, strlen($argv0)), "\0") === '') {
            return 'unavailable';
        }
        $name = basename($argv0);
        if ($name !== 'php-fpm' && FpmVersionName::fromProcessName($name) === null) {
            return 'unknown';
        }
        if (str_contains($argv0, '/')) {
            $path = self::safeExecutablePath($argv0);
            if ($path === null || $executablePath === null) {
                return 'unknown';
            }

            return $path === $executablePath ? 'matched' : 'conflict';
        }

        return $this->fpmProcessNameMatchesExecutable($name, $executablePath) ? 'matched' : 'conflict';
    }

    /**
     * Configuration and package paths are attributable only when the worker and collector resolve
     * paths from the same mount namespace and process root.
     *
     * worker_links_unreadable is true when the collector read its own mount namespace and root but
     * not the worker's: an access problem, not a namespace mismatch.
     *
     * @return array{verified: bool, worker_links_unreadable: bool, evidence: string}
     */
    private function workerNamespaceEvidence(string $base): array
    {
        $collectorMountNamespace = $this->mountNamespaceIdentity('/proc/self/ns/mnt');
        $workerMountNamespace = $this->mountNamespaceIdentity($base . '/ns/mnt');
        $mountNamespaceMatches = is_string($collectorMountNamespace)
            && preg_match('/\Amnt:\[[0-9]+\]\z/', $collectorMountNamespace) === 1
            && $workerMountNamespace === $collectorMountNamespace;

        $collectorRootStat = @stat($this->path('/proc/self/root'));
        $workerRootStat = @stat($this->path($base . '/root'));
        $collectorRootIdentity = is_array($collectorRootStat)
            ? ['device' => $collectorRootStat['dev'], 'inode' => $collectorRootStat['ino']]
            : null;
        $workerRootIdentity = is_array($workerRootStat)
            ? ['device' => $workerRootStat['dev'], 'inode' => $workerRootStat['ino']]
            : null;
        $rootMatches = $collectorRootIdentity !== null
            && $workerRootIdentity !== null
            && $collectorRootIdentity === $workerRootIdentity;
        if (!$rootMatches && $this->processRunner instanceof FixtureProcessRunner) {
            $collectorFixtureRoot = $this->fixtureRootIdentity('/proc/self/root');
            $workerFixtureRoot = $this->fixtureRootIdentity($base . '/root');
            if ($collectorFixtureRoot !== null && $collectorFixtureRoot === $workerFixtureRoot) {
                $rootMatches = true;
                $collectorRootIdentity = ['fixture_identity' => $collectorFixtureRoot];
                $workerRootIdentity = ['fixture_identity' => $workerFixtureRoot];
            }
        }

        return [
            'verified' => $mountNamespaceMatches && $rootMatches,
            // A readable worker identity that differs from the collector's is a real mismatch, not
            // an access problem, even when the other link is unreadable.
            'worker_links_unreadable' => $collectorMountNamespace !== null
                && $collectorRootStat !== false
                && ($workerMountNamespace === null || $workerRootStat === false)
                && ($workerMountNamespace === null || $mountNamespaceMatches)
                && ($workerRootStat === false || $rootMatches),
            'evidence' => json_encode([
                'collector_mount_namespace' => $collectorMountNamespace,
                'worker_mount_namespace' => $workerMountNamespace,
                'collector_root' => $collectorRootIdentity,
                'worker_root' => $workerRootIdentity,
            ], JSON_THROW_ON_ERROR),
        ];
    }

    private function mountNamespaceIdentity(string $path): ?string
    {
        $absolutePath = $this->path($path);
        if ($this->processRunner instanceof FixtureProcessRunner && !is_link($absolutePath) && is_file($absolutePath)) {
            $identity = $this->readFile($path, 64);
        } else {
            $identity = @readlink($absolutePath);
        }
        if (!is_string($identity) || preg_match('/\Amnt:\[[0-9]+\]\z/', trim($identity)) !== 1) {
            return null;
        }

        return trim($identity);
    }

    private function fixtureRootIdentity(string $path): ?string
    {
        $absolutePath = $this->path($path);
        if (is_link($absolutePath) || !is_file($absolutePath)) {
            return null;
        }
        $identity = $this->readFile($path, 96);
        if ($identity === null || preg_match('/\\Afixture-root:[a-zA-Z0-9._-]{1,64}\\z/', trim($identity)) !== 1) {
            return null;
        }

        return trim($identity);
    }

    /**
     * Keep only the effective config path explicitly visible in argv or a rewritten master title.
     * Pool titles do not retain that argument; the evaluator can bind them to a captured parent.
     *
     * @return array{path: string|null, state: 'default'|'observed'|'pool'|'unavailable', pool_name: string|null}
     */
    private function fpmConfigurationEvidence(?string $cmdline): array
    {
        if ($cmdline === null || $cmdline === '' || !str_ends_with($cmdline, "\0")) {
            return ['path' => null, 'state' => 'unavailable', 'pool_name' => null];
        }
        $arguments = explode("\0", rtrim($cmdline, "\0"));
        $argv0 = $arguments[0];
        if (preg_match('/\Aphp-fpm: master process \(([^()\r\n]{1,960})\)\z/', $argv0, $matches) === 1) {
            $path = self::safeConfigurationPath(trim($matches[1]));

            return $path === null
                ? ['path' => null, 'state' => 'unavailable', 'pool_name' => null]
                : ['path' => $path, 'state' => 'observed', 'pool_name' => null];
        }
        if (preg_match('/\Aphp-fpm: pool ([a-zA-Z0-9_.-]{1,128})\z/', $argv0, $matches) === 1) {
            return ['path' => null, 'state' => 'pool', 'pool_name' => $matches[1]];
        }

        $name = basename($argv0);
        if ($name !== 'php-fpm' && FpmVersionName::fromProcessName($name) === null) {
            return ['path' => null, 'state' => 'unavailable', 'pool_name' => null];
        }

        $paths = [];
        for ($index = 1, $count = count($arguments); $index < $count; ++$index) {
            $argument = $arguments[$index];
            if ($argument === '-y' || $argument === '--fpm-config') {
                $path = $arguments[$index + 1] ?? null;
                if (!is_string($path) || $path === '') {
                    return ['path' => null, 'state' => 'unavailable', 'pool_name' => null];
                }
                $paths[] = $path;
                ++$index;
            } elseif (str_starts_with($argument, '--fpm-config=')) {
                $paths[] = substr($argument, strlen('--fpm-config='));
            } elseif (str_starts_with($argument, '-y') && strlen($argument) > 2) {
                $paths[] = substr($argument, 2);
            }
        }
        if ($paths === []) {
            return ['path' => null, 'state' => 'default', 'pool_name' => null];
        }
        if (count($paths) !== 1) {
            return ['path' => null, 'state' => 'unavailable', 'pool_name' => null];
        }
        $path = self::safeConfigurationPath($paths[0]);

        return $path === null
            ? ['path' => null, 'state' => 'unavailable', 'pool_name' => null]
            : ['path' => $path, 'state' => 'observed', 'pool_name' => null];
    }

    private static function safeConfigurationPath(string $path): ?string
    {
        if ($path === '' || strlen($path) > 1024 || $path[0] !== '/' || str_contains($path, '//')
            || preg_match('/[\x00-\x1F\x7F]/', $path) === 1) {
            return null;
        }
        foreach (explode('/', substr($path, 1)) as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..') {
                return null;
            }
        }

        return $path;
    }

    private function fpmProcessNameMatchesExecutable(string $processName, ?string $executablePath): bool
    {
        $processVersion = FpmVersionName::fromProcessName(basename($processName));
        if ($processVersion === null) {
            return true;
        }

        $executableVersion = $executablePath === null
            ? null
            : FpmVersionName::fromProcessName(basename($executablePath));

        return $executableVersion !== null && $processVersion === $executableVersion;
    }

    /** @return array{paths: list<string>|null, deleted: bool|null, deleted_paths: list<string>|null} */
    private function apachePhpModules(string $maps): array
    {
        $modules = [];
        $deletedPaths = [];
        $deleted = false;
        foreach (preg_split('/\r?\n/', $maps) ?: [] as $line) {
            if (preg_match('~(/[^\s]*libphp[^\s/]*\.so)(?:\s+\(deleted\))?(?:\s|$)~', $line, $matches) === 1) {
                $module = self::safeExecutablePath($matches[1]);
                if ($module !== null) {
                    $modules[] = $module;
                    if (str_contains($matches[0], '(deleted)')) {
                        $deletedPaths[] = $module;
                        $deleted = true;
                    }
                }
            }
        }
        $modules = array_values(array_unique($modules));
        sort($modules, SORT_STRING);
        $deletedPaths = array_values(array_unique($deletedPaths));
        sort($deletedPaths, SORT_STRING);

        return ['paths' => $modules, 'deleted' => $deleted, 'deleted_paths' => $deletedPaths];
    }

    /** @return ProcessIdentity|null */
    private function processIdentity(string $stat): ?array
    {
        $open = strpos($stat, '(');
        $close = strrpos($stat, ')');
        if ($open === false || $close === false || $close <= $open) {
            return null;
        }
        $pid = trim(substr($stat, 0, $open));
        if ($pid === '' || !ctype_digit($pid)) {
            return null;
        }
        $command = substr($stat, $open + 1, $close - $open - 1);
        if ($command === '' || preg_match('/[\x00-\x1F\x7F]/', $command) === 1) {
            return null;
        }
        $fields = preg_split('/\s+/', trim(substr($stat, $close + 1))) ?: [];
        $startTimeIndex = 19; // proc(5): field 22, relative to the text after field 2.
        if (!isset($fields[1], $fields[$startTimeIndex])
            || !ctype_digit($fields[1])
            || strlen($fields[1]) > 10
            || !ctype_digit($fields[$startTimeIndex])) {
            return null;
        }

        return [
            'pid' => (int) $pid,
            'parent_pid' => (int) $fields[1],
            'command' => $command,
            'start_ticks' => (int) $fields[$startTimeIndex],
        ];
    }

    /** proc(5) field 3: a zombie (Z) or dead (X, x) task has released its exe, namespace and root links. */
    private function processIsLive(?string $stat): bool
    {
        $close = $stat === null ? false : strrpos($stat, ')');
        if ($stat === null || $close === false) {
            return false;
        }
        $state = substr(ltrim(substr($stat, $close + 1)), 0, 1);

        return $state !== '' && !in_array($state, ['Z', 'X', 'x'], true);
    }

    /** @param ProcessIdentity|null $identity */
    private function identityMatches(?array $identity, int $pid, string $command): bool
    {
        return $identity !== null && $identity['pid'] === $pid && $identity['command'] === $command;
    }

    /**
     * @param ProcessIdentity|null $before
     * @param ProcessIdentity|null $after
     */
    private function sameProcessSnapshot(?array $before, ?array $after, int $pid, string $command): bool
    {
        return $before !== null && $after !== null
            && $before['pid'] === $pid && $after['pid'] === $pid
            && $before['command'] === $command && $after['command'] === $command
            && $before['parent_pid'] === $after['parent_pid']
            && $before['start_ticks'] === $after['start_ticks'];
    }

    /** @return list<string> */
    private function safeExtensions(mixed $extensions): ?array
    {
        if (!is_array($extensions) || !array_is_list($extensions) || count($extensions) > 256) {
            return null;
        }
        $safe = [];
        foreach ($extensions as $extension) {
            if ($extension === 'Zend OPcache') {
                // Built in since PHP 8.5, so "php -n" lists it by its module name.
                $extension = 'opcache';
            }
            if (!is_string($extension) || preg_match('/\A[a-zA-Z0-9_-]{1,64}\z/', $extension) !== 1) {
                return null;
            }
            $safe[] = strtolower($extension);
        }
        $safe = array_values(array_unique($safe));
        sort($safe, SORT_STRING);

        return $safe;
    }

    private static function safeToken(string $value, int $maxLength): ?string
    {
        $value = trim($value);
        if ($value === '' || strlen($value) > $maxLength || preg_match('/[\x00-\x1F\x7F]/', $value) === 1) {
            return null;
        }

        return $value;
    }

    private static function safePackageArchitecture(string $value, bool $dpkg): ?string
    {
        $architecture = self::safeToken($value, 32);
        if ($architecture === null) {
            return null;
        }
        $pattern = $dpkg
            ? '/\A[a-z0-9][a-z0-9-]{0,31}\z/i'
            : '/\A[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,31}\z/';

        return preg_match($pattern, $architecture) === 1 ? $architecture : null;
    }

    private static function safePhpVersion(string $value): ?string
    {
        $value = trim($value);

        return preg_match('/\A[0-9]+\.[0-9]+\.[0-9]+(?:[A-Za-z][A-Za-z0-9.+-]{0,31})?\z/', $value) === 1
            ? $value
            : null;
    }

    private static function safeExecutablePath(string $path): ?string
    {
        $path = trim($path);
        if (str_ends_with($path, ' (deleted)')) {
            $path = substr($path, 0, -10);
        }
        if (strlen($path) > 512 || preg_match('~\A/(?:[A-Za-z0-9._+-]+/)*[A-Za-z0-9._+-]+\z~', $path) !== 1) {
            return null;
        }
        foreach (explode('/', trim($path, '/')) as $segment) {
            if ($segment === '.' || $segment === '..') {
                return null;
            }
        }

        return $path;
    }

    private static function isPhpPackageName(string $name): bool
    {
        return preg_match('/\A(?:php(?:[0-9.]*(?:-[a-z0-9.+-]+)?)?|libapache2-mod-php(?:[0-9.]*)|mod_php(?:[0-9.]*)|php-main)\z/i', $name) === 1;
    }

    private function addFact(string $key, mixed $value, string $sourceId): void
    {
        $id = 'fact.' . str_replace([' ', '/'], ['-', '.'], $key);
        if (strlen($id) > 128 || strlen($key) > 128) {
            return;
        }
        $this->facts[] = ['fact_id' => $id, 'key' => $key, 'value' => $value, 'source_id' => $sourceId];
    }

    private function addSource(string $kind, string $locator, ?string $content, ?string $digest = null): string
    {
        if (isset($this->sourceByLocator[$locator])) {
            return $this->sourceByLocator[$locator];
        }
        $sourceId = 'source.' . substr(hash('sha256', $locator), 0, 20);
        $digest ??= $content === null ? null : 'sha256:' . hash('sha256', $content);
        $this->sources[] = [
            'source_id' => $sourceId,
            'kind' => $kind,
            'locator' => HostText::cut(HostText::printable($locator), 256),
            'captured_at' => $this->observedAt,
            'captured_digest' => $digest,
            'current_digest' => $digest,
            'freshness' => $digest === null ? 'unknown' : 'fresh',
        ];
        $this->sourceByLocator[$locator] = $sourceId;

        return $sourceId;
    }

    private function sourceIdFor(string $locator): string
    {
        return $this->sourceByLocator[$locator] ?? $this->addSource('other', $locator, null);
    }

    private function readFile(string $absolutePath, int $maxBytes): ?string
    {
        $path = $this->path($absolutePath);
        $real = realpath($path);
        if ($real === false || !$this->withinRoot($real) || !is_file($real)) {
            return null;
        }
        $size = filesize($real);
        if (!is_int($size) || $size > $maxBytes) {
            return null;
        }
        $contents = @file_get_contents($real, false, null, 0, $maxBytes + 1);

        return is_string($contents) && strlen($contents) <= $maxBytes ? $contents : null;
    }

    private function isFile(string $absolutePath): bool
    {
        $real = realpath($this->path($absolutePath));

        return $real !== false && $this->withinRoot($real) && is_file($real);
    }

    private function path(string $absolutePath): string
    {
        if ($this->rootRealPath === DIRECTORY_SEPARATOR) {
            return $absolutePath;
        }

        return $this->rootRealPath . DIRECTORY_SEPARATOR . ltrim($absolutePath, DIRECTORY_SEPARATOR);
    }

    private function withinRoot(string $realPath): bool
    {
        if ($this->rootRealPath === DIRECTORY_SEPARATOR) {
            return str_starts_with($realPath, DIRECTORY_SEPARATOR);
        }

        return $realPath === $this->rootRealPath || str_starts_with($realPath, $this->rootRealPath . DIRECTORY_SEPARATOR);
    }
}
