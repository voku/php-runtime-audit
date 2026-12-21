<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests\RuntimeInventory;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** The readiness probe of run-disposable-runtime-checks.sh, run against fake /proc trees. */
final class DisposableRuntimeReadyTest extends TestCase
{
    private const MODULE_MAP = "7f00-7f01 r-xp 00000000 08:01 1 /usr/lib/apache2/modules/libphp.so\n";
    private const OTHER_MAP = "7f00-7f01 r-xp 00000000 08:01 1 /usr/lib/libc.so.6\n";

    private string $proc;

    protected function setUp(): void
    {
        $this->proc = sys_get_temp_dir() . '/pra-ready-' . bin2hex(random_bytes(8));
        self::assertTrue(mkdir($this->proc, 0700));
    }

    protected function tearDown(): void
    {
        foreach (glob($this->proc . '/*/*') ?: [] as $file) {
            unlink($file);
        }
        foreach (glob($this->proc . '/*') ?: [] as $directory) {
            rmdir($directory);
        }
        rmdir($this->proc);
    }

    /** @return iterable<string, array{array<int, array<string, string>>, list<string>, string|null}> */
    public static function processTrees(): iterable
    {
        $apache = self::process('apache2', 0, ['maps' => self::MODULE_MAP]);
        $noWorker = 'no Apache worker with the PHP module is running';
        yield 'Apache: still the entrypoint shell' => [[1 => self::process('sh', 0)], ['apache2'], 'process 1 is "sh", not "apache2"'];
        yield 'Apache: module not mapped yet' => [[1 => self::process('apache2', 0, ['maps' => self::OTHER_MAP])], ['apache2'], 'process 1 has not mapped the Apache PHP module'];
        yield 'Apache: no worker yet, although the name is right' => [[1 => $apache], ['apache2'], $noWorker];
        yield 'Apache: another child is no worker' => [[1 => $apache, 7 => self::process('php', 1, ['maps' => self::MODULE_MAP])], ['apache2'], $noWorker];
        yield 'Apache: an apache2 process that is not a child of process 1' => [[1 => $apache, 7 => self::process('apache2', 5, ['maps' => self::MODULE_MAP])], ['apache2'], $noWorker];
        yield 'Apache: worker without the module' => [[1 => $apache, 7 => self::process('apache2', 1, ['maps' => self::OTHER_MAP])], ['apache2'], $noWorker];
        yield 'Apache: ready' => [[1 => $apache, 7 => self::process('apache2', 1, ['maps' => self::MODULE_MAP])], ['apache2'], null];
        // No maps file reads like one the kernel denies without SYS_PTRACE; root can read any fake file.
        yield 'Apache: ready, the maps of the worker cannot be read' => [[1 => $apache, 7 => self::process('apache2', 1)], ['apache2'], null];

        $master = self::process('php-fpm', 0, ['cmdline' => "php-fpm: master process (/usr/local/etc/php-fpm.conf)\0\0\0"]);
        $writer = self::process('php-fpm', 1, ['cmdline' => "php-fpm: pool writer\0\0\0\0"]);
        $reader = self::process('php-fpm', 1, ['cmdline' => "php-fpm: pool reader\0\0\0\0"]);
        yield 'FPM: master only' => [[1 => $master], ['php-fpm'], 'no PHP-FPM pool worker is running'];
        yield 'FPM: one named pool missing' => [[1 => $master, 7 => $writer], ['php-fpm', 'writer', 'reader'], 'PHP-FPM pool "reader" has no worker'];
        yield 'FPM: a longer pool name is another pool' => [[1 => $master, 7 => $writer], ['php-fpm', 'write'], 'PHP-FPM pool "write" has no worker'];
        yield 'FPM: ready, every named pool' => [[1 => $master, 7 => $writer, 8 => $reader], ['php-fpm', 'writer', 'reader'], null];
        yield 'FPM: ready, no pool named' => [[1 => $master, 7 => $writer], ['php-fpm'], null];
    }

    /**
     * @param array<int, array<string, string>> $processes
     * @param list<string> $arguments
     */
    #[DataProvider('processTrees')]
    public function test_the_probe_is_ready_only_when_the_web_runtime_is_up(array $processes, array $arguments, ?string $missing): void
    {
        foreach ($processes as $pid => $files) {
            self::assertTrue(mkdir($this->proc . '/' . $pid));
            foreach ($files as $name => $content) {
                self::assertNotFalse(file_put_contents($this->proc . '/' . $pid . '/' . $name, $content));
            }
        }

        self::assertSame($missing === null ? [0, ''] : [1, $missing], $this->probe([$this->proc, ...$arguments]));
    }

    public function test_an_unknown_process_name_is_a_usage_error_and_never_ready(): void
    {
        self::assertSame([2, 'Expected a proc root and apache2 or php-fpm.'], $this->probe([$this->proc, 'nginx']));
    }

    public function test_both_readiness_checks_of_the_script_use_the_probe(): void
    {
        $script = file_get_contents(dirname(__DIR__) . '/fixtures/runtime/run-disposable-runtime-checks.sh');
        self::assertIsString($script);
        self::assertSame(2, substr_count($script, 'wait_until_ready "$container" "$process_name" "${pools[@]}"'));
        self::assertStringNotContainsString('/proc/1/comm', $script, 'no loop accepts the process name on its own');
    }

    /**
     * @param array<string, string> $files
     * @return array<string, string>
     */
    private static function process(string $name, int $parent, array $files = []): array
    {
        return ['comm' => $name . "\n", 'status' => "Name:\t" . $name . "\nState:\tS (sleeping)\nPPid:\t" . $parent . "\n"] + $files;
    }

    /**
     * @param list<string> $arguments
     * @return array{int, string}
     */
    private function probe(array $arguments): array
    {
        $process = proc_open(
            [PHP_BINARY, dirname(__DIR__) . '/fixtures/runtime/disposable-runtime-ready.php', ...$arguments],
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
        );
        self::assertIsResource($process);
        // One short line at most, so reading the pipes in turn cannot block.
        $output = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);

        return [proc_close($process), trim($output)];
    }
}
