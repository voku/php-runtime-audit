<?php

declare(strict_types=1);

/*
 * Read-only readiness probe for run-disposable-runtime-checks.sh, run inside the container.
 * Usage: php disposable-runtime-ready.php <proc root> <apache2|php-fpm> [pool ...]
 * Exits 0 when the web runtime is up; otherwise prints what is still missing and exits 1.
 *
 * The name of process 1 is not enough: apache2 carries it before mod_php is mapped and before the
 * first worker is forked, and php-fpm before its pool workers exist.
 */

/** @param list<string> $pools */
function missingForReadiness(string $proc, string $processName, array $pools): ?string
{
    $name = trim((string) @file_get_contents($proc . '/1/comm'));
    if ($name !== $processName) {
        return sprintf('process 1 is "%s", not "%s"', $name, $processName);
    }
    if ($processName === 'php-fpm') {
        $titles = [];
        foreach (glob($proc . '/[0-9]*/cmdline') ?: [] as $file) {
            // FPM pads the process title with NUL bytes.
            $titles[] = rtrim((string) @file_get_contents($file), "\0 ");
        }
        $workers = array_filter($titles, static fn(string $title): bool => str_starts_with($title, 'php-fpm: pool '));
        if ($workers === []) {
            return 'no PHP-FPM pool worker is running';
        }
        foreach ($pools as $pool) {
            if (!in_array('php-fpm: pool ' . $pool, $workers, true)) {
                return sprintf('PHP-FPM pool "%s" has no worker', $pool);
            }
        }

        return null;
    }
    if (!str_contains((string) @file_get_contents($proc . '/1/maps'), 'libphp')) {
        return 'process 1 has not mapped the Apache PHP module';
    }
    foreach (glob($proc . '/[0-9]*/status') ?: [] as $file) {
        $status = (string) @file_get_contents($file);
        if (preg_match('/^Name:\tapache2$/m', $status) !== 1 || preg_match('/^PPid:\t1$/m', $status) !== 1) {
            continue;
        }
        // Without SYS_PTRACE a worker's maps are unreadable; it was then forked from process 1,
        // whose module is mapped. A readable map must show the module.
        $maps = @file_get_contents(dirname($file) . '/maps');
        if ($maps === false || str_contains($maps, 'libphp')) {
            return null;
        }
    }

    return 'no Apache worker with the PHP module is running';
}

/** @var list<string> $argv */
if (!isset($argv[1], $argv[2]) || !in_array($argv[2], ['apache2', 'php-fpm'], true)) {
    fwrite(STDERR, "Expected a proc root and apache2 or php-fpm.\n");
    exit(2);
}
$reason = missingForReadiness($argv[1], $argv[2], array_slice($argv, 3));
if ($reason !== null) {
    echo $reason, "\n";
    exit(1);
}
