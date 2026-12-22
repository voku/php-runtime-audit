<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit;

/** What the user typed, and the command names in usage texts as the user has to type them. */
final class CommandLine
{
    /** @return list<string> The arguments after the script name; empty if PHP does not pass any on. */
    public static function arguments(): array
    {
        $arguments = $_SERVER['argv'] ?? [];

        return is_array($arguments) ? array_values(array_filter(array_slice($arguments, 1), is_string(...))) : [];
    }

    /**
     * --help or -h wins in any position, so it is never taken for the value of another option.
     *
     * @param list<string> $arguments
     */
    public static function asksForHelp(array $arguments): bool
    {
        return array_intersect(['--help', '-h'], $arguments) !== [];
    }

    /** @param 'inventory'|'report'|'evidence'|'profile' $command */
    public static function command(string $command): string
    {
        // tools/build-phar.php defines the constant for the PHAR and the standalone executable.
        $program = defined('PHP_RUNTIME_AUDIT_PROGRAM') ? constant('PHP_RUNTIME_AUDIT_PROGRAM') : null;
        if (is_string($program)) {
            return $program . ' ' . $command;
        }

        return 'php bin/php-runtime-audit' . ($command === 'profile' ? '' : '-' . $command);
    }
}
