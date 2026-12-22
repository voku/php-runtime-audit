<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit;

/** The command names in usage texts, as the user has to type them. */
final class CommandLine
{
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
