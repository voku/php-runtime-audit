<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\RuntimeInventory;

/**
 * Reads the package list of Alpine, /lib/apk/db/installed, with the same rules as apk.
 *
 * A file that apk refuses must not become a list here either: without the record of a PHP package,
 * the PHP of that package would look like a build from upstream.
 */
final class ApkInstalledDatabase
{
    private const CHECKSUM = '(?:Q1[A-Za-z0-9+\/]{27}=|Q2[A-Za-z0-9+\/]{43}=)';
    private const OWNER_AND_MODE = '[0-9]+:[0-9]+:[0-7]+(?::' . self::CHECKSUM . ')?';

    private const NAME = '[^\x00-\x20\x7F@<>=~]+';
    private const VERSION = '[0-9]+(?:\.[0-9]+)*[a-z]?(?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)[0-9]*)*(?:~[0-9a-f]+)?(?:-r[0-9]+)?';

    /** Packages that this one replaces, such as "busybox<1.37.0-r5 icu". */
    private const REPLACES = '(?:' . self::NAME . '(?:[<>=~]+' . self::VERSION . ')?(?: +|(?=\z)))*+';

    /** One field: a letter, a colon and its value. */
    private const LINE = '/\A(?:[CZ]:' . self::CHECKSUM . '|[aM]:' . self::OWNER_AND_MODE
        . '|P:' . self::NAME . '|V:[0-9][A-Za-z0-9+_.~-]*'
        . '|[SIktq]:[0-9]+|f:[fsxS]*|r:' . self::REPLACES
        . '|[ABD-HJ-LNOQRTUWXYb-eg-jl-psu-z]:[^\x00-\x08\x0A-\x1F\x7F]*+)\z/';

    /** The fields of the package come first, with r, q, s and f at the end, then each folder (F, M) with its files (R, a, Z). */
    private const PACKAGE_FIELDS = 'ABCDEFGHIJKLNOPQSTUVWXYbcdefghijklmnopqrstuvwxyz';
    private const FIELDS_AFTER = [
        'r' => 'rqsfF', 'q' => 'rqsfF', 's' => 'rqsfF', 'f' => 'rqsfF',
        'F' => 'MRF', 'M' => 'RF', 'R' => 'aZRF', 'a' => 'ZRF', 'Z' => 'RF',
    ];

    /** @return string|null the lines that "apk info -v" prints, or null when the file is damaged */
    public static function packageListing(string $database): ?string
    {
        $packages = self::packages($database);

        return $packages === null ? null : implode('', array_map(static fn(array $package): string => $package[0] . "\n", $packages));
    }

    /**
     * The lines of packageListing() that stand for a virtual package, as "apk add --virtual .name" makes it:
     * its name starts with a dot and it has no folders and no files, so it cannot put a PHP on the system.
     * Another package never counts as one, also without files, and a damaged file names none.
     *
     * @return list<string>
     */
    public static function virtualPackageLines(string $database): array
    {
        $virtual = [];
        $other = [];
        foreach (self::packages($database) ?? [] as [$line, $isVirtual]) {
            if ($isVirtual) {
                $virtual[] = $line;
            } else {
                $other[] = $line;
            }
        }

        return array_values(array_diff($virtual, $other));
    }

    /** @return list<array{string, bool}>|null per record its "name-version" and whether it is virtual */
    private static function packages(string $database): ?array
    {
        if (!str_ends_with($database, "\n\n")) {
            return null;
        }
        $packages = [];
        foreach (explode("\n\n", substr($database, 0, -2)) as $record) {
            $previous = '';
            $package = [];
            $hasFiles = false;
            foreach (explode("\n", $record) as $line) {
                if (preg_match(self::LINE, $line) !== 1
                    || !str_contains(self::FIELDS_AFTER[$previous] ?? self::PACKAGE_FIELDS, $line[0])) {
                    return null;
                }
                $previous = $line[0];
                $hasFiles = $hasFiles || $previous === 'F' || $previous === 'R';
                if ($previous === 'C' || $previous === 'P' || $previous === 'V') {
                    if (isset($package[$previous])) {
                        return null;
                    }
                    $package[$previous] = substr($line, 2);
                }
            }
            if (!isset($package['C'], $package['P'], $package['V'])) {
                return null;
            }
            $packages[] = [$package['P'] . '-' . $package['V'], !$hasFiles && str_starts_with($package['P'], '.')];
        }

        return $packages;
    }
}
