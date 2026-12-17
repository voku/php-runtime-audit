<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Advisories;

/**
 * Debian package version ordering (deb-version(7)): epoch, then upstream version, then
 * revision, each part compared by dpkg's alternating non-digit/digit algorithm, where '~'
 * sorts before everything, even the end of the part, and letters sort before other characters.
 */
final class DpkgVersion
{
    /**
     * @return -1|0|1|null null when either version is not a well-formed dpkg version
     */
    public static function compare(string $left, string $right): ?int
    {
        $leftParts = self::split($left);
        $rightParts = self::split($right);
        if ($leftParts === null || $rightParts === null) {
            return null;
        }
        if ($leftParts[0] !== $rightParts[0]) {
            return $leftParts[0] < $rightParts[0] ? -1 : 1;
        }

        return self::comparePart($leftParts[1], $rightParts[1]) ?: self::comparePart($leftParts[2], $rightParts[2]);
    }

    /** @return array{int, string, string}|null */
    private static function split(string $version): ?array
    {
        if (preg_match('/\A(?:([0-9]{1,9}):)?([0-9][0-9A-Za-z.+~:-]*?)(?:-([0-9A-Za-z.+~]+))?\z/', $version, $matches) !== 1) {
            return null;
        }
        $upstream = $matches[2];
        // A colon belongs only to an epoch, and a hyphen in the upstream part requires a revision.
        if (str_contains($upstream, ':') || (str_contains($upstream, '-') && ($matches[3] ?? '') === '')) {
            return null;
        }

        return [(int) $matches[1], $upstream, $matches[3] ?? ''];
    }

    /** @return -1|0|1 */
    private static function comparePart(string $left, string $right): int
    {
        $leftLength = strlen($left);
        $rightLength = strlen($right);
        $i = 0;
        $j = 0;
        while ($i < $leftLength || $j < $rightLength) {
            while (($i < $leftLength && !ctype_digit($left[$i])) || ($j < $rightLength && !ctype_digit($right[$j]))) {
                $leftOrder = $i < $leftLength && !ctype_digit($left[$i]) ? self::order($left[$i]) : 0;
                $rightOrder = $j < $rightLength && !ctype_digit($right[$j]) ? self::order($right[$j]) : 0;
                if ($leftOrder !== $rightOrder) {
                    return $leftOrder < $rightOrder ? -1 : 1;
                }
                ++$i;
                ++$j;
            }
            while ($i < $leftLength && $left[$i] === '0') {
                ++$i;
            }
            while ($j < $rightLength && $right[$j] === '0') {
                ++$j;
            }
            $leftStart = $i;
            while ($i < $leftLength && ctype_digit($left[$i])) {
                ++$i;
            }
            $rightStart = $j;
            while ($j < $rightLength && ctype_digit($right[$j])) {
                ++$j;
            }
            $leftDigits = substr($left, $leftStart, $i - $leftStart);
            $rightDigits = substr($right, $rightStart, $j - $rightStart);
            if (strlen($leftDigits) !== strlen($rightDigits)) {
                return strlen($leftDigits) < strlen($rightDigits) ? -1 : 1;
            }
            $digits = strcmp($leftDigits, $rightDigits);
            if ($digits !== 0) {
                return $digits < 0 ? -1 : 1;
            }
        }

        return 0;
    }

    private static function order(string $character): int
    {
        if ($character === '~') {
            return -1;
        }

        return ctype_alpha($character) ? ord($character) : ord($character) + 256;
    }
}
