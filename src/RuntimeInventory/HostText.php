<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\RuntimeInventory;

/**
 * Names and values on the audited host are bytes in any encoding, but the report is JSON and JSON is
 * UTF-8. A byte that is not part of a valid UTF-8 character is shown as \xHH; all other text stays as
 * it is.
 *
 * Different text can look the same afterwards (the byte FC and the four characters \xFC), so compare
 * host text before it is made printable.
 */
final class HostText
{
    /**
     * @template T
     * @param T $value text, or data that holds text as values at any depth; array keys are not changed
     * @return T
     */
    public static function printable(mixed $value): mixed
    {
        if (is_array($value)) {
            $value = array_map(self::printable(...), $value);
        } elseif (is_string($value) && preg_match('//u', $value) !== 1) {
            $value = self::escapeInvalidBytes($value);
        }

        /** @var T $value */
        return $value;
    }

    /** Shortens printable text to at most this many bytes and never inside a character. */
    public static function cut(string $printable, int $maxBytes): string
    {
        $cut = substr($printable, 0, $maxBytes);
        while (preg_match('//u', $cut) !== 1) {
            $cut = substr($cut, 0, -1);
        }

        return $cut;
    }

    private static function escapeInvalidBytes(string $text): string
    {
        $printable = '';
        for ($offset = 0, $length = strlen($text); $offset < $length; $offset += $size) {
            $character = null;
            for ($size = 1; $size <= 4 && $character === null; ++$size) {
                $candidate = substr($text, $offset, $size);
                $character = preg_match('/\A.\z/us', $candidate) === 1 ? $candidate : null;
            }
            $size = $character === null ? 1 : strlen($character);
            $printable .= $character ?? sprintf('\x%02X', ord($text[$offset]));
        }

        return $printable;
    }
}
