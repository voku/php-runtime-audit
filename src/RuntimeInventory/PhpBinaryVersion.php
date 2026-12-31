<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\RuntimeInventory;

/**
 * Reads the version of a PHP binary from the file, for a host where the audit must not run it.
 *
 * Every PHP build holds the text of its X-Powered-By header with its PHP_VERSION, and the name of
 * its SAPI. The file is only read, never executed. It can lie, but so can the output of "php -v".
 */
final class PhpBinaryVersion
{
    private const MAX_BYTES = 67_108_864;
    private const CHUNK_BYTES = 1_048_576;
    /** Longer than each text that is searched, so none is missed where two chunks meet. */
    private const OVERLAP_BYTES = 128;
    /** The text behind "PHP/" up to its end, or its first 100 bytes, so that no second one stays unnoticed. */
    private const HEADER_PATTERN = '/X-Powered-By: PHP\/([^\x00]{100}|[^\x00]{0,99}(?=\x00))/';
    private const VERSION_PATTERN = '/\A[0-9]+\.[0-9]+\.[0-9]+[\x21-\x7E]{0,64}\z/';
    private const SAPI_NAMES = ['cli' => "Command Line Interface\0", 'fpm' => "FPM/FastCGI\0"];

    /**
     * @param 'cli'|'fpm' $kind
     *
     * @return array{version: string, sha256: string}|null null unless the file names exactly one version and this SAPI
     */
    public static function read(string $path, string $kind): ?array
    {
        if (!is_file($path)) {
            return null;
        }
        // 'n' (O_NONBLOCK): a FIFO swapped in after is_file() must not block open(2); fstat() below rejects it.
        $stream = @fopen($path, 'rbn');
        if ($stream === false) {
            return null;
        }
        try {
            $before = fstat($stream);
            if ($before === false || ($before['mode'] & 0170000) !== 0100000 || $before['size'] > self::MAX_BYTES) {
                return null;
            }
            $hash = hash_init('sha256');
            $versions = [];
            $sapiFound = false;
            $bytes = 0;
            $window = '';
            while (!feof($stream)) {
                $chunk = fread($stream, self::CHUNK_BYTES);
                if ($chunk === false || ($bytes += strlen($chunk)) > self::MAX_BYTES) {
                    return null;
                }
                hash_update($hash, $chunk);
                $window = substr($window, -self::OVERLAP_BYTES) . $chunk;
                if (preg_match_all(self::HEADER_PATTERN, $window, $matches) === false) {
                    return null;
                }
                foreach ($matches[1] as $version) {
                    $versions[$version] = true;
                }
                $sapiFound = $sapiFound || str_contains($window, self::SAPI_NAMES[$kind]);
            }
            if (preg_match('/X-Powered-By: PHP\/[^\x00]*\z/', $window) !== 0) {
                return null; // a text without an end, which the pattern above does not see
            }
            $after = fstat($stream);
            if (!$sapiFound || count($versions) !== 1 || !str_starts_with((string) self::firstBytes($stream), "\x7FELF")
                || $bytes !== $before['size'] || $after === false
                || $after['size'] !== $before['size'] || $after['mtime'] !== $before['mtime']) {
                return null;
            }

            $version = (string) array_key_first($versions);

            return preg_match(self::VERSION_PATTERN, $version) === 1 ? ['version' => $version, 'sha256' => hash_final($hash)] : null;
        } finally {
            fclose($stream);
        }
    }

    /** @param resource $stream */
    private static function firstBytes($stream): string|false
    {
        return rewind($stream) ? fread($stream, 4) : false;
    }
}
