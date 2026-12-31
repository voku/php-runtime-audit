<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests\RuntimeInventory;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpRuntimeAudit\RuntimeInventory\PhpBinaryVersion;

final class PhpBinaryVersionTest extends TestCase
{
    private const CLI = "Command Line Interface\0";
    private const FPM = "FPM/FastCGI\0";
    private const CHUNK_BYTES = 1_048_576;

    private string $path;

    protected function setUp(): void
    {
        $this->path = sys_get_temp_dir() . '/pra-binary-' . bin2hex(random_bytes(8));
    }

    protected function tearDown(): void
    {
        if (file_exists($this->path)) {
            unlink($this->path);
        }
    }

    /** @return iterable<string, array{string, 'cli'|'fpm', string|null}> */
    public static function binaries(): iterable
    {
        $header = "X-Powered-By: PHP/8.4.29\0";

        yield 'CLI' => ["\x7FELF..." . self::CLI . $header, 'cli', '8.4.29'];
        yield 'PHP-FPM' => ["\x7FELF..." . $header . '...' . self::FPM, 'fpm', '8.4.29'];
        yield 'release candidate' => ["\x7FELF" . self::CLI . "X-Powered-By: PHP/8.6.0RC2\0", 'cli', '8.6.0RC2'];
        yield 'distribution suffix' => ["\x7FELF" . self::CLI . "X-Powered-By: PHP/7.4.33-1+deb11u5\0", 'cli', '7.4.33-1+deb11u5'];
        yield 'the same version twice' => ["\x7FELF" . self::CLI . $header . $header, 'cli', '8.4.29'];
        yield 'two versions' => ["\x7FELF" . self::CLI . $header . "X-Powered-By: PHP/8.4.28\0", 'cli', null];
        yield 'a second version that is none' => ["\x7FELF" . self::CLI . $header . "X-Powered-By: PHP/8.4.28 patched\0", 'cli', null];
        yield 'a second version that is too long' => ["\x7FELF" . self::CLI . $header . 'X-Powered-By: PHP/8.4.28' . str_repeat('x', 200) . "\0", 'cli', null];
        yield 'a second version without an end' => ["\x7FELF" . self::CLI . $header . 'X-Powered-By: PHP/8.4.28', 'cli', null];
        yield 'no version' => ["\x7FELF" . self::CLI . "PHP/8.4.29\0", 'cli', null];
        yield 'version without an end' => ["\x7FELF" . self::CLI . 'X-Powered-By: PHP/8.4.29', 'cli', null];
        yield 'version with a control character' => ["\x7FELF" . self::CLI . "X-Powered-By: PHP/8.4.29\n\0", 'cli', null];
        yield 'another SAPI' => ["\x7FELF" . "CGI/FastCGI\0" . $header, 'cli', null];
        yield 'PHP-FPM is no CLI' => ["\x7FELF" . self::FPM . $header, 'cli', null];
        yield 'CLI is no PHP-FPM' => ["\x7FELF" . self::CLI . $header, 'fpm', null];
        yield 'a script that names a version' => ["#!/bin/sh\n# " . self::CLI . $header, 'cli', null];
        yield 'empty file' => ['', 'cli', null];
    }

    /** @param 'cli'|'fpm' $kind */
    #[DataProvider('binaries')]
    public function test_a_version_needs_one_header_text_and_the_expected_sapi(string $content, string $kind, ?string $version): void
    {
        file_put_contents($this->path, $content);

        self::assertSame(
            $version === null ? null : ['version' => $version, 'sha256' => hash('sha256', $content)],
            PhpBinaryVersion::read($this->path, $kind),
        );
    }

    /** @return iterable<string, array{int}> */
    public static function offsetsAroundAChunk(): iterable
    {
        $length = strlen("X-Powered-By: PHP/8.4.29\0");
        foreach ([$length, $length - 1, 12, 1, 0] as $before) {
            yield $before . ' bytes before the end of a chunk' => [self::CHUNK_BYTES - $before];
        }
    }

    #[DataProvider('offsetsAroundAChunk')]
    public function test_a_text_across_two_chunks_is_found(int $offset): void
    {
        $header = "X-Powered-By: PHP/8.4.29\0";
        $versionLast = str_pad("\x7FELF" . self::CLI, $offset, 'x') . $header . str_repeat('y', 100);
        file_put_contents($this->path, $versionLast);
        self::assertSame(['version' => '8.4.29', 'sha256' => hash('sha256', $versionLast)], PhpBinaryVersion::read($this->path, 'cli'));

        $sapiLast = str_pad("\x7FELF" . $header, $offset, 'x') . self::CLI . str_repeat('y', 100);
        file_put_contents($this->path, $sapiLast);
        self::assertSame(['version' => '8.4.29', 'sha256' => hash('sha256', $sapiLast)], PhpBinaryVersion::read($this->path, 'cli'));
    }

    public function test_a_file_over_the_limit_is_not_read(): void
    {
        $content = "\x7FELF" . self::CLI . "X-Powered-By: PHP/8.4.29\0";
        file_put_contents($this->path, $content);
        $stream = fopen($this->path, 'r+b');
        self::assertIsResource($stream);
        self::assertTrue(ftruncate($stream, 67_108_865));
        fclose($stream);

        self::assertNull(PhpBinaryVersion::read($this->path, 'cli'));
    }

    public function test_only_a_regular_file_is_read(): void
    {
        self::assertNull(PhpBinaryVersion::read($this->path, 'cli'), 'missing');
        self::assertNull(PhpBinaryVersion::read(sys_get_temp_dir(), 'cli'), 'folder');
        if (function_exists('posix_mkfifo')) {
            self::assertTrue(posix_mkfifo($this->path, 0600));
            self::assertNull(PhpBinaryVersion::read($this->path, 'cli'), 'a pipe must not block the audit');
        }
    }

    public function test_the_php_that_runs_this_test_tells_its_own_version(): void
    {
        if (PHP_SAPI !== 'cli' || file_get_contents(PHP_BINARY, false, null, 0, 4) !== "\x7FELF") {
            self::markTestSkipped('This test needs a PHP CLI binary on Linux.');
        }

        self::assertSame(PHP_VERSION, PhpBinaryVersion::read(PHP_BINARY, 'cli')['version'] ?? null);
    }
}
