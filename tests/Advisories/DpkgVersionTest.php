<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests\Advisories;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpRuntimeAudit\Advisories\DpkgVersion;

final class DpkgVersionTest extends TestCase
{
    /** @return iterable<string, array{string, string, int}> */
    public static function orderedVersions(): iterable
    {
        yield 'ubuntu security revision is numeric, not lexical' => ['8.3.6-0ubuntu0.24.04.14', '8.3.6-0ubuntu0.24.04.13', 1];
        yield 'two-digit revision beats one-digit revision' => ['8.1.2-1ubuntu2.20', '8.1.2-1ubuntu2.9', 1];
        yield 'tilde sorts before the end of the version' => ['8.2.29-1~deb12u1', '8.2.29-1', -1];
        yield 'tilde sorts before a release candidate suffix' => ['1.0~rc1', '1.0', -1];
        yield 'debian security update ordering' => ['8.2.35-1~deb12u2', '8.2.35-1~deb12u1', 1];
        yield 'epoch wins over upstream' => ['1:1.0', '2.0', 1];
        yield 'letters sort before other characters' => ['1.0a', '1.0+', -1];
        yield 'leading zeros are ignored' => ['1.010', '1.10', 0];
        yield 'missing revision equals revision zero' => ['1.0', '1.0-0', 0];
        yield 'identical versions' => ['8.2.35-1~deb12u1', '8.2.35-1~deb12u1', 0];
        yield 'hyphen inside upstream with a revision' => ['1.0-beta-2', '1.0-beta-1', 1];
    }

    #[DataProvider('orderedVersions')]
    public function test_versions_follow_dpkg_ordering(string $left, string $right, int $expected): void
    {
        self::assertSame($expected, DpkgVersion::compare($left, $right));
        self::assertSame(-$expected, DpkgVersion::compare($right, $left));
    }

    /** @return iterable<string, array{string}> */
    public static function malformedVersions(): iterable
    {
        yield 'empty' => [''];
        yield 'not starting with a digit' => ['bad'];
        yield 'colon outside the epoch' => ['1.0:1'];
        yield 'empty epoch' => [':1.0'];
        yield 'trailing hyphen' => ['1.0-'];
        yield 'whitespace' => ['1.0 -1'];
    }

    #[DataProvider('malformedVersions')]
    public function test_malformed_versions_are_not_ordered(string $version): void
    {
        self::assertNull(DpkgVersion::compare($version, '1.0'));
        self::assertNull(DpkgVersion::compare('1.0', $version));
    }
}
