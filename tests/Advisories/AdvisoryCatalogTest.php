<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests\Advisories;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpRuntimeAudit\Advisories\AdvisoryCatalog;

/**
 * @phpstan-import-type AdvisoryDefinition from AdvisoryCatalog
 */
final class AdvisoryCatalogTest extends TestCase
{
    public function test_bundled_catalog_carries_the_november_upstream_thresholds(): void
    {
        $catalog = AdvisoryCatalog::load();
        $advisories = $this->byCve($catalog);
        $expected = ['8.2' => '8.2.36', '8.3' => '8.3.37', '8.4' => '8.4.28', '8.5' => '8.5.13', '8.6' => '8.6.0'];

        self::assertSame('2026-12-17', $catalog->asOf);
        foreach (['CVE-2026-115560', 'CVE-2026-126714'] as $cve) {
            self::assertArrayHasKey($cve, $advisories);
            self::assertSame($expected, $advisories[$cve]['fixed_upstream']);
            self::assertSame('2026-11-19', $advisories[$cve]['revision']);
            self::assertStringStartsWith('https://github.com/php/php-src/security/advisories/GHSA-', $advisories[$cve]['source_url']);
            // Vendor backports are sourced individually: Ubuntu's and Debian's here, those of RHEL and Alpine below.
            self::assertVendorRules(self::UBUNTU_NOVEMBER, self::DEBIAN_NOVEMBER, $advisories[$cve]);
        }
        // October advisories keep their own revisions and thresholds.
        self::assertSame('2026-10-21', $advisories['CVE-2026-109618']['revision']);
        self::assertSame('8.2.35', $advisories['CVE-2026-109618']['fixed_upstream']['8.2']);
    }

    /**
     * The first Ubuntu security build that lists the CVE in its changelog, per release.
     * noble ships php8.3; resolute and stonking ship php8.5.
     */
    private const UBUNTU_NOVEMBER = [
        'noble' => ['8.3.6-0ubuntu0.24.04.14', '2026-11-19'],
        'resolute' => ['8.5.4-0ubuntu1.6', '2026-11-19'],
        'stonking' => ['8.5.9-0ubuntu2.2', '2026-11-19'],
    ];

    /** As for November; the changelog of each build lists all 15 CVEs, published through USN-9888-1 on 2026-12-21. */
    private const UBUNTU_DECEMBER = [
        'noble' => ['8.3.6-0ubuntu0.24.04.15', '2026-12-17'],
        'resolute' => ['8.5.4-0ubuntu1.9', '2026-12-17'],
        'stonking' => ['8.5.9-0ubuntu2.5', '2026-12-17'],
    ];

    /**
     * The fixed build the Debian security tracker records per release, and the date it was announced:
     * bookworm's php8.2 through DLA-4916-1, trixie's php8.4 through DSA-6641-1, both on 2026-11-19.
     */
    private const DEBIAN_NOVEMBER = [
        'bookworm' => ['8.2.36-1~deb12u1', '2026-11-19'],
        'trixie' => ['8.4.28-1~deb13u1', '2026-11-19'],
    ];

    /**
     * As for November: bookworm's php8.2 through DLA-4993-1, trixie's php8.4 through DSA-6720-1, both on 2026-12-17.
     */
    private const DEBIAN_DECEMBER = [
        'bookworm' => ['8.2.37-1~deb12u1', '2026-12-17'],
        'trixie' => ['8.4.29-1~deb13u1', '2026-12-17'],
    ];

    /** Both advisories of October. */
    private const OCTOBER = [
        'CVE-2026-109618', 'CVE-2026-109619',
    ];

    /** The advisories of November with a fix for PHP 8.3. PHP 8.4 has one more, see below. */
    private const NOVEMBER_PHP83 = [
        'CVE-2026-115560', 'CVE-2026-126714', 'CVE-2026-129289', 'CVE-2026-129496',
        'CVE-2026-129481', 'CVE-2026-129291', 'CVE-2026-127960', 'CVE-2026-128064',
        'CVE-2026-128090', 'CVE-2026-15353', 'CVE-2026-129506', 'CVE-2026-129292',
        'CVE-2026-129538',
    ];

    /** The advisories of December that Red Hat's errata list. The other four are about the Apache module, PDO Firebird and ZTS builds, and Red Hat's CVE pages call RHEL 10 not affected. */
    private const DECEMBER_RHEL = [
        'CVE-2024-8928', 'CVE-2026-150739', 'CVE-2026-150387', 'CVE-2026-151070',
        'CVE-2026-151083', 'CVE-2026-150691', 'CVE-2026-150690', 'CVE-2026-150728',
        'CVE-2026-151055', 'CVE-2026-151056', 'CVE-2026-128988',
    ];

    /** @return iterable<string, array{string, string, array<string, string>, array<string, string>, array<string, array{string, string}>, array<string, array{string, string}>}> */
    public static function novemberAdvisories(): iterable
    {
        $all = ['8.2' => '8.2.36', '8.3' => '8.3.37', '8.4' => '8.4.28', '8.5' => '8.5.13', '8.6' => '8.6.0'];
        $ubuntu = self::UBUNTU_NOVEMBER;
        // Advisories without an 8.3 fix do not affect noble's php8.3, and its changelog does not list them.
        $ubuntuPhp85 = array_diff_key($ubuntu, ['noble' => true]);
        // The 2026-11-19 php8.5 builds left the patch out; the 2026-12-07 "SECURITY REGRESSION" builds carry it.
        $ubuntu129291 = ['noble' => $ubuntu['noble'], 'resolute' => ['8.5.4-0ubuntu1.8', '2026-12-07'], 'stonking' => ['8.5.9-0ubuntu2.4', '2026-12-07']];
        $debian = self::DEBIAN_NOVEMBER;
        // The tracker marks bookworm's php8.2 not affected where the advisory has no 8.2 fix.
        $debianPhp84 = array_diff_key($debian, ['bookworm' => true]);
        // Advisories that only affect PHP 8.5 have no Debian rule: neither release ships it.
        $debianNone = [];
        yield 'CVE-2026-129289' => ['CVE-2026-129289', 'qc49-hpvq-g2w6', $all, ['nginx fastcgi_keep_conn / Apache mod_proxy_fcgi enablereuse' => 'blocks-described-vector'], $ubuntu, $debian];
        yield 'CVE-2026-129496' => ['CVE-2026-129496', 'gr4f-wgx5-jpfv', $all, ['error_log' => 'partial'], $ubuntu, $debian];
        yield 'CVE-2026-129474' => ['CVE-2026-129474', '8mjj-2r7p-4hg2', ['8.5' => '8.5.13', '8.6' => '8.6.0'], ['zend.exception_ignore_args' => 'blocks-described-vector', 'fatal_error_backtraces' => 'blocks-described-vector'], $ubuntuPhp85, $debianNone];
        // GHSA-2fjv offers fatal_error_backtraces=0 only as a temporary workaround, so it stays partial.
        yield 'CVE-2026-129182' => ['CVE-2026-129182', '2fjv-p558-g82m', ['8.5' => '8.5.13', '8.6' => '8.6.0'], ['fatal_error_backtraces' => 'partial'], $ubuntuPhp85, $debianNone];
        yield 'CVE-2026-129481' => ['CVE-2026-129481', 'g3vh-838c-65v7', ['8.3' => '8.3.37', '8.4' => '8.4.28', '8.5' => '8.5.13', '8.6' => '8.6.0'], ['pm.max_requests' => 'partial'], $ubuntu, $debianPhp84];
        yield 'CVE-2026-129291' => ['CVE-2026-129291', 'jm4m-qfqx-967m', $all, ['catch_workers_output' => 'blocks-described-vector'], $ubuntu129291, $debian];
        yield 'CVE-2026-127960' => ['CVE-2026-127960', 'mmf9-xm3v-hg2x', $all, ['request_terminate_timeout' => 'partial'], $ubuntu, $debian];
        yield 'CVE-2026-128064' => ['CVE-2026-128064', 'f6gg-rchx-xw8j', $all, [], $ubuntu, $debian];
        yield 'CVE-2026-128090' => ['CVE-2026-128090', '68fq-fh7h-f8gr', $all, [], $ubuntu, $debian];
        yield 'CVE-2026-15353' => ['CVE-2026-15353', 'q23r-hr55-xmpg', $all, [], $ubuntu, $debian];
        yield 'CVE-2026-129506' => ['CVE-2026-129506', '4646-p932-gw34', $all, [], $ubuntu, $debian];
        yield 'CVE-2026-129501' => ['CVE-2026-129501', 'x8r7-mg3g-74hg', ['8.4' => '8.4.28', '8.5' => '8.5.13', '8.6' => '8.6.0'], [], $ubuntuPhp85, $debianPhp84];
        yield 'CVE-2026-129438' => ['CVE-2026-129438', 'mg3p-mxj9-g2mm', ['8.5' => '8.5.13', '8.6' => '8.6.0'], [], $ubuntuPhp85, $debianNone];
        yield 'CVE-2026-129292' => ['CVE-2026-129292', '3mg3-cr28-46gc', $all, ['pm.status_path' => 'blocks-described-vector'], $ubuntu, $debian];
        yield 'CVE-2026-129538' => ['CVE-2026-129538', '5j3f-64r7-f564', $all, ['cgi.fix_pathinfo' => 'blocks-described-vector'], $ubuntu, $debian];
    }

    /**
     * @param array<string, string> $expectedFixed
     * @param array<string, string> $expectedMitigations setting => effect, exactly as the GHSA supports it
     * @param array<string, array{string, string}> $expectedUbuntu release => [fixed build, changelog date]
     * @param array<string, array{string, string}> $expectedDebian release => [fixed build, announcement date]
     */
    #[DataProvider('novemberAdvisories')]
    public function test_bundled_catalog_carries_the_verified_november_advisory(string $cve, string $ghsa, array $expectedFixed, array $expectedMitigations, array $expectedUbuntu, array $expectedDebian): void
    {
        $advisories = $this->byCve(AdvisoryCatalog::load());

        self::assertArrayHasKey($cve, $advisories);
        $advisory = $advisories[$cve];
        self::assertSame('https://github.com/php/php-src/security/advisories/GHSA-' . $ghsa, $advisory['source_url']);
        self::assertSame('2026-11-19', $advisory['revision']);
        // 8.2 to 8.5 exactly as the GHSA lists them, without an unfixed 8.1 and branch-limited where stated;
        // 8.6 from the ChangeLog section of 8.6.0, which names all 17 GHSAs.
        self::assertSame($expectedFixed, $advisory['fixed_upstream']);
        // Vendor backports are sourced individually: Ubuntu's from each build's changelog, Debian's from the tracker.
        self::assertVendorRules($expectedUbuntu, $expectedDebian, $advisory);
        // Each mitigation is pinned: "blocks-described-vector" only where the GHSA says the setting removes the path.
        $mitigations = [];
        foreach ($advisory['mitigations'] as $mitigation) {
            self::assertSame($advisory['source_url'], $mitigation['source_url']);
            $mitigations[$mitigation['setting']] = $mitigation['effect'];
        }
        self::assertSame($expectedMitigations, $mitigations);
    }

    public function test_bundled_catalog_lists_every_2026_11_19_advisory_once(): void
    {
        $catalog = AdvisoryCatalog::load();
        $november = array_filter($catalog->advisories, static fn(array $advisory): bool => $advisory['revision'] === '2026-11-19');

        self::assertCount(17, $november);
        self::assertCount(34, $catalog->advisories);
        // One entry per CVE and one per GHSA: no advisory is listed twice under another id.
        self::assertCount(34, array_unique(array_column($catalog->advisories, 'cve')));
        self::assertCount(34, array_unique(array_column($catalog->advisories, 'source_url')));
        self::assertCount(17, array_unique(array_column($november, 'source_url')));
    }

    /** @return iterable<string, array{0: string, 1: string, 2?: array<string, array{string, string}>}> */
    public static function decemberAdvisories(): iterable
    {
        // In the order of the PHP 8 ChangeLog sections for 8.2.37 and 8.3.38; the same 15 fixes are listed for
        // 8.4.29, 8.5.14 and 8.6.1, released together per the php.net announcement of 2026-12-17. The GHSA pages,
        // read on 2026-12-30, name the same CVE ids and releases. Mitigations: the PHP settings that a page names.
        yield 'CVE-2026-151113' => ['CVE-2026-151113', '6mvj-rw88-vq2q'];
        yield 'CVE-2026-150630' => ['CVE-2026-150630', 'q3c8-9r63-7m6r', [
            'ignore_user_abort' => ['partial', '1 (removes only the trigger where the client closes the connection)'],
        ]];
        // Recorded as upstream published it, although the id carries a 2024 prefix.
        yield 'CVE-2024-8928' => ['CVE-2024-8928', '626f-5vcj-8h2p', [
            'file_uploads' => ['partial', '0 where uploads are not needed'],
            'post_max_size' => ['partial', 'well below memory_limit, and the request body limit of the web server too (reduces the exposure to the memory exhaustion trigger)'],
            'upload_tmp_dir' => ['partial', 'dedicated storage (limits the effect on other services)'],
            'sys_temp_dir' => ['partial', 'dedicated storage where appropriate (limits the effect on other services)'],
        ]];
        yield 'CVE-2026-150739' => ['CVE-2026-150739', '2cjx-4p9f-p5vq', [
            'max_execution_time' => ['partial', 'more than 0 (limits the CPU time only on non-thread-safe builds on Unix-like systems; php.ini does not change it for the PHP command line)'],
        ]];
        yield 'CVE-2026-150387' => ['CVE-2026-150387', 'q8fm-p8fx-h6r6'];
        yield 'CVE-2026-151070' => ['CVE-2026-151070', '2pc2-jj6q-5rph'];
        yield 'CVE-2026-151083' => ['CVE-2026-151083', '588p-2r25-9crr'];
        // "removes the issue": either of the two JIT settings alone is enough.
        yield 'CVE-2026-150691' => ['CVE-2026-150691', '72xx-jh52-448m', [
            'opcache.jit' => ['blocks-described-vector', 'disable'],
            'opcache.jit_buffer_size' => ['blocks-described-vector', '0'],
            'emergency_restart_threshold' => ['partial', 'set together with emergency_restart_interval, so PHP-FPM restarts by itself once workers crash (clears the stale data only then)'],
        ]];
        // "avoids the affected shared-cache path".
        yield 'CVE-2026-150690' => ['CVE-2026-150690', '846w-7xwm-8x7c', [
            'opcache.enable' => ['blocks-described-vector', '0 in the server configuration'],
        ]];
        yield 'CVE-2026-151112' => ['CVE-2026-151112', 'jh9v-8282-q3w8'];
        // session.use_strict_mode=0 is left out: the page itself does not recommend it as a general workaround.
        yield 'CVE-2026-150728' => ['CVE-2026-150728', '8mvj-9vcm-2r68'];
        yield 'CVE-2026-151055' => ['CVE-2026-151055', 'm3cq-rxj5-32q9'];
        yield 'CVE-2026-151056' => ['CVE-2026-151056', '2j6r-mvv5-p6pf'];
        yield 'CVE-2026-128988' => ['CVE-2026-128988', '8w5p-3fr7-83xp', [
            'mail.force_extra_parameters' => ['partial', 'a fixed value set by the administrator (covers only the fifth argument of mail())'],
        ]];
        yield 'CVE-2026-150185' => ['CVE-2026-150185', 'm3cg-vcm6-v2vc'];
    }

    /** @param array<string, array{string, string}> $expectedMitigations setting => [effect, value] */
    #[DataProvider('decemberAdvisories')]
    public function test_bundled_catalog_carries_the_december_advisory(string $cve, string $ghsa, array $expectedMitigations = []): void
    {
        $advisories = $this->byCve(AdvisoryCatalog::load());

        self::assertArrayHasKey($cve, $advisories);
        $advisory = $advisories[$cve];
        self::assertSame('https://github.com/php/php-src/security/advisories/GHSA-' . $ghsa, $advisory['source_url']);
        self::assertSame('2026-12-17', $advisory['revision']);
        // Every supported branch, 8.6 included.
        self::assertSame(['8.2' => '8.2.37', '8.3' => '8.3.38', '8.4' => '8.4.29', '8.5' => '8.5.14', '8.6' => '8.6.1'], $advisory['fixed_upstream']);
        self::assertSame($expectedMitigations, array_map(
            static fn(array $mitigation): array => [$mitigation['effect'], $mitigation['value']],
            array_column($advisory['mitigations'], null, 'setting'),
        ));
        self::assertSame(
            array_fill(0, count($expectedMitigations), $advisory['source_url']),
            array_column($advisory['mitigations'], 'source_url'),
        );
        self::assertVendorRules(self::UBUNTU_DECEMBER, self::DEBIAN_DECEMBER, $advisory);
    }

    public function test_bundled_catalog_appends_every_2026_12_17_advisory_once_in_changelog_order(): void
    {
        $catalog = AdvisoryCatalog::load();
        $december = array_values(array_filter($catalog->advisories, static fn(array $advisory): bool => $advisory['revision'] === '2026-12-17'));

        self::assertSame($december, array_slice($catalog->advisories, 19));
        self::assertSame(
            array_map(static fn(array $row): string => $row[0], array_values(iterator_to_array(self::decemberAdvisories()))),
            array_column($december, 'cve'),
        );
    }

    /** @return iterable<string, array{string, string, string, array<string, array{string, string, list<string>}>}> */
    public static function rhelAndAlpineBuilds(): iterable
    {
        $rhel = 'https://access.redhat.com/errata/RHSA-2026:';
        $november = [...self::NOVEMBER_PHP83, 'CVE-2026-129501'];
        $december = [...self::DECEMBER_RHEL, 'CVE-2026-151113', 'CVE-2026-150630', 'CVE-2026-151112', 'CVE-2026-150185'];
        // Read on 2026-12-30: the CVE list, the build and the release date of each erratum. One rule per PHP release is
        // enough, because the evaluator compares only that. So the other errata have no rule: RHSA-2026:98609 for 10.3,
        // and those of extended support. AdvisoryEvaluatorTest checks the builds of all of them.
        yield 'RHEL 10 php' => ['rhel', '10', 'php', [
            '8.3.36-1.el10_2' => [$rhel . '87070', '2026-10-21', self::OCTOBER],
            '8.3.37-1.el10_3' => [$rhel . '102300', '2026-11-23', self::NOVEMBER_PHP83],
            '8.3.38-1.el10_3' => [$rhel . '118123', '2026-12-17', self::DECEMBER_RHEL],
        ]];
        yield 'RHEL 10 php8.4' => ['rhel', '10', 'php8.4', [
            '8.4.27-1.el10_2' => [$rhel . '87071', '2026-10-21', self::OCTOBER],
            '8.4.28-1.el10_3' => [$rhel . '100821', '2026-11-20', $november],
            '8.4.29-1.el10_3' => [$rhel . '118126', '2026-12-17', self::DECEMBER_RHEL],
        ]];
        // Read on 2026-12-30: secdb lists the first fixed build per CVE. It has no date per entry, so the revision is
        // the date of the file. The two php82 rules are from an earlier reading.
        $alpine = static fn(string $release): string => 'https://secdb.alpinelinux.org/v' . $release . '/community.json';
        yield 'Alpine 3.21 php82' => ['alpine', '3.21', 'php82', ['8.2.35-r0' => [$alpine('3.21'), '2026-10-22', self::OCTOBER]]];
        yield 'Alpine 3.22 php82' => ['alpine', '3.22', 'php82', ['8.2.35-r0' => [$alpine('3.22'), '2026-10-23', self::OCTOBER]]];
        yield 'Alpine 3.22 php83' => ['alpine', '3.22', 'php83', ['8.3.36-r0' => [$alpine('3.22'), '2026-12-04', self::OCTOBER]]];
        yield 'Alpine 3.22 php84' => ['alpine', '3.22', 'php84', ['8.4.27-r0' => [$alpine('3.22'), '2026-12-04', self::OCTOBER]]];
        yield 'Alpine 3.23 php83' => ['alpine', '3.23', 'php83', ['8.3.36-r0' => [$alpine('3.23'), '2026-12-18', self::OCTOBER]]];
        yield 'Alpine 3.23 php84' => ['alpine', '3.23', 'php84', ['8.4.27-r0' => [$alpine('3.23'), '2026-12-18', self::OCTOBER]]];
        yield 'Alpine 3.23 php85' => ['alpine', '3.23', 'php85', ['8.5.12-r0' => [$alpine('3.23'), '2026-12-18', self::OCTOBER]]];
        yield 'Alpine 3.24 php83' => ['alpine', '3.24', 'php83', [
            '8.3.36-r0' => [$alpine('3.24'), '2026-12-28', self::OCTOBER],
            '8.3.37-r0' => [$alpine('3.24'), '2026-12-28', self::NOVEMBER_PHP83],
        ]];
        yield 'Alpine 3.24 php84' => ['alpine', '3.24', 'php84', [
            '8.4.27-r0' => [$alpine('3.24'), '2026-12-28', self::OCTOBER],
            '8.4.28-r0' => [$alpine('3.24'), '2026-12-28', $november],
            '8.4.29-r0' => [$alpine('3.24'), '2026-12-28', $december],
        ]];
        yield 'Alpine 3.24 php85' => ['alpine', '3.24', 'php85', [
            '8.5.12-r0' => [$alpine('3.24'), '2026-12-28', self::OCTOBER],
            '8.5.13-r0' => [$alpine('3.24'), '2026-12-28', $november],
        ]];
        // Read on 2026-12-31.
        yield 'Alpine 3.25 php83' => ['alpine', '3.25', 'php83', [
            '8.3.36-r0' => [$alpine('3.25'), '2026-12-28', self::OCTOBER],
            '8.3.37-r0' => [$alpine('3.25'), '2026-12-28', self::NOVEMBER_PHP83],
            '8.3.38-r0' => [$alpine('3.25'), '2026-12-28', $december],
        ]];
        yield 'Alpine 3.25 php84' => ['alpine', '3.25', 'php84', [
            '8.4.27-r0' => [$alpine('3.25'), '2026-12-28', self::OCTOBER],
            '8.4.28-r0' => [$alpine('3.25'), '2026-12-28', $november],
            '8.4.29-r0' => [$alpine('3.25'), '2026-12-28', $december],
        ]];
        yield 'Alpine 3.25 php85' => ['alpine', '3.25', 'php85', [
            '8.5.12-r0' => [$alpine('3.25'), '2026-12-28', self::OCTOBER],
            '8.5.13-r0' => [$alpine('3.25'), '2026-12-28', $november],
            '8.5.14-r0' => [$alpine('3.25'), '2026-12-28', $december],
        ]];
    }

    /** @param array<string, array{string, string, list<string>}> $expected fixed build => [source, revision, CVEs] */
    #[DataProvider('rhelAndAlpineBuilds')]
    public function test_bundled_catalog_carries_the_fixed_builds_of_rhel_and_alpine(string $vendor, string $release, string $package, array $expected): void
    {
        $names = $vendor === 'rhel'
            ? [$package, $package . '-cli', $package . '-fpm', $package . '-common']
            : [$package, $package . '-fpm'];
        $actual = [];
        foreach (AdvisoryCatalog::load()->advisories as $advisory) {
            foreach ($advisory['vendor_rules'] as $rule) {
                if ($rule['vendor'] !== $vendor || $rule['release'] !== $release || $rule['package_names'][0] !== $package) {
                    continue;
                }
                self::assertSame($names, $rule['package_names']);
                $build = $rule['fixed_version'];
                self::assertMatchesRegularExpression('/-(?:r0|1\.el10_[0-9]+)\z/', $build, 'A build after the first of its PHP release needs a comparison of build numbers, which the evaluator does not have for RHEL and Alpine.');
                $actual[$build] ??= [$rule['source_url'], $rule['revision'], []];
                self::assertSame([$actual[$build][0], $actual[$build][1]], [$rule['source_url'], $rule['revision']]);
                $actual[$build][2][] = $advisory['cve'];
            }
        }
        foreach ([&$actual, &$expected] as &$builds) {
            ksort($builds);
            foreach ($builds as &$build) {
                sort($build[2]);
            }
            unset($build);
        }
        unset($builds);

        self::assertSame($expected, $actual);
        self::assertSame(array_unique(array_merge(...array_column($expected, 2))), array_merge(...array_column($expected, 2)), 'one rule per advisory');
    }

    public function test_bundled_catalog_has_no_other_rhel_or_alpine_package(): void
    {
        $actual = [];
        foreach (AdvisoryCatalog::load()->advisories as $advisory) {
            foreach ($advisory['vendor_rules'] as $rule) {
                if (in_array($rule['vendor'], ['rhel', 'alpine'], true)) {
                    $actual[] = implode(' ', [$rule['vendor'], $rule['release'], $rule['package_names'][0]]);
                }
            }
        }
        $expected = array_map(static fn(array $row): string => implode(' ', array_slice($row, 0, 3)), array_values(iterator_to_array(self::rhelAndAlpineBuilds())));

        self::assertEqualsCanonicalizing($expected, array_values(array_unique($actual)));
    }

    public function test_cve_126714_upload_progress_mitigation_is_only_partial(): void
    {
        $advisory = $this->byCve(AdvisoryCatalog::load())['CVE-2026-126714'];

        self::assertNotSame([], $advisory['mitigations']);
        foreach ($advisory['mitigations'] as $mitigation) {
            self::assertSame('partial', $mitigation['effect']);
        }
    }

    /** @return iterable<string, array{string, string}> */
    public static function acceptedBranches(): iterable
    {
        yield 'supported branch' => ['8.4', '8.4.28'];
        yield 'new GA branch' => ['8.6', '8.6.0'];
        yield 'future major' => ['9.0', '9.0.1'];
        yield 'two-digit minor' => ['8.10', '8.10.3'];
    }

    #[DataProvider('acceptedBranches')]
    public function test_branch_support_is_data_driven(string $branch, string $version): void
    {
        $catalog = $this->loadWithFixedUpstream([$branch => $version]);

        self::assertSame([$branch => $version], $catalog->advisories[0]['fixed_upstream']);
    }

    /** @return iterable<string, array{array<mixed>}> */
    public static function rejectedBranches(): iterable
    {
        yield 'version on another branch' => [['8.5' => '8.6.0']];
        yield 'prefix-only branch match' => [['8.1' => '8.10.0']];
        yield 'pre-release is not a fixed release' => [['8.6' => '8.6.0RC1']];
        yield 'patch-level branch key' => [['8.6.0' => '8.6.0']];
        yield 'leading zero major' => [['08.6' => '08.6.0']];
        yield 'leading zero minor' => [['8.06' => '8.06.1']];
        yield 'leading zero patch' => [['8.4' => '8.4.028']];
        yield 'list instead of map' => [['8.6.0']];
    }

    /** @param array<mixed> $fixedUpstream */
    #[DataProvider('rejectedBranches')]
    public function test_inconsistent_branch_entries_are_rejected(array $fixedUpstream): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->loadWithFixedUpstream($fixedUpstream);
    }

    public function test_bundled_catalog_holds_the_php_net_security_support_dates(): void
    {
        $catalog = AdvisoryCatalog::load();

        // php.net/eol.php (5.6 to 8.1) and php.net/supported-versions.php (8.2 to 8.6), read on 2026-12-30.
        self::assertSame([
            '5.6' => '2018-12-31',
            '7.0' => '2019-01-10',
            '7.1' => '2019-12-01',
            '7.2' => '2020-11-30',
            '7.3' => '2021-12-06',
            '7.4' => '2022-11-28',
            '8.0' => '2023-11-26',
            '8.1' => '2025-12-31',
            '8.2' => '2026-12-31',
            '8.3' => '2027-12-31',
            '8.4' => '2028-12-31',
            '8.5' => '2029-12-31',
            '8.6' => '2030-12-31',
        ], $catalog->securitySupportUntil);
        foreach ($catalog->advisories as $advisory) {
            self::assertSame([], array_diff_key($advisory['fixed_upstream'], $catalog->securitySupportUntil), 'Every branch with a fix has a support date.');
        }
        $json = file_get_contents(AdvisoryCatalog::defaultPath());
        self::assertIsString($json);
        $data = json_decode($json, true, 32, JSON_THROW_ON_ERROR);
        self::assertIsArray($data);
        self::assertIsArray($data['php_branch_support'] ?? null);
        self::assertSame(['https://www.php.net/eol.php', 'https://www.php.net/supported-versions.php'], $data['php_branch_support']['source_urls'] ?? null);
    }

    public function test_a_catalog_without_support_dates_still_loads(): void
    {
        self::assertSame([], $this->loadAdvisories([$this->advisory(0, 'https://example.invalid/advisory')])->securitySupportUntil);
    }

    /** @return iterable<string, array{mixed}> */
    public static function rejectedBranchSupport(): iterable
    {
        $sources = ['https://www.php.net/eol.php'];
        yield 'not a map' => ['8.2'];
        yield 'null' => [null];
        yield 'no dates' => [['source_urls' => $sources]];
        yield 'dates as a list' => [['source_urls' => $sources, 'security_support_until' => ['2026-12-31']]];
        yield 'patch-level branch' => [['source_urls' => $sources, 'security_support_until' => ['8.2.1' => '2026-12-31']]];
        yield 'leading zero branch' => [['source_urls' => $sources, 'security_support_until' => ['8.02' => '2026-12-31']]];
        yield 'impossible date' => [['source_urls' => $sources, 'security_support_until' => ['8.2' => '2026-02-30']]];
        yield 'date with time' => [['source_urls' => $sources, 'security_support_until' => ['8.2' => '2026-12-31T00:00:00Z']]];
        yield 'date with a line break' => [['source_urls' => $sources, 'security_support_until' => ['8.2' => "2026-12-31\n"]]];
        yield 'date is not text' => [['source_urls' => $sources, 'security_support_until' => ['8.2' => 20261231]]];
        yield 'no source' => [['security_support_until' => ['8.2' => '2026-12-31']]];
        yield 'empty source list' => [['source_urls' => [], 'security_support_until' => ['8.2' => '2026-12-31']]];
        yield 'source is not https' => [['source_urls' => ['http://www.php.net/eol.php'], 'security_support_until' => ['8.2' => '2026-12-31']]];
    }

    #[DataProvider('rejectedBranchSupport')]
    public function test_malformed_support_dates_are_rejected(mixed $support): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->loadAdvisories([$this->advisory(0, 'https://example.invalid/advisory')], ['php_branch_support' => $support]);
    }

    public function test_bundled_catalog_stays_within_its_report_limits(): void
    {
        $catalog = AdvisoryCatalog::load();
        $urls = [];
        $facts = 1;
        foreach ($catalog->advisories as $advisory) {
            $urls[$advisory['source_url']] = true;
            foreach ([...$advisory['mitigations'], ...$advisory['vendor_rules']] as $entry) {
                $urls[$entry['source_url']] = true;
            }
            $facts += 2 + (int) ($advisory['not_affected_upstream'] !== null) + count($advisory['mitigations']);
        }

        self::assertLessThanOrEqual(AdvisoryCatalog::MAX_DISTINCT_SOURCE_URLS, count($urls));
        self::assertLessThanOrEqual(AdvisoryCatalog::MAX_CATALOG_FACTS, $facts);
    }

    public function test_distinct_source_urls_are_capped_including_mitigation_and_vendor_rule_sources(): void
    {
        // 32 advisories x (main + mitigation + vendor rule) = 96 distinct URLs: accepted.
        self::assertCount(32, $this->loadWithDistinctSources(32)->advisories);

        // One more advisory adds three more distinct URLs: rejected at load time.
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('distinct source URLs');
        $this->loadWithDistinctSources(33);
    }

    public function test_catalog_level_facts_are_capped(): void
    {
        // 1 catalog fact + 51 advisories x (2 + 3 mitigations) = 256 facts: accepted.
        self::assertCount(51, $this->loadWithMitigationCount(51, 3)->advisories);

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('catalog facts');
        $this->loadWithMitigationCount(52, 3);
    }

    public function test_the_unaffected_branches_of_an_advisory_count_as_one_catalog_fact(): void
    {
        $mitigation = ['setting' => 'x', 'value' => 'y', 'effect' => 'partial', 'source_url' => 'https://example.invalid/advisory'];
        $advisory = fn(int $index): array => [
            ...$this->advisory($index, 'https://example.invalid/advisory'),
            'not_affected_upstream' => ['branches' => ['8.2', '8.3'], 'statement' => 'Not there.'],
            'mitigations' => [$mitigation, $mitigation],
        ];
        // 1 catalog fact + 51 advisories x (2 + 1 + 2 mitigations) = 256 facts: accepted.
        self::assertCount(51, $this->loadAdvisories(array_map($advisory, range(1, 51)))->advisories);

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('catalog facts');
        $this->loadAdvisories(array_map($advisory, range(1, 52)));
    }

    public function test_bundled_catalog_names_the_php_branches_that_an_advisory_does_not_affect(): void
    {
        $catalog = AdvisoryCatalog::load();
        $unaffected = [];
        foreach ($catalog->advisories as $advisory) {
            if ($advisory['not_affected_upstream'] !== null) {
                $unaffected[$advisory['cve']] = $advisory['not_affected_upstream']['branches'];
            }
            // Every supported branch has an answer. PHP 8.6 came after the advisories of October.
            $answered = [...array_keys($advisory['fixed_upstream']), ...($advisory['not_affected_upstream']['branches'] ?? [])];
            sort($answered);
            self::assertSame(['8.2', '8.3', '8.4', '8.5', ...($advisory['revision'] === '2026-10-21' ? [] : ['8.6'])], array_map(strval(...), $answered), $advisory['cve']);
        }

        // The affected versions of the GHSA pages, read on 2026-12-31.
        self::assertSame([
            'CVE-2026-129474' => ['8.2', '8.3', '8.4'],
            'CVE-2026-129182' => ['8.2', '8.3', '8.4'],
            'CVE-2026-129481' => ['8.2'],
            'CVE-2026-129501' => ['8.2', '8.3'],
            'CVE-2026-129438' => ['8.2', '8.3', '8.4'],
        ], $unaffected);
    }

    /** @return iterable<string, array{mixed}> */
    public static function rejectedUnaffectedBranches(): iterable
    {
        yield 'null' => [null];
        yield 'only branches' => [['branches' => ['8.2']]];
        yield 'only a statement' => [['statement' => 'Not there.']];
        yield 'no branch' => [['branches' => [], 'statement' => 'Not there.']];
        yield 'branches as a map' => [['branches' => ['8.2' => '8.2'], 'statement' => 'Not there.']];
        yield 'a branch with a fix' => [['branches' => ['8.4'], 'statement' => 'Not there.']];
        yield 'a branch twice' => [['branches' => ['8.2', '8.2'], 'statement' => 'Not there.']];
        yield 'a patch release' => [['branches' => ['8.2.1'], 'statement' => 'Not there.']];
        yield 'a leading zero' => [['branches' => ['8.02'], 'statement' => 'Not there.']];
        yield 'a number' => [['branches' => [8.2], 'statement' => 'Not there.']];
        yield 'an empty statement' => [['branches' => ['8.2'], 'statement' => ' ']];
        yield 'a statement that is too long' => [['branches' => ['8.2'], 'statement' => str_repeat('a', 257)]];
        yield 'a statement that is no text' => [['branches' => ['8.2'], 'statement' => 1]];
    }

    #[DataProvider('rejectedUnaffectedBranches')]
    public function test_malformed_unaffected_branches_are_rejected(mixed $entry): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Unaffected-branch entry');
        $this->loadAdvisories([[...$this->advisory(0, 'https://example.invalid/advisory'), 'not_affected_upstream' => $entry]]);
    }

    public function test_bundled_settings_name_the_php_version_and_the_kinds_of_php_that_can_use_them(): void
    {
        $limits = [];
        foreach (AdvisoryCatalog::load()->advisories as $advisory) {
            foreach ($advisory['mitigations'] as $mitigation) {
                if ($mitigation['php_since'] !== null || $mitigation['sapis'] !== []) {
                    $limits[$mitigation['setting']][] = [$advisory['cve'], $mitigation['php_since'], $mitigation['sapis']];
                }
            }
        }
        ksort($limits);

        // The versions are those of the PHP manual ("Available as of"), read on 2026-12-31.
        self::assertSame([
            'catch_workers_output' => [['CVE-2026-129291', null, ['fpm']]],
            'cgi.fix_pathinfo' => [['CVE-2026-129538', null, ['cgi']]],
            'emergency_restart_threshold' => [['CVE-2026-150691', null, ['fpm']]],
            'fatal_error_backtraces' => [['CVE-2026-109619', '8.5', []], ['CVE-2026-129474', '8.5', []], ['CVE-2026-129182', '8.5', []]],
            'ignore_user_abort' => [['CVE-2026-150630', null, ['apache']]],
            'nginx fastcgi_keep_conn / Apache mod_proxy_fcgi enablereuse' => [['CVE-2026-129289', null, ['fpm']]],
            'opcache.jit' => [['CVE-2026-150691', '8.0', []]],
            'opcache.jit_buffer_size' => [['CVE-2026-150691', '8.0', []]],
            'pm.max_requests' => [['CVE-2026-129481', null, ['fpm']]],
            'pm.status_path' => [['CVE-2026-129292', null, ['fpm']]],
            'request_terminate_timeout' => [['CVE-2026-127960', null, ['fpm']]],
            'zend.exception_ignore_args' => [['CVE-2026-129474', '7.4', []]],
        ], $limits);
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function rejectedMitigationLimits(): iterable
    {
        yield 'a patch release' => [['php_since' => '8.5.0']];
        yield 'a version that is no text' => [['php_since' => 8.5]];
        yield 'an unknown kind of PHP' => [['sapis' => ['litespeed']]];
        yield 'a kind twice' => [['sapis' => ['fpm', 'fpm']]];
        yield 'no kind' => [['sapis' => []]];
        yield 'one kind as text' => [['sapis' => 'fpm']];
        yield 'kinds as a map' => [['sapis' => ['a' => 'fpm']]];
    }

    /** @param array<string, mixed> $limits */
    #[DataProvider('rejectedMitigationLimits')]
    public function test_malformed_limits_of_a_setting_are_rejected(array $limits): void
    {
        $advisory = $this->advisory(0, 'https://example.invalid/advisory');
        $advisory['mitigations'] = [['setting' => 'x', 'value' => 'y', 'effect' => 'partial', 'source_url' => 'https://example.invalid/advisory', ...$limits]];

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Advisory mitigation limit');
        $this->loadAdvisories([$advisory]);
    }

    public function test_source_urls_longer_than_a_report_locator_are_rejected(): void
    {
        $url = 'https://example.invalid/' . str_repeat('a', 232);
        self::assertSame(256, strlen($url));
        self::assertSame($url, $this->loadAdvisories([$this->advisory(0, $url)])->advisories[0]['source_url']);

        $this->expectException(InvalidArgumentException::class);
        $this->loadAdvisories([$this->advisory(0, $url . 'a')]);
    }

    private function loadWithDistinctSources(int $count): AdvisoryCatalog
    {
        $advisories = [];
        for ($index = 0; $index < $count; ++$index) {
            $advisory = $this->advisory($index, 'https://example.invalid/advisory/' . $index);
            $advisory['mitigations'] = [['setting' => 'x', 'value' => 'y', 'effect' => 'partial', 'source_url' => 'https://example.invalid/mitigation/' . $index]];
            $advisory['vendor_rules'] = [[
                'vendor' => 'debian', 'release' => 'bookworm', 'package_names' => ['php8.2-fpm'],
                'fixed_version' => '8.2.36-1', 'source_url' => 'https://example.invalid/rule/' . $index, 'revision' => '2026-11-19',
            ]];
            $advisories[] = $advisory;
        }

        return $this->loadAdvisories($advisories);
    }

    private function loadWithMitigationCount(int $count, int $mitigations): AdvisoryCatalog
    {
        $advisories = [];
        for ($index = 0; $index < $count; ++$index) {
            $advisory = $this->advisory($index, 'https://example.invalid/advisory');
            $advisory['mitigations'] = array_map(
                static fn(int $mitigation): array => ['setting' => 'x' . $mitigation, 'value' => 'y', 'effect' => 'partial', 'source_url' => 'https://example.invalid/advisory'],
                range(1, $mitigations),
            );
            $advisories[] = $advisory;
        }

        return $this->loadAdvisories($advisories);
    }

    /** @return array<string, mixed> */
    private function advisory(int $index, string $sourceUrl): array
    {
        return [
            'cve' => sprintf('CVE-2026-9%05d', $index),
            'title' => 'Synthetic advisory',
            'source_url' => $sourceUrl,
            'revision' => '2026-11-19',
            'fixed_upstream' => ['8.4' => '8.4.28'],
            'mitigations' => [],
            'vendor_rules' => [],
        ];
    }

    /**
     * @param list<array<string, mixed>> $advisories
     * @param array<string, mixed> $extra further top-level keys
     */
    private function loadAdvisories(array $advisories, array $extra = []): AdvisoryCatalog
    {
        $path = sys_get_temp_dir() . '/pra-catalog-test-' . bin2hex(random_bytes(8)) . '.json';
        file_put_contents($path, json_encode(['schema_version' => '1.0', 'as_of' => '2026-11-19', 'advisories' => $advisories, ...$extra], JSON_THROW_ON_ERROR));
        try {
            return AdvisoryCatalog::load($path);
        } finally {
            unlink($path);
        }
    }

    /**
     * Each rule names the php package its release ships. An Ubuntu rule cites the changelog of exactly the build it
     * names, a Debian rule the security tracker page of its CVE. rhelAndAlpineBuilds() pins the rules of RHEL and Alpine.
     *
     * @param array<string, array{string, string}> $expectedUbuntu release => [fixed build, changelog date]
     * @param array<string, array{string, string}> $expectedDebian release => [fixed build, announcement date]
     * @param AdvisoryDefinition $advisory
     */
    private static function assertVendorRules(array $expectedUbuntu, array $expectedDebian, array $advisory): void
    {
        $actual = ['ubuntu' => [], 'debian' => []];
        foreach ($advisory['vendor_rules'] as $rule) {
            if (in_array($rule['vendor'], ['rhel', 'alpine'], true)) {
                continue;
            }
            [$vendor, $package] = match ($rule['release']) {
                'noble' => ['ubuntu', 'php8.3'],
                'resolute', 'stonking' => ['ubuntu', 'php8.5'],
                'bookworm' => ['debian', 'php8.2'],
                'trixie' => ['debian', 'php8.4'],
                default => self::fail('Unexpected vendor rule release ' . $rule['release']),
            };
            self::assertSame($vendor, $rule['vendor']);
            self::assertSame([$package . '-cli', $package . '-fpm', $package . '-cgi', 'libapache2-mod-' . $package], $rule['package_names']);
            self::assertSame(
                $vendor === 'ubuntu'
                    ? 'https://changelogs.ubuntu.com/changelogs/pool/main/p/' . $package . '/' . $package . '_' . $rule['fixed_version'] . '/changelog'
                    : 'https://security-tracker.debian.org/tracker/' . $advisory['cve'],
                $rule['source_url'],
            );
            // The evaluator uses the first rule that matches, so a second one for the release would hide a mistake.
            self::assertArrayNotHasKey($rule['release'], $actual[$vendor]);
            $actual[$vendor][$rule['release']] = [$rule['fixed_version'], $rule['revision']];
        }

        self::assertSame(['ubuntu' => $expectedUbuntu, 'debian' => $expectedDebian], $actual);
    }

    /** @return array<string, AdvisoryDefinition> */
    private function byCve(AdvisoryCatalog $catalog): array
    {
        $result = [];
        foreach ($catalog->advisories as $advisory) {
            $result[$advisory['cve']] = $advisory;
        }

        return $result;
    }

    /** @param array<mixed> $fixedUpstream */
    private function loadWithFixedUpstream(array $fixedUpstream): AdvisoryCatalog
    {
        $data = [
            'schema_version' => '1.0',
            'as_of' => '2026-11-19',
            'advisories' => [[
                'cve' => 'CVE-2026-000001',
                'title' => 'Synthetic advisory',
                'source_url' => 'https://example.invalid/advisory',
                'revision' => '2026-11-19',
                'fixed_upstream' => $fixedUpstream,
                'mitigations' => [],
                'vendor_rules' => [],
            ]],
        ];
        $path = sys_get_temp_dir() . '/pra-catalog-test-' . bin2hex(random_bytes(8)) . '.json';
        file_put_contents($path, json_encode($data, JSON_THROW_ON_ERROR));
        try {
            return AdvisoryCatalog::load($path);
        } finally {
            unlink($path);
        }
    }
}
