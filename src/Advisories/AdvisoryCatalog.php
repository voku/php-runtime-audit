<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Advisories;

use InvalidArgumentException;
use RuntimeException;
use voku\PhpRuntimeAudit\Evidence\DuplicateJsonKeyGuard;

/**
 * @phpstan-type VendorRule array{vendor: string, release: string, package_names: list<string>, fixed_version: string, source_url: string, revision: string}
 * @phpstan-type AdvisoryMitigation array{setting: string, value: string, effect: string, php_since: string|null, sapis: list<string>, source_url: string}
 * @phpstan-type UnaffectedBranches array{branches: list<string>, statement: string}
 * @phpstan-type AdvisoryDefinition array{cve: string, title: string, source_url: string, revision: string, fixed_upstream: array<string, string>, not_affected_upstream: UnaffectedBranches|null, mitigations: list<AdvisoryMitigation>, vendor_rules: list<VendorRule>}
 */
final readonly class AdvisoryCatalog
{
    /**
     * Catalog-level output must fit one observation's 256-source and 1024-fact limits with room
     * left for the inventory and some runtime targets in the 4 MiB report: every distinct source URL
     * (advisory, mitigation and vendor rule) can become one report source, and every advisory adds
     * its as_of and fixed_upstream facts, one for the branches it does not affect and one per
     * mitigation, whether or not any runtime target is assessed.
     */
    public const MAX_DISTINCT_SOURCE_URLS = 96;
    public const MAX_CATALOG_FACTS = 256;

    /** The kinds of PHP that a setting can be limited to, with their names. A setting that names none works for every kind. */
    private const MITIGATION_SAPIS = ['fpm' => 'PHP-FPM', 'apache' => 'Apache module', 'cgi' => 'php-cgi'];

    private const BRANCH_PATTERN = '/\A[1-9][0-9]?\.(?:0|[1-9][0-9]?)\z/';

    /** @phpstan-var list<AdvisoryDefinition> */
    public array $advisories;

    /**
     * @phpstan-param list<AdvisoryDefinition> $advisories
     * @param array<string, string> $securitySupportUntil PHP branch => last day (YYYY-MM-DD) on which php.net ships security fixes for it
     */
    private function __construct(
        public string $asOf,
        public string $digest,
        public string $loadedAt,
        array $advisories,
        public array $securitySupportUntil,
    ) {
        $this->advisories = $advisories;
    }

    public static function defaultPath(): string
    {
        return dirname(__DIR__, 2) . '/resources/advisories/php2shell/v1.json';
    }

    public static function load(?string $path = null): self
    {
        $path ??= self::defaultPath();
        $size = @filesize($path);
        if (!is_file($path) || is_link($path) || !is_int($size) || $size > 262_144) {
            throw new RuntimeException('Advisory catalog is missing, linked, or exceeds its size limit.');
        }
        $json = @file_get_contents($path, false, null, 0, 262_145);
        if (!is_string($json) || strlen($json) > 262_144) {
            throw new RuntimeException('Advisory catalog could not be read.');
        }
        DuplicateJsonKeyGuard::assertNoDuplicates($json);
        $data = json_decode($json, true, 32, JSON_THROW_ON_ERROR);
        if (!is_array($data) || ($data['schema_version'] ?? null) !== '1.0' || !is_string($data['as_of'] ?? null) || !is_array($data['advisories'] ?? null)) {
            throw new InvalidArgumentException('Advisory catalog has an unsupported structure.');
        }
        if (preg_match('/\A[0-9]{4}-[0-9]{2}-[0-9]{2}\z/', $data['as_of']) !== 1 || !array_is_list($data['advisories']) || count($data['advisories']) > 64) {
            throw new InvalidArgumentException('Advisory catalog metadata is invalid.');
        }

        /** @var list<mixed> $rawAdvisories */
        $rawAdvisories = $data['advisories'];
        $ids = [];
        $advisories = [];
        $sourceUrls = [];
        $catalogFacts = 1; // advisory.catalog
        foreach ($rawAdvisories as $rawAdvisory) {
            $advisory = self::validateAdvisory($rawAdvisory);
            if (in_array($advisory['cve'], $ids, true)) {
                throw new InvalidArgumentException('Advisory catalog contains a duplicate CVE.');
            }
            $ids[] = $advisory['cve'];
            $advisories[] = $advisory;
            $sourceUrls[$advisory['source_url']] = true;
            foreach ([...$advisory['mitigations'], ...$advisory['vendor_rules']] as $entry) {
                $sourceUrls[$entry['source_url']] = true;
            }
            $catalogFacts += 2 + (int) ($advisory['not_affected_upstream'] !== null) + count($advisory['mitigations']);
        }
        if (count($sourceUrls) > self::MAX_DISTINCT_SOURCE_URLS || $catalogFacts > self::MAX_CATALOG_FACTS) {
            throw new InvalidArgumentException(sprintf(
                'Advisory catalog exceeds its report limits (%d distinct source URLs, %d catalog facts; at most %d and %d).',
                count($sourceUrls),
                $catalogFacts,
                self::MAX_DISTINCT_SOURCE_URLS,
                self::MAX_CATALOG_FACTS,
            ));
        }

        return new self(
            $data['as_of'],
            'sha256:' . hash('sha256', $json),
            gmdate('Y-m-d\TH:i:s\Z'),
            $advisories,
            array_key_exists('php_branch_support', $data) ? self::validateBranchSupport($data['php_branch_support']) : [],
        );
    }

    /** @return array<string, string> */
    private static function validateBranchSupport(mixed $support): array
    {
        $sourceUrls = is_array($support) ? ($support['source_urls'] ?? null) : null;
        $dates = is_array($support) ? ($support['security_support_until'] ?? null) : null;
        if (!is_array($sourceUrls) || $sourceUrls === [] || !is_array($dates) || $dates === []) {
            throw new InvalidArgumentException('PHP branch support entry is invalid.');
        }
        foreach ($sourceUrls as $url) {
            if (!is_string($url) || !self::isSourceUrl($url)) {
                throw new InvalidArgumentException('PHP branch support source is invalid.');
            }
        }
        $securitySupportUntil = [];
        foreach ($dates as $branch => $date) {
            if (!is_string($branch) || preg_match(self::BRANCH_PATTERN, $branch) !== 1
                || !is_string($date) || preg_match('/\A([0-9]{4})-([0-9]{2})-([0-9]{2})\z/', $date, $parts) !== 1
                || !checkdate((int) $parts[2], (int) $parts[3], (int) $parts[1])) {
                throw new InvalidArgumentException('PHP branch support date is invalid.');
            }
            $securitySupportUntil[$branch] = $date;
        }

        return $securitySupportUntil;
    }

    /** @return AdvisoryDefinition */
    private static function validateAdvisory(mixed $advisory): array
    {
        if (!is_array($advisory)) {
            throw new InvalidArgumentException('Advisory entry is invalid.');
        }

        $cve = $advisory['cve'] ?? null;
        $title = $advisory['title'] ?? null;
        $sourceUrl = $advisory['source_url'] ?? null;
        $revision = $advisory['revision'] ?? null;
        $fixedUpstream = $advisory['fixed_upstream'] ?? null;
        $rawMitigations = $advisory['mitigations'] ?? null;
        $rawVendorRules = $advisory['vendor_rules'] ?? null;
        if (!is_string($cve) || preg_match('/\ACVE-[0-9]{4}-[0-9]{4,}\z/', $cve) !== 1
            || !is_string($title) || $title === '' || strlen($title) > 256
            || !is_string($sourceUrl) || !self::isSourceUrl($sourceUrl)
            || !is_string($revision) || !preg_match('/\A[0-9]{4}-[0-9]{2}-[0-9]{2}\z/', $revision)
            || !is_array($fixedUpstream)
            || !is_array($rawMitigations) || !array_is_list($rawMitigations)
            || !is_array($rawVendorRules) || !array_is_list($rawVendorRules)) {
            throw new InvalidArgumentException('Advisory entry is invalid.');
        }

        $normalizedFixedUpstream = [];
        foreach ($fixedUpstream as $branch => $version) {
            // Branch support is data, not code: any major.minor branch is accepted as long as
            // its fixed version is a final release (no pre-release suffix) on that same branch.
            if (!is_string($branch) || preg_match(self::BRANCH_PATTERN, $branch) !== 1
                || !is_string($version) || preg_match('/\A[1-9][0-9]*\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\z/', $version) !== 1
                || !str_starts_with($version, $branch . '.')) {
                throw new InvalidArgumentException('Upstream fixed-version entry is invalid.');
            }
            $normalizedFixedUpstream[$branch] = $version;
        }

        $mitigations = [];
        foreach ($rawMitigations as $mitigation) {
            if (!is_array($mitigation)
                || !is_string($mitigation['setting'] ?? null)
                || !is_string($mitigation['value'] ?? null)
                || !is_string($mitigation['effect'] ?? null)
                || !is_string($mitigation['source_url'] ?? null)
                || !self::isSourceUrl($mitigation['source_url'])) {
                throw new InvalidArgumentException('Advisory mitigation entry is invalid.');
            }
            $phpSince = $mitigation['php_since'] ?? null;
            $sapis = $mitigation['sapis'] ?? [];
            if (($phpSince !== null && (!is_string($phpSince) || preg_match(self::BRANCH_PATTERN, $phpSince) !== 1))
                || !is_array($sapis) || !array_is_list($sapis) || (array_key_exists('sapis', $mitigation) && $sapis === [])) {
                throw new InvalidArgumentException('Advisory mitigation limit is invalid.');
            }
            $normalizedSapis = [];
            foreach ($sapis as $sapi) {
                if (!is_string($sapi) || !isset(self::MITIGATION_SAPIS[$sapi]) || in_array($sapi, $normalizedSapis, true)) {
                    throw new InvalidArgumentException('Advisory mitigation limit is invalid.');
                }
                $normalizedSapis[] = $sapi;
            }
            $mitigations[] = [
                'setting' => $mitigation['setting'],
                'value' => $mitigation['value'],
                'effect' => $mitigation['effect'],
                'php_since' => $phpSince,
                'sapis' => $normalizedSapis,
                'source_url' => $mitigation['source_url'],
            ];
        }

        $vendorRules = [];
        foreach ($rawVendorRules as $rule) {
            if (!is_array($rule)
                || !is_string($rule['vendor'] ?? null)
                || !is_string($rule['release'] ?? null)
                || !is_array($rule['package_names'] ?? null)
                || !array_is_list($rule['package_names'])
                || !is_string($rule['fixed_version'] ?? null)
                || !is_string($rule['source_url'] ?? null)
                || !self::isSourceUrl($rule['source_url'])
                || !is_string($rule['revision'] ?? null)
                || !preg_match('/\A[0-9]{4}-[0-9]{2}-[0-9]{2}\z/', $rule['revision'])) {
                throw new InvalidArgumentException('Vendor fixed-version rule is invalid.');
            }
            foreach ($rule['package_names'] as $name) {
                if (!is_string($name) || preg_match('/\A[A-Za-z0-9][A-Za-z0-9.+:-]{0,127}\z/', $name) !== 1) {
                    throw new InvalidArgumentException('Vendor package name is invalid.');
                }
            }
            $vendorRules[] = [
                'vendor' => $rule['vendor'],
                'release' => $rule['release'],
                'package_names' => $rule['package_names'],
                'fixed_version' => $rule['fixed_version'],
                'source_url' => $rule['source_url'],
                'revision' => $rule['revision'],
            ];
        }

        return [
            'cve' => $cve,
            'title' => $title,
            'source_url' => $sourceUrl,
            'revision' => $revision,
            'fixed_upstream' => $normalizedFixedUpstream,
            'not_affected_upstream' => array_key_exists('not_affected_upstream', $advisory)
                ? self::validateUnaffectedBranches($advisory['not_affected_upstream'], $normalizedFixedUpstream)
                : null,
            'mitigations' => $mitigations,
            'vendor_rules' => $vendorRules,
        ];
    }

    /**
     * Which PHP can use a setting, in words; empty when every PHP can.
     *
     * @param array{php_since: string|null, sapis: list<string>, ...} $mitigation
     */
    public static function mitigationLimit(array $mitigation): string
    {
        $limits = array_map(static fn(string $sapi): string => self::MITIGATION_SAPIS[$sapi] ?? $sapi, $mitigation['sapis']);
        if ($mitigation['php_since'] !== null) {
            $limits[] = 'PHP ' . $mitigation['php_since'] . ' or later';
        }

        return implode(', ', $limits);
    }

    /**
     * The PHP branches that the advisory leaves out of its affected versions, and why. A branch with an
     * upstream fix is affected, so it cannot be one of them.
     *
     * @param array<string, string> $fixedUpstream
     * @return UnaffectedBranches
     */
    private static function validateUnaffectedBranches(mixed $entry, array $fixedUpstream): array
    {
        $branches = is_array($entry) ? ($entry['branches'] ?? null) : null;
        $statement = is_array($entry) ? ($entry['statement'] ?? null) : null;
        if (!is_array($branches) || !array_is_list($branches) || $branches === []
            || !is_string($statement) || trim($statement) === '' || strlen($statement) > 256) {
            throw new InvalidArgumentException('Unaffected-branch entry is invalid.');
        }
        $normalized = [];
        foreach ($branches as $branch) {
            if (!is_string($branch) || preg_match(self::BRANCH_PATTERN, $branch) !== 1
                || isset($fixedUpstream[$branch]) || in_array($branch, $normalized, true)) {
                throw new InvalidArgumentException('Unaffected-branch entry is invalid.');
            }
            $normalized[] = $branch;
        }

        return ['branches' => $normalized, 'statement' => $statement];
    }

    /** Source URLs become report source locators, which the evidence schema caps at 256 bytes. */
    private static function isSourceUrl(string $url): bool
    {
        return strlen($url) <= 256
            && filter_var($url, FILTER_VALIDATE_URL) !== false
            && parse_url($url, PHP_URL_SCHEME) === 'https';
    }
}
