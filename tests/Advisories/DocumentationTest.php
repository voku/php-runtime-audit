<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests\Advisories;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpRuntimeAudit\Advisories\AdvisoryCatalog;
use voku\PhpRuntimeAudit\Advisories\AdvisoryEvaluator;
use voku\PhpRuntimeAudit\Advisories\RuntimeAuditReportBuilder;
use voku\PhpRuntimeAudit\Remediation\RemediationPlanBuilder;
use voku\PhpRuntimeAudit\Remediation\RemediationReportMarkdownRenderer;
use voku\PhpRuntimeAudit\RuntimeInventory\FixtureProcessRunner;
use voku\PhpRuntimeAudit\RuntimeInventory\RuntimeInventoryCollector;

/** Keeps the README short and the documentation in step with the catalog and the real report. */
final class DocumentationTest extends TestCase
{
    /** @return iterable<string, array{string}> */
    public static function pages(): iterable
    {
        foreach (['README.md', 'docs/installation.md', 'docs/containers.md', 'docs/reading-the-report.md', 'docs/coverage.md', 'docs/commands.md'] as $page) {
            yield $page => [$page];
        }
    }

    #[DataProvider('pages')]
    public function test_every_relative_link_leads_to_a_file_and_heading(string $page): void
    {
        preg_match_all('/\]\((?!https?:)([^)#]*)(?:#([^)]+))?\)/', self::text($page), $links, PREG_SET_ORDER);
        self::assertNotSame([], $links);
        foreach ($links as $link) {
            $target = $link[1] === '' ? self::path($page) : dirname(self::path($page)) . '/' . $link[1];
            self::assertFileExists($target, $page . ' links to ' . $link[1]);
            if (isset($link[2])) {
                self::assertContains($link[2], self::anchors((string) file_get_contents($target)), $page . ' links to ' . $link[1] . '#' . $link[2]);
            }
        }
    }

    public function test_the_readme_is_short_and_shows_the_result_before_the_details(): void
    {
        $readme = self::text('README.md');

        self::assertLessThanOrEqual(200, substr_count($readme, "\n"));
        foreach (explode("\n", $readme) as $line) {
            foreach (str_starts_with(ltrim($line, '> '), '|') ? explode('|', $line) : [$line] as $block) {
                self::assertLessThanOrEqual(600, mb_strlen($block), $block);
            }
        }
        $sections = array_map(static fn(string $heading): int|false => strpos($readme, "\n## " . $heading . "\n"), ['Quick start', 'What you get', 'What the results mean', 'What it checks']);
        self::assertNotContains(false, $sections);
        $sorted = $sections;
        sort($sorted);
        self::assertSame($sorted, $sections);
        foreach (self::pages() as [$page]) {
            self::assertTrue($page === 'README.md' || str_contains($readme, '](' . $page . ')'), $page . ' is linked');
        }
    }

    public function test_the_sample_in_the_readme_is_from_a_real_report(): void
    {
        $root = dirname(__DIR__) . '/fixtures/runtime/container-fpm-upstream';
        $inventory = (new RuntimeInventoryCollector(new FixtureProcessRunner($root), $root, '2026-10-25T00:00:00Z'))->collect();
        $report = (new RuntimeAuditReportBuilder())->build($inventory, (new AdvisoryEvaluator())->evaluate($inventory, AdvisoryCatalog::load()));
        $markdown = (new RemediationReportMarkdownRenderer())->render((new RemediationPlanBuilder(null, new \DateTimeImmutable('2026-12-30T00:00:00Z')))->build($report));

        $sample = substr(self::text('README.md'), (int) strpos(self::text('README.md'), "\n## What you get\n"));
        self::assertGreaterThan(8, preg_match_all('/^> (.+)$/m', $sample, $lines));
        foreach ($lines[1] as $line) {
            // The heading of the settings is bold text here, so that it is no heading of the README.
            $line = (string) preg_replace('/\A\*\*(Settings .*)\*\*\z/', '## $1', $line);
            self::assertStringContainsString("\n" . $line . "\n", $markdown);
        }
    }

    public function test_the_coverage_page_lists_exactly_the_bundled_advisories(): void
    {
        $catalog = AdvisoryCatalog::load();
        $page = self::text('docs/coverage.md');
        $rows = [];
        foreach ($catalog->advisories as $advisory) {
            $rows[] = sprintf(
                '| [%s](%s) | %s | %s | %s | %s |',
                $advisory['cve'],
                $advisory['source_url'],
                str_replace('_', '\_', $advisory['title']),
                implode(', ', $advisory['fixed_upstream']),
                implode(', ', $advisory['not_affected_upstream']['branches'] ?? []),
                $advisory['mitigations'] !== [] ? 'yes' : 'no',
            );
        }

        preg_match_all('/^\| \[CVE-.*$/m', $page, $listed);
        self::assertSame($rows, $listed[0]);
        preg_match_all('/CVE-[0-9]+-[0-9]+/', $page, $named);
        self::assertSame([], array_values(array_diff($named[0], array_column($catalog->advisories, 'cve'))), 'no other advisory is named');
        self::assertStringContainsString('The list is as of ' . $catalog->asOf . '.', $page);
        self::assertStringContainsString(sprintf('%d PHP security advisories (as of %s)', count($catalog->advisories), $catalog->asOf), self::text('README.md'));
    }

    /** @return list<string> the anchors that GitHub gives the headings */
    private static function anchors(string $markdown): array
    {
        preg_match_all('/^#+ (.+)$/m', $markdown, $headings);

        return array_map(
            static fn(string $heading): string => str_replace(' ', '-', (string) preg_replace('/[^\p{L}\p{N} _-]/u', '', mb_strtolower($heading))),
            $headings[1],
        );
    }

    private static function text(string $page): string
    {
        return (string) file_get_contents(self::path($page));
    }

    private static function path(string $page): string
    {
        return dirname(__DIR__, 2) . '/' . $page;
    }
}
