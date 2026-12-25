<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests\Advisories;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpRuntimeAudit\Advisories\AdvisoryCatalog;
use voku\PhpRuntimeAudit\Advisories\AdvisoryEvaluator;
use voku\PhpRuntimeAudit\Advisories\RuntimeAuditReportBuilder;
use voku\PhpRuntimeAudit\RuntimeInventory\FixtureProcessRunner;
use voku\PhpRuntimeAudit\RuntimeInventory\RuntimeInventoryCollector;

/**
 * Sources that no fact names, when the observations have no room left for them.
 *
 * @phpstan-import-type RuntimeInventory from RuntimeInventoryCollector
 * @phpstan-import-type AdvisoryEvaluation from AdvisoryEvaluator
 */
final class RuntimeAuditReportBuilderTest extends TestCase
{
    /** @return iterable<string, array{int, int, int, bool, int}> */
    public static function fullObservations(): iterable
    {
        // named sources, unnamed sources, facts per source, facts linked in pairs, expected observations
        yield 'one full observation, nothing left over' => [256, 0, 1, false, 1];
        yield 'one full observation and one more source' => [256, 1, 1, false, 2];
        yield 'two full observations and 64 more sources' => [512, 64, 1, false, 3];
        yield 'several facts per source move together' => [256, 1, 3, false, 2];
        yield 'facts that name a second source move together' => [256, 64, 1, true, 2];
        yield 'more left over than one observation holds' => [256, 300, 1, false, 3];
    }

    #[DataProvider('fullObservations')]
    public function test_unnamed_sources_never_fail_a_report(int $named, int $unnamed, int $factsPerSource, bool $pairs, int $observations): void
    {
        $facts = [];
        for ($index = 0; $index < $named; ++$index) {
            for ($copy = 0; $copy < $factsPerSource; ++$copy) {
                $facts[] = self::fact(count($facts), $index, $pairs ? ['source_id' => 'source.test-' . ($index ^ 1)] : $index);
            }
        }

        [$sourceIds, $factIds, $count] = $this->build($named + $unnamed, $facts);

        self::assertSame($observations, $count);
        self::assertSame(array_values(array_unique($factIds)), $factIds);
        self::assertEqualsCanonicalizing(array_column($facts, 'fact_id'), $factIds);
        // Nothing is stored twice, and nothing is missing.
        self::assertCount($named + $unnamed, $sourceIds);
        self::assertCount($named + $unnamed, array_unique($sourceIds));
    }

    public function test_only_the_shared_source_is_repeated_when_all_facts_are_linked(): void
    {
        $facts = [];
        for ($index = 1; $index < 256; ++$index) {
            $facts[] = self::fact($index, 0, ['source_id' => 'source.test-' . $index]);
        }

        [$sourceIds, $factIds, $count] = $this->build(257, $facts);

        self::assertSame(2, $count);
        self::assertCount(255, $factIds);
        self::assertCount(257, array_unique($sourceIds));
        self::assertSame(['source.test-0'], array_keys(array_filter(array_count_values($sourceIds), static fn(int $times): bool => $times > 1)));
    }

    public function test_a_fact_that_fills_an_observation_stays_and_a_smaller_one_moves(): void
    {
        $all = array_map(static fn(int $index): array => ['source_id' => 'source.test-' . $index], range(0, 255));

        [$sourceIds, $factIds, $count] = $this->build(257, [self::fact(0, 0, null), self::fact(1, 0, $all)]);

        self::assertSame(2, $count);
        self::assertSame(['fact.test-1', 'fact.test-0'], $factIds);
        self::assertCount(257, array_unique($sourceIds));
        self::assertCount(258, $sourceIds);
    }

    public function test_a_single_fact_that_needs_a_whole_observation_leaves_no_room(): void
    {
        $all = array_map(static fn(int $index): array => ['source_id' => 'source.test-' . $index], range(0, 255));

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('sources exceed the bounded report capacity');
        $this->build(257, [self::fact(0, 0, $all), self::fact(1, 0, $all)]);
    }

    public function test_a_real_inventory_with_64_unnamed_sources_is_assessed_and_reported(): void
    {
        $inventory = $this->inventory();
        $catalog = AdvisoryCatalog::load();
        $evaluation = (new AdvisoryEvaluator())->evaluate($inventory, $catalog);
        $assessments = count($evaluation['assessments']);
        self::assertGreaterThan(0, $assessments);
        // Fill the first observation with named sources, then add what no fact names.
        $template = $inventory['sources'][0];
        $named = 256 - count($inventory['sources']) - count($evaluation['sources']);
        for ($index = 0; $index < $named + 64; ++$index) {
            $inventory['sources'][] = ['source_id' => 'source.test-' . $index, 'locator' => 'test:' . $index] + $template;
            if ($index < $named) {
                $inventory['facts'][] = self::fact($index, $index, $index);
            }
        }

        $evaluation = (new AdvisoryEvaluator())->evaluate($inventory, $catalog);
        $report = (new RuntimeAuditReportBuilder())->build($inventory, $evaluation);

        self::assertSame($assessments, $report['summary']['assessment_count']);
        self::assertSame(0, $report['summary']['omitted_subject_count']);
        self::assertCount(count($inventory['facts']) + count($evaluation['facts']), self::contents($report['records'])[1]);
    }

    /** @return array{fact_id: string, key: string, value: mixed, source_id: string} */
    private static function fact(int $number, int $source, mixed $value): array
    {
        return ['fact_id' => 'fact.test-' . $number, 'key' => 'test.' . $number, 'value' => $value, 'source_id' => 'source.test-' . $source];
    }

    /**
     * Builds, and so validates, a report with only the given evidence.
     *
     * @param list<array{fact_id: string, key: string, value: mixed, source_id: string}> $facts
     * @return array{list<string>, list<string>, int}
     */
    private function build(int $sourceCount, array $facts): array
    {
        $inventory = $this->inventory();
        $template = $inventory['sources'][0];
        $sources = [];
        for ($index = 0; $index < $sourceCount; ++$index) {
            $sources[] = ['source_id' => 'source.test-' . $index, 'locator' => 'test:' . $index] + $template;
        }
        $inventory['sources'] = $sources;
        $inventory['facts'] = $facts;
        $inventory['coverage'] = array_map(static fn(array $entry): array => ['evidence_ids' => [$facts[0]['fact_id']]] + $entry, $inventory['coverage']);

        $report = (new RuntimeAuditReportBuilder())->build($inventory, ['sources' => [], 'facts' => [], 'assessments' => [], 'coverage' => []]);

        return self::contents($report['records']);
    }

    /**
     * @param list<array<string, mixed>> $records
     * @return array{list<string>, list<string>, int} source ids, fact ids and the number of observations
     */
    private static function contents(array $records): array
    {
        $sourceIds = [];
        $factIds = [];
        $observations = 0;
        foreach ($records as $record) {
            if (($record['record_type'] ?? null) !== 'observation') {
                continue;
            }
            ++$observations;
            self::assertIsArray($record['sources']);
            self::assertIsArray($record['facts']);
            self::assertLessThanOrEqual(RuntimeAuditReportBuilder::MAX_SOURCES_PER_OBSERVATION, count($record['sources']));
            foreach (array_column($record['sources'], 'source_id') as $sourceId) {
                self::assertIsString($sourceId);
                $sourceIds[] = $sourceId;
            }
            foreach (array_column($record['facts'], 'fact_id') as $factId) {
                self::assertIsString($factId);
                $factIds[] = $factId;
            }
        }

        return [$sourceIds, $factIds, $observations];
    }

    /** @phpstan-return RuntimeInventory */
    private function inventory(): array
    {
        $root = dirname(__DIR__) . '/fixtures/runtime/debian-fpm';

        return (new RuntimeInventoryCollector(new FixtureProcessRunner($root), $root, '2026-10-25T00:00:00Z'))->collect();
    }
}
