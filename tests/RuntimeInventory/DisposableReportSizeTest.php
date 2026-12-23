<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Tests\RuntimeInventory;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpRuntimeAudit\Advisories\RuntimeAuditReportBuilder;

/** The container checks accept every report that the audit may write: 1 MiB plus its line feed. */
final class DisposableReportSizeTest extends TestCase
{
    /** @return iterable<string, array{list<string>}> */
    public static function asserters(): iterable
    {
        // The report is read first; what follows it only completes the command line.
        yield 'runtime report' => [['assert-disposable-report.php', '%report%', 'fpm', '8.2', '8.4.0']];
        yield 'session report' => [['assert-disposable-session-report.php', '%report%', 'fpm-files-backend']];
        yield 'ground truth' => [['assert-session-ground-truth.php', '%report%', '%report%']];
        yield 'live settings' => [['session-probe/assert-live-settings.php', '%report%', 'fpm-cli-settings-differ', '%report%', '%report%']];
    }

    /** @param list<string> $command */
    #[DataProvider('asserters')]
    public function test_only_the_line_feed_may_exceed_the_limit(array $command): void
    {
        $limit = RuntimeAuditReportBuilder::MAX_REPORT_BYTES;

        self::assertStringNotContainsString('oversized', $this->check($command, $limit, "\n"));
        self::assertStringNotContainsString('oversized', $this->check($command, $limit, ''));
        self::assertStringContainsString('oversized', $this->check($command, $limit + 1, "\n"));
        self::assertStringContainsString('oversized', $this->check($command, $limit + 1, ''));
    }

    /**
     * The padded JSON is no valid report, so every run fails; only the reason differs.
     *
     * @param list<string> $command
     */
    private function check(array $command, int $bytes, string $end): string
    {
        $path = tempnam(sys_get_temp_dir(), 'pra-size-');
        self::assertIsString($path);
        try {
            file_put_contents($path, '{"p":"' . str_repeat('x', $bytes - 8) . '"}' . $end);
            $command[0] = dirname(__DIR__) . '/fixtures/runtime/' . $command[0];
            $process = proc_open([PHP_BINARY, ...str_replace('%report%', $path, $command)], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
            self::assertIsResource($process);
            $output = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            self::assertSame(1, proc_close($process));
            self::assertStringContainsString('failed: ', $output);

            return $output;
        } finally {
            unlink($path);
        }
    }
}
