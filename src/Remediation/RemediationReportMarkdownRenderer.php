<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Remediation;

use voku\PhpRuntimeAudit\Advisories\AdvisoryEvaluator;
use voku\PhpRuntimeAudit\Advisories\DpkgVersion;

/**
 * Renders a RemediationPlan as a human-readable REPORT.md. Pure text formatting; no I/O.
 *
 * The report opens with one summary row per runtime subject (verdict counts and one recommended
 * action), then one section per subject and action kind that lists every advisory sharing it.
 * The JSON plan keeps one action per assessment; this rendering only groups them.
 */
final class RemediationReportMarkdownRenderer
{
    private const LATEST_RELEASE_URL = 'https://github.com/voku/php-runtime-audit/releases/latest';
    private const MAX_REASONS = 6;
    private const MAX_SUMMARY_CAUSES = 3;

    /**
     * How the evaluator appends a configuration-exposure note to an assessment's patch reason, in
     * both of its forms ("assessed separately" and "assessed separately, also needs investigation").
     */
    private const CONFIGURATION_NOTE_PATTERN = '/ (Configuration exposure \(assessed separately(?:, also needs investigation)?\): )/';

    /** Kinds in the order a reader should act on them. */
    private const KIND_ORDER = [
        'upgrade_php_release',
        'upgrade_package',
        'investigate_configuration',
        'investigate_unknown_subject',
        'await_vendor_evidence',
        'verify_worker_identity',
        'no_action_required',
    ];

    public function render(RemediationPlan $plan): string
    {
        $lines = [
            '# Runtime Audit for PHP: remediation report',
            '',
            sprintf('Generated: %s', SafeText::markdown($plan->generatedAt)),
            sprintf('Distribution: %s', $plan->distribution !== null ? SafeText::markdown($plan->distribution) : '_unknown_'),
            '',
            sprintf(
                '**Advisory list:** %s. Newer advisories, and any others that are not on this list, were not checked. For newer ones, run the inventory again with the latest release: %s',
                $plan->advisoriesAsOf !== null ? 'as of ' . SafeText::markdown($plan->advisoriesAsOf) : 'date unknown',
                self::LATEST_RELEASE_URL,
            ),
            '',
            '**This report proposes reviewable changes only. Nothing in it has been applied. Every action requires explicit human approval before execution, and this tool never runs, restarts, installs, or modifies anything on your behalf.**',
            '',
        ];

        if ($plan->actions === []) {
            $this->appendWarnings($lines, $plan);
            $lines[] = 'No remediation proposals were generated from this report.';

            return implode("\n", $lines) . "\n";
        }

        $subjects = $this->groupBySubject($plan->actions);
        $this->appendSummary($lines, $subjects, $plan->warnings !== [], $plan->branchSupport);
        $this->appendWarnings($lines, $plan);

        $lines[] = '## Details';
        $lines[] = '';
        $lines[] = 'One section per runtime subject and action, listing every advisory it covers. The JSON plan has one action per advisory and subject.';
        $lines[] = '';
        foreach ($subjects as $actions) {
            foreach ($this->groupByKind($actions) as $group) {
                $this->appendSection($lines, $group);
            }
        }

        return implode("\n", $lines) . "\n";
    }

    /**
     * @param list<string> $lines
     * @param array<string, non-empty-list<RemediationAction>> $subjects
     * @param list<PhpBranchSupport> $branchSupport
     */
    private function appendSummary(array &$lines, array $subjects, bool $hasWarnings, array $branchSupport): void
    {
        $rows = [];
        $upgradeSubjects = 0;
        $recommendations = [];
        foreach ($subjects as $actions) {
            $counts = ['upgrade' => 0, 'review' => 0, 'no_verdict' => 0, 'fixed' => 0];
            foreach ($actions as $action) {
                $counts[self::bucket($action->kind)]++;
            }
            $recommendation = self::recommendation($actions, $counts);
            if ($counts['upgrade'] > 0) {
                ++$upgradeSubjects;
                $recommendations[$recommendation] = true;
            }
            $rows[] = sprintf(
                '| %s | %d | %d | %d | %d | %s |',
                SafeText::markdown($actions[0]->subjectLabel, 160),
                $counts['upgrade'],
                $counts['review'],
                $counts['no_verdict'],
                $counts['fixed'],
                SafeText::markdown($recommendation, 640),
            );
        }

        $lines[] = '## Summary';
        $lines[] = '';
        $subjectCount = count($subjects);
        if ($upgradeSubjects > 0) {
            $lines[] = sprintf(
                '**Bottom line:** %d of %s %s an upgrade. %s',
                $upgradeSubjects,
                self::counted($subjectCount, 'runtime subject', 'runtime subjects'),
                $upgradeSubjects === 1 ? 'needs' : 'need',
                count($recommendations) === 1
                    // The bottom line repeats a row's recommendation, so it gets the row's length limit.
                    ? SafeText::markdown((string) array_key_first($recommendations), 640) . '.'
                    : 'See the recommended action per subject below.',
            );
        } elseif (array_keys($subjects) === [AdvisoryEvaluator::UNIDENTIFIED_SUBJECT_ID]) {
            // The evaluator adds this placeholder only when it found no runtime subject at all.
            $lines[] = '**Bottom line:** no runtime subject was identified, so no advisory could be decided (unknown is not safe). '
                . ($hasWarnings
                    ? 'Check the report warnings below and identify which PHP runtime serves this host, then re-run the audit.'
                    : 'Identify which PHP runtime serves this host, then re-run the audit.');
        } else {
            $lines[] = sprintf(
                '**Bottom line:** no upgrade is proposed for the %s assessed. Any "no verdict" count below is unknown, not safe.',
                self::counted($subjectCount, 'runtime subject', 'runtime subjects'),
            );
        }
        $lines[] = '';
        foreach (self::branchSupportLines($branchSupport) as $line) {
            $lines[] = $line;
            $lines[] = '';
        }
        $lines[] = '| Runtime subject | Upgrade | Review | No verdict | Fixed | Recommended action |';
        $lines[] = '|---|---:|---:|---:|---:|---|';
        array_push($lines, ...$rows);
        $lines[] = '';
        $lines[] = '_Upgrade_: evidence places the subject below a fix. _Review_: configuration needs a human look. _No verdict_: the evidence cannot decide either way (unknown is not safe). _Fixed_: evidence shows the fix is present.';
        $lines[] = '';
    }

    /**
     * One line per PHP branch whose php.net security support has ended or ends soon, then one for the
     * subjects whose support is unknown. A supported branch gets no line.
     *
     * @param list<PhpBranchSupport> $branchSupport
     * @return list<string>
     */
    private static function branchSupportLines(array $branchSupport): array
    {
        $branches = [];
        $unknown = 0;
        foreach ($branchSupport as $support) {
            if ($support->status === PhpBranchSupportStatus::Unknown) {
                ++$unknown;
            } elseif ($support->status !== PhpBranchSupportStatus::Supported && $support->branch !== null) {
                $branches[$support->branch][] = $support;
            }
        }
        ksort($branches, SORT_NATURAL);

        $lines = [];
        foreach ($branches as $branch => $subjects) {
            $ended = $subjects[0]->status === PhpBranchSupportStatus::Ended;
            $upstream = count(array_filter($subjects, static fn(PhpBranchSupport $support): bool => $support->provenUpstreamBuild));
            $other = count($subjects) - $upstream;
            $line = sprintf(
                '**PHP %1$s support:** php.net %2$s security support for PHP %1$s on %3$s.',
                $branch,
                $ended ? 'ended' : 'ends',
                $subjects[0]->securitySupportUntil,
            );
            if ($upstream > 0) {
                $line .= sprintf(
                    ' %s: %s.',
                    self::counted($upstream, 'runtime subject is an upstream build', 'runtime subjects are upstream builds'),
                    $ended
                        ? 'move to a supported PHP branch, because php.net publishes no more fixes for this one'
                        : 'plan the move to a supported PHP branch now',
                );
            }
            if ($other > 0) {
                $line .= sprintf(
                    ' %s: %s come from the distribution or package source. Confirm that it %s PHP %s.',
                    self::counted($other, 'runtime subject is not proven to be an upstream build', 'runtime subjects are not proven to be upstream builds'),
                    $ended ? 'fixes can now only' : 'after that day, fixes can only',
                    $ended ? 'still supports' : 'will still support',
                    $branch,
                );
            }
            $lines[] = $line;
        }
        if (count($branchSupport) === 1 && $branchSupport[0]->subjectId === AdvisoryEvaluator::UNIDENTIFIED_SUBJECT_ID) {
            // The placeholder is no runtime subject, so it is not counted as one.
            $lines[] = '**PHP support status unknown:** no runtime subject was identified, so its PHP branch is not known. Unknown is not supported.';
        } elseif ($unknown > 0) {
            $lines[] = sprintf(
                '**PHP support status unknown:** %d of %s. The report shows no clear PHP version for %s, or this release has no support date for %s branch. Unknown is not supported.',
                $unknown,
                self::counted(count($branchSupport), 'runtime subject', 'runtime subjects'),
                $unknown === 1 ? 'it' : 'them',
                $unknown === 1 ? 'its' : 'their',
            );
        }

        return $lines;
    }

    /**
     * @param non-empty-list<RemediationAction> $actions
     * @param array<string, int> $counts
     */
    private static function recommendation(array $actions, array $counts): string
    {
        $steps = [];
        $upgradeFrom = null;
        $upgradeTo = null;
        $packageUpgrades = 0;
        $packageBuilds = [];
        $unknownSubject = false;
        $releaseUpgrades = 0;
        // Configuration reviews per step: each is named in the step whose advisories it belongs to.
        $releaseReviews = 0;
        $packageReviews = 0;
        $otherReviews = 0;
        foreach ($actions as $action) {
            if ($action->kind === RemediationActionKind::UpgradePhpRelease && $action->upgradeFrom !== null && $action->upgradeTo !== null) {
                ++$releaseUpgrades;
                $releaseReviews += (int) $action->configurationReview;
                $upgradeFrom = $action->upgradeFrom;
                if ($upgradeTo === null || version_compare($action->upgradeTo, $upgradeTo, '>')) {
                    $upgradeTo = $action->upgradeTo;
                }
            } elseif ($action->kind === RemediationActionKind::UpgradePackage) {
                ++$packageUpgrades;
                $packageReviews += (int) $action->configurationReview;
                $packageBuilds[] = $action;
            } else {
                $unknownSubject = $unknownSubject || $action->kind === RemediationActionKind::InvestigateUnknownSubject;
                $otherReviews += (int) $action->configurationReview;
            }
        }
        // A configuration review that comes with an upgrade belongs to advisories the Upgrade column
        // already counts, so it is named in that upgrade step; the Review step counts only the Review column.
        if ($upgradeFrom !== null) {
            $steps[] = sprintf('Upgrade PHP %s → %s', $upgradeFrom, $upgradeTo) . self::configurationReviewClause($releaseReviews, $releaseUpgrades);
        }
        if ($packageUpgrades > 0) {
            $target = $packageBuilds !== [] ? self::packageUpgradeTarget($packageBuilds) : null;
            $steps[] = ($target !== null
                ? sprintf('Upgrade the vendor PHP package to %s or later (%s)', $target, self::counted($packageUpgrades, 'advisory', 'advisories'))
                : sprintf('Upgrade the vendor PHP package to its fixed build (%s)', self::counted($packageUpgrades, 'advisory', 'advisories')))
                . self::configurationReviewClause($packageReviews, $packageUpgrades);
        }
        // The plan builder flags reviews only on upgrades; a flag elsewhere still gets a Review step.
        $reviews = ($counts['review'] ?? 0) + $otherReviews;
        if ($reviews > 0) {
            $steps[] = sprintf('Review the flagged configuration for %s', self::counted($reviews, 'advisory', 'advisories'));
        }
        if ($steps !== []) {
            // An upgrade does not settle advisories the evidence could not decide; say so next to it.
            $undecided = ($counts['no_verdict'] ?? 0) > 0
                ? sprintf('; %s more %s no verdict (see Details)', $counts['no_verdict'], $counts['no_verdict'] === 1 ? 'advisory has' : 'advisories have')
                : '';

            return implode('; then ', $steps) . $undecided;
        }
        if ($unknownSubject) {
            return 'Identify which PHP runtime serves this host, then re-run the audit';
        }
        if (($counts['no_verdict'] ?? 0) > 0) {
            /** @var array<string, non-empty-list<RemediationAction>> $reasons */
            $reasons = [];
            foreach ($actions as $action) {
                if (self::bucket($action->kind) === 'no_verdict') {
                    // The first clause carries the cause; later sentences add per-advisory detail.
                    $reason = $action->reason ?? $action->why;
                    // Advisories list different branches, so a branch gap is summarised by the branch alone.
                    if (preg_match('/\AThis advisory revision lists upstream fixes only for PHP [0-9., ]+, not for the ([0-9]+\.[0-9]+) branch\b/', $reason, $branch) === 1) {
                        // Only a branch that no assessed advisory covers at all hints at end of life; a newer
                        // branch is also missing from advisories published before it existed.
                        $reasons[($counts['fixed'] ?? 0) === 0 && ($counts['upgrade'] ?? 0) === 0
                            ? 'no advisory in this pack lists a fix for the PHP ' . $branch[1] . ' branch, which may be end of life; consider moving to a supported PHP branch'
                            : 'these advisories list no fix for the PHP ' . $branch[1] . ' branch, so whether it is affected is not encoded'][] = $action;
                        continue;
                    }
                    $clauses = preg_split('/(?<=[.;])\s/', $reason, 2);
                    $reasons[rtrim(is_array($clauses) ? $clauses[0] : '', '.;')][] = $action;
                }
            }

            if (count($reasons) === 1) {
                return sprintf('No change proposed: the evidence cannot decide %s: %s', self::counted($counts['no_verdict'], 'advisory', 'advisories'), lcfirst((string) array_key_first($reasons)));
            }
            // Several causes: name the most frequent ones with their counts, so the operator sees
            // which gap dominates without opening every section.
            uasort($reasons, static fn(array $a, array $b): int => count($b) <=> count($a));
            $named = [];
            $shown = 0;
            foreach (array_slice($reasons, 0, self::MAX_SUMMARY_CAUSES, true) as $cause => $causeActions) {
                $named[] = sprintf('%d: %s', count($causeActions), lcfirst((string) $cause));
                $shown += count($causeActions);
            }
            $rest = $counts['no_verdict'] - $shown;

            return sprintf(
                'No change proposed: the evidence cannot decide %s (%s%s)',
                self::counted($counts['no_verdict'], 'advisory', 'advisories'),
                implode('; ', $named),
                $rest > 0 ? sprintf('; %d more for other reasons, see Details', $rest) : '',
            );
        }

        return 'None: every assessed advisory is fixed';
    }

    private static function configurationReviewClause(int $reviews, int $advisories): string
    {
        return match (true) {
            $reviews <= 0 => '',
            $reviews >= $advisories => $advisories === 1
                ? ' and review the configuration for this advisory'
                : sprintf(' and review the configuration for all %d advisories', $advisories),
            default => sprintf(' and review the configuration for %d of the %d advisories', $reviews, $advisories),
        };
    }

    private static function counted(int $count, string $one, string $many): string
    {
        return sprintf('%d %s', $count, $count === 1 ? $one : $many);
    }

    /**
     * One build that covers every package upgrade: the highest by dpkg ordering when every rule is
     * Debian's or Ubuntu's, otherwise only a build that all of them share. Null when any is unnamed.
     *
     * @param non-empty-list<RemediationAction> $actions
     */
    private static function packageUpgradeTarget(array $actions): ?string
    {
        $target = null;
        $dpkg = true;
        $equal = true;
        foreach ($actions as $action) {
            if ($action->fixedBuild === null) {
                return null;
            }
            $dpkg = $dpkg && in_array($action->fixedBuildVendor, ['debian', 'ubuntu'], true);
            if ($target === null) {
                $target = $action->fixedBuild;
                continue;
            }
            if ($action->fixedBuild === $target) {
                continue;
            }
            $equal = false;
            $order = DpkgVersion::compare($action->fixedBuild, $target);
            if ($order === null) {
                return null;
            }
            if ($order > 0) {
                $target = $action->fixedBuild;
            }
        }

        return $equal || $dpkg ? $target : null;
    }

    private static function bucket(RemediationActionKind $kind): string
    {
        return match ($kind) {
            RemediationActionKind::UpgradePhpRelease, RemediationActionKind::UpgradePackage => 'upgrade',
            RemediationActionKind::InvestigateConfiguration => 'review',
            RemediationActionKind::NoActionRequired => 'fixed',
            default => 'no_verdict',
        };
    }

    /**
     * @param list<RemediationAction> $actions
     * @return array<string, non-empty-list<RemediationAction>>
     */
    private function groupBySubject(array $actions): array
    {
        $subjects = [];
        foreach ($actions as $action) {
            $subjects[$action->subjectId][] = $action;
        }

        return $subjects;
    }

    /**
     * @param non-empty-list<RemediationAction> $actions
     * @return list<non-empty-list<RemediationAction>>
     */
    private function groupByKind(array $actions): array
    {
        $groups = [];
        foreach ($actions as $action) {
            $groups[$action->kind->value][] = $action;
        }
        uksort($groups, static fn(string $left, string $right): int => array_search($left, self::KIND_ORDER, true) <=> array_search($right, self::KIND_ORDER, true));

        return array_values($groups);
    }

    /**
     * @param list<string> $lines
     * @param non-empty-list<RemediationAction> $group
     */
    private function appendSection(array &$lines, array $group): void
    {
        $first = $group[0];
        // For an upgrade, the highest fixed version covers every lower one in the group.
        $lead = $first;
        foreach ($group as $action) {
            if ($action->upgradeTo !== null && ($lead->upgradeTo === null || version_compare($action->upgradeTo, $lead->upgradeTo, '>'))) {
                $lead = $action;
            }
        }
        // For a package upgrade, the build that covers every advisory in the group; when none can be
        // named (unordered vendor builds, or one unnamed), the action names no build at all.
        $actionText = null;
        if ($first->kind === RemediationActionKind::UpgradePackage) {
            $target = self::packageUpgradeTarget($group);
            foreach ($group as $action) {
                if ($target !== null && $action->fixedBuild === $target) {
                    $lead = $action;
                    break;
                }
            }
            if ($target === null && array_filter($group, static fn(RemediationAction $action): bool => $action->fixedBuild !== null) !== []) {
                $actionText = RemediationPlanBuilder::UPGRADE_PACKAGE_ACTION . ' The authoritative fixed version is in each advisory source listed above.';
            }
        }

        $lines[] = sprintf('### %s — %s (%d)', SafeText::markdown($first->subjectLabel), self::kindTitle($first->kind), count($group));
        $lines[] = '';
        $lines[] = sprintf('- **Subject:** `%s`', SafeText::plain($first->subjectId, 128));
        $lines[] = sprintf('- **Kind:** `%s`', $first->kind->value);
        $lines[] = '- **Requires human approval:** yes';
        $lines[] = sprintf('- **Maintenance window likely needed:** %s', $first->maintenanceWindowRequired ? 'yes' : 'no');
        $lines[] = '';
        $lines[] = '**ADVISORIES**';
        foreach ($group as $action) {
            $lines[] = sprintf(
                '- %s — %s%s%s%s',
                SafeText::markdown($action->cve),
                SafeText::markdown($action->advisoryTitle),
                match (true) {
                    $action->upgradeTo !== null => ' (fixed upstream in ' . SafeText::markdown($action->upgradeTo, 32) . ')',
                    $action->fixedBuild !== null => ' (fixed in ' . SafeText::markdown($action->fixedBuild, 128) . ')',
                    default => '',
                },
                $action->configurationReview ? ' — **configuration review required**' : '',
                $action->sourceUrl !== null ? ' — ' . SafeText::markdown($action->sourceUrl, 256) : '',
            );
        }
        $lines[] = '';

        // An advisory with a configuration finding carries the same patch reason plus a separately
        // assessed configuration note; list each part once instead of the reason twice.
        $reasons = [];
        $configurationNotes = [];
        foreach ($group as $action) {
            $parts = preg_split(self::CONFIGURATION_NOTE_PATTERN, $action->reason ?? $action->why, 2, PREG_SPLIT_DELIM_CAPTURE);
            if ($parts === false || count($parts) !== 3 || trim($parts[2]) === '') {
                $reasons[$action->reason ?? $action->why] = true;
                continue;
            }
            $reasons[$parts[0]] = true;
            $configurationNotes[$parts[1] . $parts[2]] = true;
        }
        $reasons += $configurationNotes;
        $lines[] = '**WHY**';
        foreach (array_slice(array_keys($reasons), 0, self::MAX_REASONS) as $reason) {
            $lines[] = sprintf('- %s', SafeText::markdown((string) $reason, 1024));
        }
        if (count($reasons) > self::MAX_REASONS) {
            $lines[] = sprintf('- _%d more distinct reasons are in the JSON plan._', count($reasons) - self::MAX_REASONS);
        }
        $lines[] = '';

        $lines[] = '**EVIDENCE**';
        $shared = [];
        $advisoryFacts = 0;
        foreach ($group as $action) {
            foreach ($action->evidenceIds as $evidenceId) {
                if (str_starts_with($evidenceId, 'fact.advisory.')) {
                    ++$advisoryFacts;
                    continue;
                }
                $shared[$evidenceId] = true;
            }
        }
        if ($shared === [] && $advisoryFacts === 0) {
            $lines[] = '- _No specific evidence facts were cited for this subject._';
        }
        foreach (array_keys($shared) as $evidenceId) {
            $lines[] = sprintf('- `%s`', SafeText::plain((string) $evidenceId, 128));
        }
        if ($advisoryFacts > 0) {
            $lines[] = sprintf('- _plus %d per-advisory catalog and assessment facts (`fact.advisory.<CVE>.*`), listed per action in the JSON plan._', $advisoryFacts);
        }
        $lines[] = '';

        // Every advisory's prerequisites apply to the merged section, not only the lead's.
        $prerequisites = [];
        foreach ([$lead, ...$group] as $action) {
            foreach ($action->prerequisites as $prerequisite) {
                $prerequisites[$prerequisite] = true;
            }
        }
        $lines[] = '**PREREQUISITES**';
        if ($prerequisites === []) {
            $lines[] = '- _None._';
        }
        foreach (array_slice(array_keys($prerequisites), 0, self::MAX_REASONS) as $prerequisite) {
            $lines[] = sprintf('- %s', SafeText::markdown((string) $prerequisite, 512));
        }
        if (count($prerequisites) > self::MAX_REASONS) {
            $lines[] = sprintf('- _%d more distinct prerequisites are in the JSON plan._', count($prerequisites) - self::MAX_REASONS);
        }
        $lines[] = '';
        $lines[] = sprintf('**ACTION**  %s', SafeText::markdown($actionText ?? self::withoutSourceNote($lead), 1024));
        $lines[] = '';
        $lines[] = sprintf('**RISK**  %s', SafeText::markdown($lead->risk, 512));
        $lines[] = '';
        $lines[] = sprintf('**ROLLBACK**  %s', SafeText::markdown($lead->rollback, 512));
        $lines[] = '';
        $lines[] = sprintf('**VERIFICATION**  %s', SafeText::markdown($lead->verification, 512));
        $lines[] = '';
        $lines[] = '**UNKNOWN**';
        if ($lead->unknowns === []) {
            $lines[] = '- _Nothing outstanding._';
        } else {
            foreach ($lead->unknowns as $unknown) {
                $lines[] = sprintf('- %s', SafeText::markdown($unknown, 512));
            }
        }
        $lines[] = '';
        $lines[] = '---';
        $lines[] = '';
    }

    /** The per-advisory source is listed under ADVISORIES; keep the shared action text generic. */
    private static function withoutSourceNote(RemediationAction $action): string
    {
        if ($action->sourceUrl === null) {
            return $action->action;
        }
        $note = ' See the advisory source for the authoritative fixed version: ' . $action->sourceUrl;

        return str_ends_with($action->action, $note)
            ? substr($action->action, 0, -strlen($note)) . ' The authoritative fixed version is in each advisory source listed above.'
            : $action->action;
    }

    private static function kindTitle(RemediationActionKind $kind): string
    {
        return match ($kind) {
            RemediationActionKind::UpgradePhpRelease => 'upgrade the PHP release',
            RemediationActionKind::UpgradePackage => 'upgrade the vendor package',
            RemediationActionKind::InvestigateConfiguration => 'review configuration',
            RemediationActionKind::InvestigateUnknownSubject => 'identify the runtime',
            RemediationActionKind::AwaitVendorEvidence => 'no verdict: evidence missing',
            RemediationActionKind::VerifyWorkerIdentity => 'verify worker identity',
            RemediationActionKind::NoActionRequired => 'fixed, no action',
        };
    }

    /** @param list<string> $lines */
    private function appendWarnings(array &$lines, RemediationPlan $plan): void
    {
        if ($plan->warnings === []) {
            return;
        }
        $lines[] = '## Report warnings';
        $lines[] = '';
        foreach (array_values(array_unique($plan->warnings)) as $warning) {
            $lines[] = sprintf('- %s', SafeText::markdown($warning, 256));
        }
        $lines[] = '';
    }
}
