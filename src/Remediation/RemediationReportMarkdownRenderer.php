<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Remediation;

use voku\PhpRuntimeAudit\Advisories\AdvisoryCatalog;
use voku\PhpRuntimeAudit\Advisories\AdvisoryEvaluator;
use voku\PhpRuntimeAudit\Advisories\DpkgVersion;

/**
 * Renders a RemediationPlan as a human-readable REPORT.md. Pure text formatting; no I/O.
 *
 * The report opens with a summary (one row per distinct result), then the settings that help until
 * the update, then one section per distinct proposal and one table of all advisories. Nothing that
 * several runtime subjects share is repeated, so the length follows the number of different results.
 * The JSON plan keeps one action per assessment; this rendering only groups them.
 *
 * @phpstan-import-type OpenMitigation from RemediationPlan
 */
final class RemediationReportMarkdownRenderer
{
    private const LATEST_RELEASE_URL = 'https://github.com/voku/php-runtime-audit/releases/latest';
    private const MAX_REASONS = 6;
    private const MAX_SUMMARY_CAUSES = 3;
    private const MAX_ROW_LABELS = 3;
    private const MAX_EVIDENCE = 6;
    private const MAX_NAMED_ADVISORIES = 5;

    /** How much a catalogued setting achieves, the most effective first. */
    private const MITIGATION_EFFECTS = [
        'blocks-described-vector' => 'removes the described problem',
        'required-for-explicit-enable' => 'needed even after the update',
        'partial' => 'only limits the problem',
    ];

    /** The results of a subject or an advisory, in the order of the table columns. */
    private const NO_RESULTS = ['upgrade' => 0, 'review' => 0, 'no_verdict' => 0, 'not_affected' => 0, 'fixed' => 0];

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
        'not_affected',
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
            '**This report only proposes changes. Nothing has been applied, and every action requires explicit human approval first.**',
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

        $this->appendMitigations($lines, $plan->mitigations, $plan->mitigationsLeftOut);

        $lines[] = '## Details';
        $lines[] = '';
        $lines[] = 'One section per different proposal. The JSON plan has every action on its own, with all evidence.';
        $lines[] = '';
        $advisoryCount = count(array_unique(array_column($plan->actions, 'cve')));
        foreach ($this->groupByProposal($plan->actions) as $index => $group) {
            $this->appendSection($lines, $index + 1, $group, $advisoryCount);
        }
        $this->appendAdvisories($lines, $plan->actions);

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
            $counts = self::NO_RESULTS;
            foreach ($actions as $action) {
                $counts[self::bucket($action->kind)]++;
            }
            $recommendation = self::recommendation($actions, $counts);
            if ($counts['upgrade'] > 0) {
                ++$upgradeSubjects;
                $recommendations[$recommendation] = true;
            }
            $rows[sprintf(
                ' | %s | %s |',
                implode(' | ', $counts),
                SafeText::markdown($recommendation, 640),
            )][] = $actions[0]->subjectLabel;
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
        $lines[] = '| Runtime subject | Upgrade | Review | No verdict | Not affected | Fixed | Recommended action |';
        $lines[] = '|---|---:|---:|---:|---:|---:|---|';
        foreach ($rows as $result => $labels) {
            $labels = array_map(static fn(string $label): string => SafeText::markdown($label, 160), $labels);
            $names = self::countedNames($labels);
            $cut = count($names) > self::MAX_ROW_LABELS + 1;
            // One name can stand for several subjects, and every subject counts.
            $shown = array_slice(array_values(array_unique($labels)), 0, self::MAX_ROW_LABELS);
            $hidden = count(array_filter($labels, static fn(string $label): bool => !in_array($label, $shown, true)));
            $lines[] = '| ' . implode(', ', $cut ? array_slice($names, 0, self::MAX_ROW_LABELS) : $names)
                . ($cut ? sprintf(' and %d more (see Details)', $hidden) : '') . $result;
        }
        $lines[] = '';
        $lines[] = '_Upgrade_: evidence places the subject below a fix. _Review_: configuration needs a human look. _No verdict_: the evidence cannot decide either way (unknown is not safe). _Not affected_: the advisory leaves this PHP branch out of its affected versions. _Fixed_: evidence shows the fix is present.';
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

        return ($counts['not_affected'] ?? 0) > 0 ? 'None: every assessed advisory is fixed or does not affect this PHP branch' : 'None: every assessed advisory is fixed';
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
     * One build that covers every package upgrade. Debian's and Ubuntu's builds are ordered the dpkg way. Builds of
     * another vendor are ordered by their PHP release only, so the newest release must have one build. Null when any
     * build is unnamed, when the vendors differ, or when there is no such build.
     *
     * @param non-empty-list<RemediationAction> $actions
     */
    private static function packageUpgradeTarget(array $actions): ?string
    {
        $target = null;
        $ambiguous = false;
        $vendor = $actions[0]->fixedBuildVendor;
        $dpkg = in_array($vendor, ['debian', 'ubuntu'], true);
        foreach ($actions as $action) {
            if ($action->fixedBuild === null || $action->fixedBuildVendor !== $vendor) {
                return null;
            }
            if ($target === null || $action->fixedBuild === $target) {
                $target = $action->fixedBuild;
                continue;
            }
            $order = $dpkg ? DpkgVersion::compare($action->fixedBuild, $target) : self::comparePhpReleases($action->fixedBuild, $target);
            if ($order === null) {
                return null;
            }
            if ($order > 0) {
                $target = $action->fixedBuild;
                $ambiguous = false;
            } elseif ($order === 0 && !$dpkg) {
                $ambiguous = true;
            }
        }

        return $ambiguous ? null : $target;
    }

    /** Null when a build has no PHP release, or when the two are of different branches. */
    private static function comparePhpReleases(string $first, string $second): ?int
    {
        if (preg_match('/\A(?:[0-9]+:)?(([0-9]+\.[0-9]+)\.[0-9]+)/', $first, $a) !== 1
            || preg_match('/\A(?:[0-9]+:)?(([0-9]+\.[0-9]+)\.[0-9]+)/', $second, $b) !== 1
            || $a[2] !== $b[2]) {
            return null;
        }

        return version_compare($a[1], $b[1]);
    }

    private static function bucket(RemediationActionKind $kind): string
    {
        return match ($kind) {
            RemediationActionKind::UpgradePhpRelease, RemediationActionKind::UpgradePackage => 'upgrade',
            RemediationActionKind::InvestigateConfiguration => 'review',
            RemediationActionKind::NotAffected => 'not_affected',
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
     * Repeated names once, with their number: "3 × FPM worker (version 8.2.34)".
     *
     * @param list<string> $names
     * @return list<string>
     */
    private static function countedNames(array $names): array
    {
        $counted = [];
        foreach (array_count_values($names) as $name => $count) {
            $counted[] = ($count > 1 ? $count . ' × ' : '') . $name;
        }

        return $counted;
    }

    /**
     * One group per distinct proposal: runtime subjects whose actions of one kind lead to the same
     * steps share a group. What differs, the reasons and the advisories, is listed per subject in it.
     *
     * @param list<RemediationAction> $actions
     * @return list<non-empty-list<non-empty-list<RemediationAction>>> groups of subjects, each with its actions
     */
    private function groupByProposal(array $actions): array
    {
        $bySubject = [];
        foreach ($actions as $action) {
            $bySubject[$action->kind->value][$action->subjectId][] = $action;
        }
        $groups = [];
        foreach (self::KIND_ORDER as $kind) {
            $distinct = [];
            foreach ($bySubject[$kind] ?? [] as $subjectActions) {
                $lead = self::lead($subjectActions);
                $distinct[serialize([self::actionText($subjectActions), self::prerequisites($subjectActions), $lead->risk, $lead->rollback, $lead->verification, self::unknowns($subjectActions), $lead->maintenanceWindowRequired])][] = $subjectActions;
            }
            array_push($groups, ...array_values($distinct));
        }

        return $groups;
    }

    /**
     * The action whose steps cover every advisory of one subject and kind: the highest upstream
     * release or the package build that covers them all, otherwise the first one.
     *
     * @param non-empty-list<RemediationAction> $actions
     */
    private static function lead(array $actions): RemediationAction
    {
        $lead = $actions[0];
        $target = $lead->kind === RemediationActionKind::UpgradePackage ? self::packageUpgradeTarget($actions) : null;
        foreach ($actions as $action) {
            if ($target !== null && $action->fixedBuild === $target) {
                return $action;
            }
            if ($action->upgradeTo !== null && ($lead->upgradeTo === null || version_compare($action->upgradeTo, $lead->upgradeTo, '>'))) {
                $lead = $action;
            }
        }

        return $lead;
    }

    /** @param non-empty-list<RemediationAction> $actions */
    private static function actionText(array $actions): string
    {
        // When no build covers every advisory (unordered vendor builds, or one unnamed), the action names none.
        if ($actions[0]->kind === RemediationActionKind::UpgradePackage && self::packageUpgradeTarget($actions) === null
            && array_filter($actions, static fn(RemediationAction $action): bool => $action->fixedBuild !== null) !== []) {
            return RemediationPlanBuilder::UPGRADE_PACKAGE_ACTION . ' The authoritative fixed version is in each advisory source listed below.';
        }

        return self::withoutSourceNote(self::lead($actions));
    }

    /**
     * Every advisory's prerequisites apply to the merged section, not only the lead's. One that only
     * some of the advisories have ("Upgrading alone does not resolve this advisory") names them.
     *
     * @param non-empty-list<RemediationAction> $actions
     * @return list<string>
     */
    private static function prerequisites(array $actions): array
    {
        $prerequisites = [];
        foreach ($actions as $action) {
            foreach ($action->prerequisites as $prerequisite) {
                $prerequisites[$prerequisite][$action->cve] = true;
            }
        }
        $named = [];
        foreach ($prerequisites as $prerequisite => $cves) {
            $named[] = (count($cves) < count($actions) ? self::advisoryNames($cves) . ': ' : '') . $prerequisite;
        }

        return $named;
    }

    /**
     * The open questions of every advisory; one that names its own advisory is asked once for all of them.
     *
     * @param non-empty-list<RemediationAction> $actions
     * @return list<string>
     */
    private static function unknowns(array $actions): array
    {
        $unknowns = [];
        foreach ($actions as $action) {
            foreach ($action->unknowns as $unknown) {
                $unknowns[] = count($actions) > 1 ? str_replace($action->cve, 'any of these advisories', $unknown) : $unknown;
            }
        }

        return array_values(array_unique($unknowns));
    }

    /**
     * The advisories a statement applies to: by name when there are few, otherwise their number.
     *
     * @param array<string, true> $cves
     */
    private static function advisoryNames(array $cves): string
    {
        return count($cves) > self::MAX_NAMED_ADVISORIES ? count($cves) . ' advisories' : implode(', ', array_keys($cves));
    }

    /**
     * @param list<string> $lines
     * @param list<OpenMitigation> $mitigations
     * @param list<OpenMitigation> $leftOut
     */
    private function appendMitigations(array &$lines, array $mitigations, array $leftOut): void
    {
        if ($mitigations === [] && $leftOut === []) {
            return;
        }
        $lines[] = '## Settings that help until you have updated';
        $lines[] = '';
        if ($mitigations === []) {
            $lines[] = self::leftOutLine($leftOut);
            $lines[] = '';

            return;
        }
        $lines[] = 'The advisories name these settings. They do not replace the update, and this list does not say what is already set on this server. If an advisory has several rows, one of them alone may not be enough: see its source. Rows of different advisories can contradict each other or cost performance, so test a change before production.';
        $lines[] = '';
        $lines[] = '| Setting | Value | Only for | Effect | Advisory |';
        $lines[] = '|---|---|---|---|---|';
        $order = array_flip(array_keys(self::MITIGATION_EFFECTS));
        usort($mitigations, static fn(array $a, array $b): int => ($order[$a['effect']] ?? count($order)) <=> ($order[$b['effect']] ?? count($order)));
        foreach ($mitigations as $mitigation) {
            $lines[] = sprintf(
                '| %s | %s | %s | %s | %s |',
                SafeText::markdown($mitigation['setting'], 128),
                SafeText::markdown($mitigation['value']),
                self::mitigationLimit($mitigation),
                self::MITIGATION_EFFECTS[$mitigation['effect']] ?? SafeText::markdown($mitigation['effect'], 128),
                SafeText::markdown($mitigation['cve']),
            );
        }
        $lines[] = '';
        // A setting in the table is not called left out, even if it does not fit for another advisory.
        $shown = array_column($mitigations, 'setting');
        $leftOut = array_filter($leftOut, static fn(array $mitigation): bool => !in_array($mitigation['setting'], $shown, true));
        if ($leftOut !== []) {
            $lines[] = self::leftOutLine($leftOut);
            $lines[] = '';
        }
    }

    /** @param non-empty-array<OpenMitigation> $leftOut */
    private static function leftOutLine(array $leftOut): string
    {
        $names = [];
        foreach ($leftOut as $mitigation) {
            $limit = self::mitigationLimit($mitigation);
            $names[SafeText::markdown($mitigation['setting'], 128) . ($limit !== '' ? ' (' . $limit . ')' : '')] = true;
        }

        return 'Left out, because no PHP found here both fits and still needs them: ' . implode(', ', array_keys($names)) . '. The audit can miss a PHP: if you run one that fits, the JSON plan has the values.';
    }

    /** @param OpenMitigation $mitigation */
    private static function mitigationLimit(array $mitigation): string
    {
        $limit = AdvisoryCatalog::mitigationLimit($mitigation);

        return $limit !== '' ? SafeText::markdown($limit, 128) : '';
    }

    /**
     * Every advisory once, with what it is, where it is fixed and how many runtime subjects have which result.
     *
     * @param list<string> $lines
     * @param list<RemediationAction> $actions
     */
    private function appendAdvisories(array &$lines, array $actions): void
    {
        $advisories = [];
        foreach ($actions as $action) {
            $advisories[$action->cve][] = $action;
        }
        $lines[] = '## Advisories';
        $lines[] = '';
        $lines[] = 'The numbers count runtime subjects. _see source_: the report proposes no update for this advisory, so it names no version here.';
        $lines[] = '';
        $lines[] = '| Advisory | What it is | Fixed in | Upgrade | Review | No verdict | Not affected | Fixed | Source |';
        $lines[] = '|---|---|---|---:|---:|---:|---:|---:|---|';
        foreach ($advisories as $cve => $group) {
            $counts = self::NO_RESULTS;
            $versions = [];
            foreach ($group as $action) {
                $counts[self::bucket($action->kind)]++;
                $version = $action->upgradeTo ?? $action->fixedBuild;
                if ($version !== null) {
                    $versions[$version] = true;
                }
            }
            $lines[] = sprintf(
                '| %s | %s | %s | %s | %s |',
                SafeText::markdown($cve),
                SafeText::markdown($group[0]->advisoryTitle),
                match (true) {
                    $versions !== [] => implode(', ', array_map(static fn(int|string $version): string => SafeText::markdown((string) $version, 128), array_keys($versions))),
                    $group[0]->sourceUrl !== null => 'see source',
                    default => '',
                },
                implode(' | ', $counts),
                $group[0]->sourceUrl !== null ? SafeText::markdown($group[0]->sourceUrl, 256) : '',
            );
        }
        $lines[] = '';
    }

    /**
     * @param list<string> $lines
     * @param non-empty-list<non-empty-list<RemediationAction>> $group the actions of one kind, per subject
     */
    private function appendSection(array &$lines, int $number, array $group, int $allAdvisories): void
    {
        $lead = self::lead($group[0]);
        $lines[] = sprintf('### %d. %s: %s', $number, self::kindTitle($lead->kind), self::counted(count($group), 'runtime subject', 'runtime subjects'));
        $lines[] = '';
        $lines[] = '- **Action:** ' . SafeText::markdown(self::actionText($group[0]), 1024);
        self::appendItems($lines, 'Before you start', self::limited(
            array_map(static fn(string $prerequisite): string => SafeText::markdown($prerequisite, 512), self::prerequisites($group[0])),
            'prerequisites',
        ));
        if (in_array(self::bucket($lead->kind), ['upgrade', 'review'], true)) {
            $lines[] = '- **Risk:** ' . SafeText::markdown($lead->risk, 512);
            $lines[] = '- **Rollback:** ' . SafeText::markdown($lead->rollback, 512);
        }
        // Nothing changes for a PHP that is not affected, so there is nothing to check or to approve.
        $noChange = $lead->kind === RemediationActionKind::NotAffected;
        if (!$noChange) {
            $lines[] = '- **Check afterwards:** ' . SafeText::markdown($lead->verification, 512);
        }
        self::appendItems($lines, 'Still unknown', self::limited(
            array_map(static fn(string $unknown): string => SafeText::markdown($unknown, 512), self::unknowns($group[0])),
            'open questions',
        ));
        if (!$noChange) {
            $lines[] = sprintf(
                '- **Approval:** required before any change. Maintenance window likely needed: %s. Kind: `%s`',
                $lead->maintenanceWindowRequired ? 'yes' : 'no',
                $lead->kind->value,
            );
        }
        $lines[] = '';

        // Subjects with the same advisories for the same reasons share one entry.
        $results = [];
        foreach ($group as $actions) {
            $results[serialize(array_map(static fn(RemediationAction $action): array => [$action->cve, $action->reason ?? $action->why, $action->configurationReview], $actions))][] = $actions;
        }
        foreach ($results as $subjects) {
            $this->appendResult($lines, $subjects, $allAdvisories);
        }
    }

    /**
     * @param list<string> $lines
     * @param non-empty-list<non-empty-list<RemediationAction>> $subjects the actions per subject, for the same advisories and reasons
     */
    private function appendResult(array &$lines, array $subjects, int $allAdvisories): void
    {
        $ids = [];
        $evidence = [];
        foreach ($subjects as $actions) {
            $ids[SafeText::markdown($actions[0]->subjectLabel)][] = self::code($actions[0]->subjectId);
            foreach ($actions as $action) {
                foreach ($action->evidenceIds as $evidenceId) {
                    $evidence[str_starts_with($evidenceId, 'fact.advisory.') ? 'advisory' : 'shared'][$evidenceId] = true;
                }
            }
        }
        $names = [];
        foreach ($ids as $label => $labelIds) {
            $names[] = (count($labelIds) > 1 ? count($labelIds) . ' × ' : '') . $label . ' (' . implode(', ', $labelIds) . ')';
        }
        $lines[] = '**Applies to:** ' . implode(', ', $names);
        $lines[] = '';

        $advisories = [];
        $reviews = [];
        $reasons = [];
        $configurationNotes = [];
        foreach ($subjects[0] as $action) {
            $advisories[$action->cve] = true;
            if ($action->configurationReview) {
                $reviews[$action->cve] = true;
            }
            // An advisory with a configuration finding carries the same patch reason plus a separately
            // assessed configuration note; list each part once instead of the reason twice.
            $parts = preg_split(self::CONFIGURATION_NOTE_PATTERN, $action->reason ?? $action->why, 2, PREG_SPLIT_DELIM_CAPTURE);
            if ($parts === false || count($parts) !== 3 || trim($parts[2]) === '') {
                $reasons[$action->reason ?? $action->why][$action->cve] = true;
            } else {
                $reasons[$parts[0]][$action->cve] = true;
                $configurationNotes[$parts[1] . $parts[2]][$action->cve] = true;
            }
        }
        $lines[] = sprintf('- **Advisories (%d):** %s', count($advisories), count($advisories) === $allAdvisories && $allAdvisories > 1 ? 'all in the table below' : self::cves($advisories));
        $why = [];
        foreach ([$reasons, $configurationNotes] as $texts) {
            foreach ($texts as $text => $cves) {
                $why[] = (count($cves) < count($advisories) ? SafeText::markdown(self::advisoryNames($cves)) . ': ' : '') . SafeText::markdown((string) $text, 1024);
            }
        }
        self::appendItems($lines, 'Why', self::limited($why, 'reasons'));
        if ($reviews !== []) {
            $lines[] = '- **Configuration review required:** ' . self::cves($reviews);
        }
        $configuration = [];
        $other = [];
        foreach (array_keys($evidence['shared'] ?? []) as $id) {
            if (str_starts_with((string) $id, 'fact.configuration.')) {
                $configuration[] = self::code((string) $id);
            } else {
                $other[] = self::code((string) $id);
            }
        }
        $hidden = count($other) - self::MAX_EVIDENCE;
        if ($hidden > 0) {
            $other = [...array_slice($other, 0, self::MAX_EVIDENCE), sprintf('%d more in the JSON plan', $hidden)];
        }
        // The settings to look at are never cut: each entry can have settings of its own.
        $cited = [...$configuration, ...$other];
        if (isset($evidence['advisory'])) {
            $cited[] = sprintf('%d facts about single advisories (`fact.advisory.<CVE>.*`) in the JSON plan', count($evidence['advisory']));
        }
        $lines[] = '- **Evidence:** ' . ($cited !== [] ? implode(', ', $cited) : 'no specific evidence facts were cited');
        $lines[] = '';
    }

    /** An id as inline code; a backtick in it, or no text at all, would move the end of the code. */
    private static function code(string $id): string
    {
        $id = str_replace('`', "'", SafeText::plain($id, 128));

        return '`' . ($id !== '' ? $id : '(empty)') . '`';
    }

    /** @param array<string, true> $cves */
    private static function cves(array $cves): string
    {
        return implode(', ', array_map(SafeText::markdown(...), array_keys($cves)));
    }

    /**
     * One entry on the label's own line, several below it.
     *
     * @param list<string> $lines
     * @param list<string> $items
     */
    private static function appendItems(array &$lines, string $label, array $items): void
    {
        if (count($items) === 1) {
            $lines[] = sprintf('- **%s:** %s', $label, $items[0]);
        } elseif ($items !== []) {
            $lines[] = sprintf('- **%s:**', $label);
            foreach ($items as $item) {
                $lines[] = '  - ' . $item;
            }
        }
    }

    /**
     * @param list<string> $items
     * @return list<string>
     */
    private static function limited(array $items, string $what): array
    {
        $hidden = count($items) - self::MAX_REASONS;

        return $hidden > 0 ? [...array_slice($items, 0, self::MAX_REASONS), sprintf('_%d more distinct %s are in the JSON plan._', $hidden, $what)] : $items;
    }

    /** The source of each advisory is in the table of advisories; keep the shared action text generic. */
    private static function withoutSourceNote(RemediationAction $action): string
    {
        if ($action->sourceUrl === null) {
            return $action->action;
        }
        $note = ' See the advisory source for the authoritative fixed version: ' . $action->sourceUrl;

        return str_ends_with($action->action, $note)
            ? substr($action->action, 0, -strlen($note)) . ' The authoritative fixed version is in each advisory source listed below.'
            : $action->action;
    }

    private static function kindTitle(RemediationActionKind $kind): string
    {
        return match ($kind) {
            RemediationActionKind::UpgradePhpRelease => 'Upgrade the PHP release',
            RemediationActionKind::UpgradePackage => 'Upgrade the vendor package',
            RemediationActionKind::InvestigateConfiguration => 'Review the configuration',
            RemediationActionKind::InvestigateUnknownSubject => 'Identify the runtime',
            RemediationActionKind::AwaitVendorEvidence => 'No verdict, evidence missing',
            RemediationActionKind::VerifyWorkerIdentity => 'Verify the worker identity',
            RemediationActionKind::NotAffected => 'Not affected, no action',
            RemediationActionKind::NoActionRequired => 'Fixed, no action',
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
