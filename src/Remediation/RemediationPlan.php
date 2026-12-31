<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Remediation;

/**
 * The full output of a remediation run: proposals plus any input problems found along the way.
 * A warning is never silently dropped; it always appears in both the JSON and the Markdown report.
 *
 * @phpstan-type OpenMitigation array{cve: string, setting: string, value: string, effect: string, php_since: string|null, sapis: list<string>, source_url: string}
 */
final readonly class RemediationPlan
{
    /**
     * @param list<RemediationAction> $actions
     * @param list<string> $warnings explicit record of malformed or unresolvable input, never hidden
     * @param ?string $advisoriesAsOf date (YYYY-MM-DD) of the advisory list the audit used, null if unknown
     * @param list<PhpBranchSupport> $branchSupport one entry per subject that has an action
     * @param list<OpenMitigation> $mitigations the catalogued settings of each advisory that is open for a subject which the setting fits; never read from the report
     * @param list<OpenMitigation> $mitigationsLeftOut the other settings of these advisories: they fit no subject that is still open
     */
    public function __construct(
        public string $generatedAt,
        public ?string $distribution,
        public array $actions,
        public array $warnings,
        public ?string $advisoriesAsOf = null,
        public array $branchSupport = [],
        public array $mitigations = [],
        public array $mitigationsLeftOut = [],
    ) {}

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return [
            'report_schema_version' => '1.0',
            'record_type' => 'remediation_plan',
            'generated_at' => $this->generatedAt,
            'distribution' => $this->distribution,
            'advisories_as_of' => $this->advisoriesAsOf,
            'php_branch_support' => array_map(static fn(PhpBranchSupport $support): array => $support->toArray(), $this->branchSupport),
            'automatic_apply' => false,
            'mitigations' => $this->mitigations,
            'mitigations_left_out' => $this->mitigationsLeftOut,
            'actions' => array_map(static fn(RemediationAction $action): array => $action->toArray(), $this->actions),
            'warnings' => $this->warnings,
        ];
    }
}
