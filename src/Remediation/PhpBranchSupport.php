<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Remediation;

use DateTimeImmutable;
use DateTimeZone;

/**
 * The php.net security support of the PHP branch one audited subject runs. It stands beside the
 * patch verdicts and changes none of them: a subject can have every catalogued fix on a branch that
 * gets no further ones.
 */
final readonly class PhpBranchSupport
{
    /** A branch counts as ending from this many days before its last day of security support. */
    private const ENDING_DAYS = 90;

    private function __construct(
        public string $subjectId,
        public ?string $branch,
        public ?string $securitySupportUntil,
        public PhpBranchSupportStatus $status,
        public bool $provenUpstreamBuild,
    ) {}

    /**
     * @param ?string $branch the subject's PHP branch, null when the report shows no clear version
     * @param bool $provenUpstreamBuild false means not proven: the build may come from a distribution, which can publish fixes of its own
     * @param array<string, string> $securitySupportUntil PHP branch => last day (YYYY-MM-DD) of security support
     * @param string $today UTC day (YYYY-MM-DD) to compare with
     */
    public static function assess(string $subjectId, ?string $branch, bool $provenUpstreamBuild, array $securitySupportUntil, string $today): self
    {
        $until = $branch !== null ? ($securitySupportUntil[$branch] ?? null) : null;
        // The last day itself is still supported. YYYY-MM-DD dates sort as text.
        $status = match (true) {
            $until === null => PhpBranchSupportStatus::Unknown,
            $today > $until => PhpBranchSupportStatus::Ended,
            $today >= (new DateTimeImmutable($until, new DateTimeZone('UTC')))->modify('-' . self::ENDING_DAYS . ' days')->format('Y-m-d') => PhpBranchSupportStatus::Ending,
            default => PhpBranchSupportStatus::Supported,
        };

        return new self($subjectId, $branch, $until, $status, $provenUpstreamBuild);
    }

    /** @return array{subject_id: string, branch: ?string, security_support_until: ?string, status: string, proven_upstream_build: bool} */
    public function toArray(): array
    {
        return [
            'subject_id' => $this->subjectId,
            'branch' => $this->branch,
            'security_support_until' => $this->securitySupportUntil,
            'status' => $this->status->value,
            'proven_upstream_build' => $this->provenUpstreamBuild,
        ];
    }
}
