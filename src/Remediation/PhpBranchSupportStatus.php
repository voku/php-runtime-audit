<?php

declare(strict_types=1);

namespace voku\PhpRuntimeAudit\Remediation;

/** Whether php.net publishes security fixes for a PHP branch on the day the plan is created. */
enum PhpBranchSupportStatus: string
{
    case Supported = 'supported';
    case Ending = 'ending';
    case Ended = 'ended';
    case Unknown = 'unknown';
}
