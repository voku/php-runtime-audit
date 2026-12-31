# Reading the report

[Back to the README](../README.md)

`report` creates two files from one inventory: `REPORT.md` for people, and the JSON plan for scripts and agents. It is a pure transformation, so you can create the report again from an old inventory.

## `REPORT.md` from top to bottom

| Section | What it says |
|---|---|
| Header | How recent the advisory list is. Later advisories were not checked: run the inventory again with the latest release. |
| Summary | The bottom line, PHP branches without security support, and one row per different result. Equal results share a row, and `3 ×` counts entries with the same name. |
| Report warnings | What the audit could not read or assess. The section is missing when there is nothing to warn about. |
| Settings that help until you have updated | [Settings that the advisories name](#settings-that-help). |
| Details | One section per different proposal: action, prerequisites, risk, way back, check, open questions. Below it, the affected PHP entries with their advisories, the reasons and the evidence. |
| Advisories | Every advisory once: what it is, the fixed version when the report proposes an update (otherwise "see source"), the number of entries per result, and the source. |

A "runtime subject" is one PHP that the audit found: a running worker, a PHP binary, or an installed package. The id behind it, such as `worker-801-12350`, is the same in the JSON files.

"Read from the file" behind a version means that the audit was not able to isolate its commands, so it did not run this PHP and read the version from its file. In `runtime-report.json`, the fact `version_origin` says `read_from_file` for it. [Containers](containers.md#how-the-audit-isolates-its-commands) explains when this happens.

Entries share an action only when action, prerequisites, risk, way back, check and open questions are the same. The JSON plan still has one action per advisory and entry.

## The recommended action

- `Upgrade PHP 8.2.35 → 8.2.37`: an upstream build, for example an official Docker image.
- `Upgrade the vendor PHP package to … or later`: a package of the distribution. The version comes from the advisory list of this tool, never from the inventory. When no single version covers every advisory, the report names none.
- `… and review the configuration for 1 of the 27 advisories`: the update alone does not solve this one. Today this is CVE-2026-115560, which also needs matching session serializers, or upload progress switched off by the administrator, even after the update.
- `Review the flagged configuration for N advisories`: only the advisories of the Review column.
- `N more advisories have no verdict`: see their reasons in the details.

Every proposal needs the approval of a person. No proposal applies itself, and nothing can switch that off.

## Settings that help

The table lists the settings that the advisories name, for each advisory that is still open for at least one entry. The most effective ones come first:

| Effect | Meaning |
|---|---|
| removes the described problem | According to the advisory, the described attack does not work with this setting. |
| needed even after the update | The update alone is not enough. |
| only limits the problem | It reduces the damage or closes one of several ways. |

"Only for" says which PHP can use the setting: a kind (PHP-FPM, the Apache module or `php-cgi`), a PHP version, or both. An empty cell means every PHP. The table leaves out a setting that fits none of the open entries, for example `fatal_error_backtraces` on a server with PHP 8.3 only, and names it in the line below. When the version or the kind of an entry is unknown, its settings stay in the table. When the report has no room to assess every entry, the table leaves out no setting.

The settings do not replace the update. The audit does not check which of them are already set on the server, and it changes none. If an advisory has several rows, one of them alone may not be enough: see its source. Rows of different advisories can contradict each other, and some have a cost, for example `pm.max_requests = 1`. Test a change before production.

## End of PHP support

Below the bottom line, the summary names each PHP branch for which php.net has ended security support or ends it within 90 days. This changes no verdict: a PHP can have every fix of the list and still run a branch that gets no new ones.

- For an upstream build, the line says to move to a supported branch.
- For everything else, it asks you to confirm the support of the distribution or package source, because the audit does not know those dates.
- An entry without a clear PHP version is counted as `support status unknown`. This is always the case for an Apache PHP module. The same happens for a branch without a known date.

The dates for PHP 5.6 to 8.6 are part of the tool and come from php.net ([ended](https://www.php.net/eol.php) and [supported](https://www.php.net/supported-versions.php) branches). They are compared with the UTC day on which the report is created, not with the day of the inventory.

## The JSON plan

| Field | Content |
|---|---|
| `advisories_as_of` | Date of the advisory list. |
| `actions` | One action per advisory and entry, with `why`, `evidence_ids`, `prerequisites`, `risk`, `rollback`, `verification` and `unknown`. |
| `actions[].upgrade` | `from` and `to`, for an upstream build (`upgrade_php_release`). |
| `actions[].fixed_build` | The fixed package version, for `upgrade_package`. |
| `actions[].configuration_review_required` | Set when the update alone does not solve the advisory. |
| `mitigations` | The settings from above, with `cve`, `setting`, `value`, `effect`, `php_since`, `sapis` and `source_url`. `effect` is `blocks-described-vector`, `required-for-explicit-enable` or `partial`. `php_since` is the first PHP branch with the setting, or `null`. `sapis` has `fpm`, `apache` or `cgi`; an empty list means every kind. |
| `mitigations_left_out` | The same for the settings that fit no open entry. |
| `php_branch_support` | One entry per runtime subject with `subject_id`, `branch`, `security_support_until`, `status` (`supported`, `ending`, `ended` or `unknown`) and `proven_upstream_build`. |
| `warnings` | The warnings of `REPORT.md` in full length. |

`requires_human_approval` is always `true`, and `automatic_apply` is always `false`.

## How far you can trust it

The report command treats its input as untrusted. It skips malformed records and warns about them, and it cleans and shortens every text before it reaches `REPORT.md`. A `verified_fixed` or `not_affected` result without matching evidence in the same report is downgraded to "no verdict" with a warning.

"Fixed" is about the patch only. Whether someone attacked the server before is a separate question that the audit does not answer.
