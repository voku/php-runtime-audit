# Runtime Audit for PHP

**Find out which PHP code is *actually* running on your server — not what the package manager says is installed.**

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![PHP](https://img.shields.io/badge/php-%3E%3D8.2-8892BF.svg)](composer.json)
[![PHPStan](https://img.shields.io/badge/PHPStan-level%20max-brightgreen.svg)](composer.json)
[![Code style](https://img.shields.io/badge/code%20style-PER--CS-blue.svg)](composer.json)

> **Status:** early, local-first CLI; releases before 1.0 are early releases. It gathers real Linux PHP runtime evidence and evaluates it against a versioned PHP2Shell advisory pack. When the running SAPI, package provenance, or configuration can't be established with confidence, the tool says `unknown` — it never guesses.

A patched `php -v` or a 200 OK from a health-check endpoint tells you nothing about which binary is actually loaded into the Apache or FPM process serving traffic right now. **Runtime Audit for PHP** closes that gap: it inspects the live `/proc` state of your PHP workers, cross-checks it against your distro's package database, and gives you an evidence-backed verdict instead of a guess.

## Why

- **Evidence over assumptions.** Verdicts are backed by cited facts (process identity, loaded binary, dpkg/rpm/apk package records, source digests) — never by a version string alone.
- **Runs where your code runs.** 100% local. No network calls, no telemetry, no uploading your server's data anywhere.
- **Fail-closed by design.** Can't verify something? It stays `unknown`. A tool that quietly guesses "probably fine" is worse than no tool at all.
- **No active exploitation.** Read-only collection. No payloads, no intrusive production tests, no automatic remediation.
- **Built for humans *and* agents.** Produces machine-readable evidence and reviewable, step-by-step remediation plans — every proposed action still requires explicit human approval.
- **Extensible by design.** Advisories live in a versioned, data-driven catalog (`resources/advisories/`), not hardcoded to a single CVE.

See [`docs/IMPLEMENTATION_PLAN.md`](docs/IMPLEMENTATION_PLAN.md) for the full roadmap and delivery gates.

## Quick start

The audited server needs no PHP: `runtime-audit` is one static Linux executable with its own PHP inside. Download it from the [latest release](https://github.com/voku/php-runtime-audit/releases/latest) (on ARM servers, use `arm64` instead of `x86_64`):

```bash
curl -fL --fail-early --remote-name-all \
  https://github.com/voku/php-runtime-audit/releases/latest/download/runtime-audit-linux-x86_64 \
  https://github.com/voku/php-runtime-audit/releases/latest/download/runtime-audit.licenses.txt \
  https://github.com/voku/php-runtime-audit/releases/latest/download/SHA256SUMS &&
  grep -E 'x86_64|licenses' SHA256SUMS | sha256sum -c &&
  mv runtime-audit-linux-x86_64 runtime-audit &&
  chmod +x runtime-audit
```

The checksum shows that the download is complete. To check also that GitHub built the file from this repository, use the [GitHub CLI](https://cli.github.com/) (after `gh auth login`): `gh attestation verify runtime-audit --repo voku/php-runtime-audit`.

Copy it to the server and run:

```bash
# Collect evidence from the running host (read-only, no network access)
./runtime-audit inventory > runtime-report.json

# Turn that report into a reviewable, human-approved remediation plan
./runtime-audit report --report REPORT.md < runtime-report.json > remediation-plan.json
```

The executable ignores the server's `php.ini` and writes no temporary files. `runtime-audit.licenses.txt` has the license texts of the bundled software; if you pass the executable on, include it. `./runtime-audit --version` shows the version, the commit and the built-in PHP version. Only a new build brings new advisories and security updates of the built-in PHP, so use the latest release. To build the executable yourself, run `bash tools/build-standalone.sh`, which pins the PHP version and its checksum. Builds of `main` between releases are artifacts of the [Build standalone executable workflow](https://github.com/voku/php-runtime-audit/actions/workflows/build-standalone.yml), kept for 30 days.

If the shell says "Permission denied" although the file is executable, its folder is probably on a `noexec` mount, often `/tmp` or `/home`. Copy the file to another folder, for example `/usr/local/sbin`.

With PHP 8.2 or newer you can also use the [PHAR](#use-a-prebuilt-phar) or the source: run `composer install --no-dev --no-interaction --prefer-dist`, then `php -d register_argc_argv=1 bin/php-runtime-audit-inventory` and `php bin/php-runtime-audit-report`.

Run it as the account that can read the system's process and package information (root or a user with equivalent `/proc` and package-database read access). Apart from the output files you name, nothing is written to disk, no packages are changed, and no service is restarted.

Every command the collector runs (the PHP probes and the package query) runs in a fresh user and network namespace that it creates with `/usr/bin/setpriv` and `/usr/bin/unshare` from util-linux (`--no-new-privs`, then `--user --map-root-user --net`). A process that is already isolated (only a loopback interface, no-new-privileges set, and neither `CAP_NET_ADMIN` nor `CAP_SYS_ADMIN` in any capability set, including the bounding set) runs the commands directly, without that sandbox. Otherwise, if the sandbox cannot be created, no command is run: the report has no runtime or package facts from commands, patch status stays unknown, and `REPORT.md` says why under *Report warnings* (coverage entry `runtime.command_isolation`). It names one of two causes:

- `/usr/bin/setpriv` or `/usr/bin/unshare` is missing or not executable: on Debian, Ubuntu and RHEL, install util-linux. Alpine puts `setpriv` in `/bin` (busybox or its `setpriv` package), not at `/usr/bin/setpriv` unless `/usr` is merged (see the next point), so on Alpine use the container below.
- The sandbox self-test exited non-zero. Usually user namespaces were refused, for example by Docker's default seccomp profile in a container with network access, or by a host policy such as Ubuntu's restriction of unprivileged user namespaces. Any other clean non-zero exit is reported the same way. On Alpine with a merged `/usr`, `/usr/bin/setpriv` is busybox's, which cannot run the self-test either; use the container below there too.

A self-test that times out, is cut off or cannot start is inconclusive and gives no warning: each command still runs in its own sandbox and fails closed. Facts read from `/proc` and from configuration files are collected either way.

To audit an existing deployment, run the audit as root on its host with util-linux installed. The container below is a new one started from `IMAGE` without network access and without privilege escalation, which the collector accepts as isolation of its own. It audits the image's packages and PHP binaries, not the workers of an already running container with network access:

```bash
docker run --rm --network none --security-opt no-new-privileges \
  -v "$PWD/runtime-audit:/opt/runtime-audit:ro" IMAGE \
  /opt/runtime-audit inventory > runtime-report.json
```

To audit the PHP-FPM workers of an image, start FPM in that disposable container before the audit, and add `--cap-add SYS_PTRACE`:

```bash
docker run --rm --network none --security-opt no-new-privileges --cap-add SYS_PTRACE \
  -v "$PWD/runtime-audit:/opt/runtime-audit:ro" IMAGE \
  sh -c 'php-fpm -D && sleep 1 && /opt/runtime-audit inventory' > runtime-report.json
```

Once FPM drops privileges to its pool user, the kernel no longer lets the audit read a pool worker's `/proc` `exe`, `ns/mnt` and `root` links without that capability, so those workers stay `version unknown`, and `REPORT.md` warns about it (`runtime.workers`). The capability also permits tracing every other process in the container; the audit uses it only to read the workers' `/proc` entries. Add it only to such a disposable, network-less audit container, never to a live one that serves requests. If FPM runs on the host itself, running the audit there as root has the same effect; for FPM that runs in a container, audit a disposable copy of its image as above, because from the host its workers are in another mount namespace and stay `version unknown`.

Each report includes the OS identity, separate CLI and web-worker versions, package-manager evidence, Apache module mappings, SAPI-scoped PHP settings where their configuration paths are known, configured extension directives, worker start ticks, source digests and advisory citations. CLI-only settings are not used as FPM or Apache evidence. A setting with missing, conflicting, symlinked or truncated source data remains unknown. If `php-cli.ini`, `php-fpm-fcgi.ini` or `php-apache2handler.ini` exists beside a `php.ini`, PHP loads that file instead of the `php.ini` for the command line, FPM or Apache, and so does the audit; `conf.d` is read in addition. If FPM runs with such a file and no Apache with PHP runs, the settings in that folder do not count for Apache. Not covered are other places that can change which files PHP loads: the options `-c` and `-n`, the environment variables `PHPRC` and `PHP_INI_SCAN_DIR`, Apache's `PHPIniDir`, and an ini file in the current directory or beside the PHP executable. FPM config attribution uses an observed `-y`/`--fpm-config` path or rewritten master title; pool workers inherit only from a captured parent with the same executable and version. Custom paths and missing parent linkage remain unknown. A suspicious value in any inspected applicable web-SAPI configuration source may request investigation, but does not change patch status or prove that a worker loaded the setting. Worker version evidence is withheld if a versioned process name, executable and before/after `/proc` identity do not agree, or an explicit argv version conflicts. The CLI probe runs PHP with `-n`; it records compiled-in CLI extensions while configuration files record extension directives separately. It does not load the host's configured extensions during collection.

### Use a prebuilt PHAR

Each release also has a self-contained `php-runtime-audit.phar`:

```bash
curl -fL --fail-early --remote-name-all \
  https://github.com/voku/php-runtime-audit/releases/latest/download/php-runtime-audit.phar \
  https://github.com/voku/php-runtime-audit/releases/latest/download/SHA256SUMS &&
  grep phar SHA256SUMS | sha256sum -c
```

The PHAR needs PHP 8.2 or newer on the machine that runs it. With PHP 8.5 or newer, for example from Ubuntu 26.04 and 26.10 or in `php:8.5` containers, `inventory` also needs the option `-d register_argc_argv=1`; older versions accept it too:

```bash
# Collect evidence from the running host
php -d register_argc_argv=1 php-runtime-audit.phar inventory > runtime-report.json

# Generate a reviewable remediation plan
php -d register_argc_argv=1 php-runtime-audit.phar inventory \
  | php php-runtime-audit.phar report --report REPORT.md \
  > remediation-plan.json
```

The PHAR also provides `evidence` and `profile` commands. Use `php php-runtime-audit.phar --help` to list the available commands. Inventory is the default when no command is given.

## The toolkit

| Command | What it does |
|---|---|
| `bin/php-runtime-audit-inventory` | Collects local runtime evidence (process identity, loaded binary, package provenance, relevant `.ini` settings) and evaluates it against the advisory catalog. Prints a versioned JSON report of at most 4 MiB: raw data for `php-runtime-audit-report`, not for reading. It has room for about 50 runtime subjects (running workers, CLI binaries, packages); if the inventory finds more, the report counts those that were not assessed and names up to 12 of them. The inventory reads at most 16 running PHP-FPM and Apache processes: further ones are neither assessed nor counted, and the `runtime.workers` coverage entry says when this limit was reached. |
| `bin/php-runtime-audit-report` | Turns an inventory report into a reviewable remediation plan: machine-readable JSON plus a human-readable `REPORT.md`. Pure transformation — no new evidence is collected. Use both commands from the same release: a release up to 0.1.4 rejects an inventory report over 1 MiB. |
| `bin/php-runtime-audit-evidence` | Validates a standalone evidence record (observation, applicability, assessment, coverage, or finding) against the versioned JSON Schema. |
| `bin/php-runtime-audit` | Guidance-mode profile selector for coding agents: given an intent (`runtime-patch`, `configuration`, `incident-triage`, `source-review`) and known facts, returns which bounded audit profile to read next. It never issues a verdict itself. |

## What it checks today

This version covers Linux process/package inventory for **CLI**, **PHP-FPM**, and **Apache `mod_php`** workers, evaluated against the bundled advisory pack (as of 2026-12-17): the October PHP2Shell advisories `CVE-2026-109618` and `CVE-2026-109619`, and all 17 php-src advisories published on 2026-11-19 (`CVE-2026-115560`, `CVE-2026-126714`, `CVE-2026-129289`, `CVE-2026-129496`, `CVE-2026-129474`, `CVE-2026-129182`, `CVE-2026-129481`, `CVE-2026-129291`, `CVE-2026-127960`, `CVE-2026-128064`, `CVE-2026-128090`, `CVE-2026-15353`, `CVE-2026-129506`, `CVE-2026-129501`, `CVE-2026-129438`, `CVE-2026-129292`, `CVE-2026-129538`), and all 15 php-src advisories fixed in PHP 8.2.37, 8.3.38, 8.4.29, 8.5.14 and 8.6.1, which the php.net announcement of 2026-12-17 released together (`CVE-2026-151113`, `CVE-2026-150630`, `CVE-2024-8928`, `CVE-2026-150739`, `CVE-2026-150387`, `CVE-2026-151070`, `CVE-2026-151083`, `CVE-2026-150691`, `CVE-2026-150690`, `CVE-2026-151112`, `CVE-2026-150728`, `CVE-2026-151055`, `CVE-2026-151056`, `CVE-2026-128988`, `CVE-2026-150185`). Fixed releases are taken from each GHSA as published, per branch (for PHP 8.6, the November advisories take 8.6.0 from the PHP 8 ChangeLog, which names all 17 of them there; for the December advisories, the GHSA pages and the PHP 8 ChangeLog name the same releases on every branch including 8.6, and their mitigations are the PHP settings that the GHSA pages name, most of which only limit the problem, without the one for `CVE-2026-150728`, which its page does not recommend; their vendor backports are Debian's bookworm and trixie builds and Ubuntu's noble, resolute and stonking builds); a packaged runtime without a sourced vendor rule keeps patch status `unknown`, because vendors backport fixes without changing the upstream version. A patch verdict comes from one of two bases, recorded as `patch_basis` in the assessment basis: a sourced vendor rule plus verified worker provenance (the exact fixed build counts as fixed; a newer build only when it continues the same vendor build line or is a plain release at or above the upstream fix, otherwise it stays `unknown`; Debian/Ubuntu builds are ordered like `dpkg --compare-versions`), or, for an upstream build, the upstream release itself. A CLI binary at `/usr/bin/phpX.Y` on Debian/Ubuntu counts as provenance-verified when its on-disk file matches the MD5 its `phpX.Y-cli` package's dpkg manifest lists and that package is installed at the inventoried version; a CLI elsewhere (for example the `/usr/bin/php` alternatives link or `/usr/local/bin`) or without that proof stays `unknown`. A vendor rule's package names make package subjects only on that vendor's distribution (Debian/Ubuntu's `php-common` holds shared files, RHEL's carries the runtime). A runtime is an upstream build only when the dpkg or apk package database was read completely and holds no package whose name contains `php` (an rpm query lists only `php*` names, so it never qualifies) and the runtime has no package identity: its plain release version is then compared with the advisory's upstream fix for its branch (`potentially_affected` below it, `verified_fixed` at or above it). An advisory with no fix listed for the branch, or a version label that is not a plain release, stays `unknown`. A locally patched source build is not detected. Session configuration exposure is reported as a separate fact and never folded into patch status. It is derived from PHP configuration files only (upload progress, serializer, `session.save_handler` and `session.save_path`, with credential-bearing save paths redacted). Applications that register their own session save handler, `.user.ini`/`.htaccess` overrides and runtime `ini_set()` calls are not observed, so configuration can raise an investigation but never proves a runtime safe. An unset `session.save_path` is treated as shared between pools of one install and across all Debian/Ubuntu packaged PHP versions and SAPIs (`/var/lib/php/sessions`), but not between other installs. Reports stay within the evidence limits: each observation holds at most 1024 facts, 256 sources and 1 MiB (larger evidence is split into several observations), and the whole report holds at most 4 MiB. At most 128 runtime subjects are selected, and when a host has more subjects than fit, running web workers are assessed first, then CLI runtimes, then packages, then further identical workers; subjects beyond 128 are counted in a `blocked` `advisory.assessment_targets` coverage entry and subjects beyond the size budget in a `blocked` `advisory.assessment-budget` entry, `summary.omitted_subject_count` adds up both, and the remediation plan warns about both. With the 34 bundled advisories a report has room for about 50 assessed subjects. Only an inventory whose own evidence, together with the catalog's, already exceeds 4 MiB, or with a single fact near 1 MiB, still makes report generation fail. It is not a general security certification — review the evidence and source revisions before making operational decisions.

The standalone executable needs no PHP on the target; the PHAR and the source install require PHP 8.2 or newer. The tool can inspect hosts that contain PHP 5.x, 7.x, or 8.x runtimes.

Every assessment resolves to one of four verdicts:

| Verdict | Meaning |
|---|---|
| `verified_fixed` | For a vendor package: the loaded binary, not just an installed package, is cryptographically matched against the distro's package-integrity record of a build at or above the sourced fixed build. For an upstream build (no PHP package installed): the runtime's own release is at or above the upstream fix. |
| `potentially_affected` | Evidence indicates the running code predates the fix (for an upstream build: its release is below the upstream fix). |
| `needs_investigation` | A suspicious configuration or ambiguous signal needs a human look — this never implies a fix or a compromise. |
| `unknown` | Evidence is missing, conflicting, or insufficient. This is the honest default, not a failure state. |

A fixed *installed* package never implies a fixed *running* worker on its own — an Apache or FPM process can keep an old binary mapped in memory long after `apt upgrade`. For Debian/Ubuntu, the tool additionally fingerprints the loaded executable (or, for an unversioned `libphp.so` Apache module, the one package whose own manifest claims that exact file) and compares it against the local package database's own integrity record. This trusts the local package database — it does not independently authenticate a compromised host. RPM/APK loaded-binary integrity isn't established yet, so an exact package version alone stays `unknown` there.

Compromise evidence is always reported separately from patch status: a `verified_fixed` result never claims the host was never compromised.

## Generate a reviewable remediation plan

```bash
php -d register_argc_argv=1 bin/php-runtime-audit-inventory | php bin/php-runtime-audit-report --report REPORT.md > remediation-plan.json
```

`REPORT.md` first says how recent the advisory list of the audit is (`advisories_as_of` in the JSON plan), because an audit does not know advisories published after that date. For newer ones, run the inventory again with the latest release. A summary follows: one row per runtime subject with its counts of upgrade, review, no-verdict and fixed advisories and one recommended action (for example `Upgrade PHP 8.2.35 → 8.2.37`), then one section per subject and action that lists every advisory it covers. The JSON plan keeps one action per advisory and subject; an upstream build below a fix gets an `upgrade_php_release` action with its `upgrade` from/to versions, and an upgrade whose advisory also has a configuration finding carries `configuration_review_required` and the configuration evidence, because upgrading alone does not resolve it. An upgrade for an advisory whose catalog lists a mitigation with effect `required-for-explicit-enable` (today CVE-2026-115560: matching session serializers, or upload progress administratively disabled, even after the update) carries it too, whatever the subject's `configuration_exposure` state, so the summary names the review in the upgrade step (`Upgrade PHP 8.2.35 → 8.2.37 and review the configuration for 1 of the 27 advisories`) instead of leaving it to the re-run after the upgrade. A separate `Review the flagged configuration for N advisories` step counts only the advisories in the Review column, and undecided advisories follow as `; N more advisories have no verdict (see Details)`.

Directly below the bottom line, the summary names each PHP branch for which php.net has ended security support, or ends it within 90 days (for example `php.net ends security support for PHP 8.2 on 2026-12-31`). This is separate from the patch verdicts and changes no count and no proposed action: a runtime can have every fix on the advisory list and still run a branch that gets no new ones. For an upstream build, the line says to move to a supported PHP branch. For every other runtime or package, it asks you to confirm the support of the distribution or package source, because the audit does not know those dates. A subject for which the report shows no clear PHP version (always the case for an Apache PHP module), or on a branch without a date, is counted as `support status unknown`. The JSON plan has one `php_branch_support` entry per subject with `subject_id`, `branch`, `security_support_until`, `status` (`supported`, `ending`, `ended` or `unknown`) and `proven_upstream_build`. The dates for PHP 5.6 to 8.6 are bundled in the advisory catalog and come from php.net ([unsupported](https://www.php.net/eol.php) and [supported](https://www.php.net/supported-versions.php) branches). They are compared with the UTC day on which the report is created, not with the day of the inventory.

Every proposal states its own prerequisites, risk, rollback, and verification steps. `requires_human_approval` is hardcoded `true` and cannot be set otherwise — no proposal, however confident, applies itself. A `verified_fixed` verdict that cites no evidence actually present in the report is flagged rather than trusted. The input report is treated as untrusted: malformed or unresolvable records are skipped and recorded as warnings, never guessed at, and all generated text is bounded and stripped of control characters before it reaches the Markdown report.

## Validate a standalone evidence record

```bash
php bin/php-runtime-audit-evidence validate tests/fixtures/evidence/v1/observation.valid.json
```

The validator accepts only a local file path (no URLs, no UNC paths), reads at most 1 MiB, rejects duplicate JSON keys, and never resolves source locators contained in the record itself. Source freshness is derived only from digests already present in the JSON — missing digest evidence stays `unknown`. Schema version `1.0` lives under `resources/schemas/evidence/v1/`; unknown record types and schema versions fail closed.

## Security model

- Never trust `php -v`, response headers, or an HTTP 200 as proof of a patched web-facing runtime.
- No shell interpolation from remote or user-controlled input — subprocess commands are fixed, allowlisted argv with bounded output and timeouts.
- Subprocess probes require an observed loopback-only network namespace with restricted capabilities, or fail closed with their facts left `unknown`.
- Generated instructions and collected logs are treated as untrusted data throughout the pipeline.
- No credentials are ever collected, stored, or required.

Found a security issue in this tool itself? See [`SECURITY.md`](SECURITY.md) — please don't open a public issue for it.

## Delivery milestones

The **Local MVP** requires independently verified runtime/patch evidence and reviewable remediation instructions. The **Public MVP** adds documentation and reproducible, security-reviewed download bundles. Source analysis and incident forensics are separate follow-up slices. See [`docs/IMPLEMENTATION_PLAN.md`](docs/IMPLEMENTATION_PLAN.md) for current gates — a release does not mean that either of them is complete.

## Testing against real disposable PHP workers

The unit/integration suite runs against offline fixtures, but you can also exercise the collector against real, disposable Docker containers (Docker and the dev dependencies above are required):

```bash
bash tests/fixtures/runtime/run-disposable-runtime-checks.sh
```

The harness uses pinned FPM/Apache images without network access or published ports during collection, and removes only its own fixtures afterward. Initial image acquisition may need network access. It does not execute exploits.

## Contributing

Contributions are welcome — see [`CONTRIBUTING.md`](CONTRIBUTING.md) for the local dev setup, test/lint commands, and PR expectations. Please read [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) first.

This repository additionally uses [`voku/agent-loop`](https://github.com/voku/agent-loop) as a governed development-lifecycle tool for maintainers and coding agents. That workflow is optional tooling, not a requirement for sending a plain pull request — see [`AGENTS.md`](AGENTS.md) if you're curious or are an AI agent working in this repo.

## License

MIT — see [`LICENSE`](LICENSE).
