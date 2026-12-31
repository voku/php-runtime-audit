# Runtime Audit for PHP

**Which PHP is *really* running on this server, and which security fixes is it missing?**

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![PHP](https://img.shields.io/badge/php-%3E%3D8.2-8892BF.svg)](composer.json)
[![PHPStan](https://img.shields.io/badge/PHPStan-level%20max-brightgreen.svg)](composer.json)
[![Code style](https://img.shields.io/badge/code%20style-PER--CS-blue.svg)](composer.json)

`php -v` shows only the PHP of the command line. An Apache or PHP-FPM process can keep running an old binary long after `apt upgrade`. This tool reads the running processes, compares them with the package database of the server, and checks the result against 34 PHP security advisories (as of 2026-12-17).

- **One file, no setup.** The server needs no PHP, no Composer and no network access.
- **Read-only.** It changes nothing and sends nothing. You decide about every step in the report.
- **No guessing.** When the evidence is missing, the answer is "no verdict", not "probably fine".

> Releases before 1.0 are early releases. This is not a general security certification: review the evidence before you act on it.

## Quick start

**1. Download** the [latest release](https://github.com/voku/php-runtime-audit/releases/latest) and check that the file is complete. On an ARM server, write `arm64` instead of `x86_64`.

```bash
curl -fLO https://github.com/voku/php-runtime-audit/releases/latest/download/runtime-audit-linux-x86_64 &&
  curl -fsSL https://github.com/voku/php-runtime-audit/releases/latest/download/SHA256SUMS |
  grep x86_64 | sha256sum -c &&
  install -m 755 runtime-audit-linux-x86_64 runtime-audit
```

**2. Run it** as root on the Linux server that you want to check. If that server has no network access, copy the file `runtime-audit` to it first.

```bash
./runtime-audit inventory > runtime-report.json
./runtime-audit report --report REPORT.md < runtime-report.json > remediation-plan.json
```

**3. Read `REPORT.md`.** The first screen says what to do.

"Permission denied", a container, Alpine, or PHP 8.2 or newer already installed? See [Installation](docs/installation.md) and [Containers](docs/containers.md).

## What you get

This is a part of the report for a test host with PHP-FPM 8.3.36, in the layout of releases after 0.1.5:

> **Bottom line:** 3 of 3 runtime subjects need an upgrade. Upgrade PHP 8.3.36 → 8.3.38 and review the configuration for 1 of the 28 advisories.
>
> | Runtime subject | Upgrade | Review | No verdict | Not affected | Fixed | Recommended action |
> |---|---:|---:|---:|---:|---:|---|
> | FPM worker (pid evidence; version 8.3.36), PHP-FPM executable /usr/local/sbin/php-fpm (PHP 8.3.36), CLI binary /usr/local/bin/php (PHP 8.3.36) | 28 | 0 | 0 | 4 | 2 | Upgrade PHP 8.3.36 → 8.3.38 and review the configuration for 1 of the 28 advisories |
>
> **Settings that help until you have updated**
>
> | Setting | Value | Only for | Effect | Advisory |
> |---|---|---|---|---|
> | catch\_workers\_output | no in affected pools | PHP-FPM | removes the described problem | CVE-2026-129291 |
> | opcache.jit | disable | PHP 8.0 or later | removes the described problem | CVE-2026-150691 |
> | file\_uploads | 0 where uploads are not needed |  | only limits the problem | CVE-2024-8928 |

The full report also has the steps with prerequisites, risk and way back, the reason for each result, and a table of all advisories. `remediation-plan.json` has the same for scripts and agents, with all evidence. [Reading the report](docs/reading-the-report.md) explains both.

## What the results mean

| In `REPORT.md` | In the JSON files | Meaning |
|---|---|---|
| Fixed | `verified_fixed` | The evidence shows the fix for each PHP named in this row. Running workers and installed packages are assessed separately, because a fixed package does not make an old worker fixed. |
| Not affected | `not_affected` | The advisory leaves out this PHP branch, mostly because the affected code came later. The audit does not see code that somebody moved into an older branch. |
| Upgrade | `potentially_affected` | The evidence places the PHP below the fix. |
| Review | `needs_investigation` | A setting or an unclear signal needs a human look. This says nothing about a fix or an attack. |
| No verdict | `unknown` | The evidence is missing, contradictory or not enough. Do not read it as safe. |

"Fixed" never means that nobody attacked the server before. The audit does not look for traces of an attack.

## What it checks

- **PHP on Linux:** the command line, PHP-FPM, and Apache with `mod_php`.
- **Packages** of Debian 12 and 13 and of Ubuntu 24.04, 26.04 and 26.10. For RHEL 10 and Alpine 3.24, the list has the fixes that the distribution published up to December 2026; for Alpine 3.21 to 3.23, only those of the two October advisories. Packages of other distributions get "no verdict", unless the advisory does not affect their PHP branch. [The exact list](docs/coverage.md#packages-with-known-fixes)
- **Your own builds** and the official Docker images: their PHP version is compared with the fixed release. This needs a server without any PHP package, and a package database of Debian, Ubuntu or Alpine; otherwise they are treated like packages of other distributions.
- **Settings:** the session settings that matter for `CVE-2026-115560`.

Not checked: your application, Composer packages, PECL extensions, and advisories that are not on the list. [Coverage and limits](docs/coverage.md) has the list of all 34 advisories and the exact rules.

## Commands

| Command | What it does |
|---|---|
| `runtime-audit inventory` | Collects the evidence and prints a JSON report. This is the default. |
| `runtime-audit report` | Turns the JSON report into the plan and `REPORT.md`. It collects nothing. |
| `runtime-audit evidence` | Validates one evidence record against the JSON schema. |
| `runtime-audit profile` | Tells a coding agent which audit guide to read next. |

Use `inventory` and `report` from the same release. Only a new release knows newer advisories, so download the latest one before an audit. [Commands](docs/commands.md) has the details.

## Documentation

Installed with Composer? The package does not contain these pages; they are [on GitHub](https://github.com/voku/php-runtime-audit/tree/main/docs).

- [Installation](docs/installation.md): verify the download, required rights, PHAR, source, common problems
- [Containers](docs/containers.md): audit an image, PHP-FPM in a container, Alpine
- [Reading the report](docs/reading-the-report.md): sections of `REPORT.md`, settings, PHP support dates, JSON fields
- [Coverage and limits](docs/coverage.md): advisories, how a verdict is reached, what is not observed
- [Commands](docs/commands.md): all commands, limits, evidence records
- [Implementation plan](docs/IMPLEMENTATION_PLAN.md): roadmap and delivery gates; a release does not mean that all of them are complete

## Security model

- A version string, a response header or an HTTP 200 never proves that a running PHP is patched.
- The audit runs only fixed commands, with time and size limits, and without network access. If it cannot isolate them, it does not run them.
- Everything read from the server or from a report is treated as untrusted data.
- It collects no credentials, runs no exploit, and never applies a proposal by itself.

Found a security problem in this tool? Please follow [`SECURITY.md`](SECURITY.md) and do not open a public issue.

## Contributing

Contributions are welcome. [`CONTRIBUTING.md`](CONTRIBUTING.md) has the setup, the checks and the container tests; please also read the [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md). Maintainers and coding agents can use the optional [`voku/agent-loop`](https://github.com/voku/agent-loop) workflow, see [`AGENTS.md`](AGENTS.md).

## License

MIT, see [`LICENSE`](LICENSE).
