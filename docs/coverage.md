# Coverage and limits

[Back to the README](../README.md)

## What the audit reads

- **PHP on Linux:** the command line, PHP-FPM, and Apache with `mod_php`. It can inspect hosts with PHP 5.x, 7.x and 8.x.
- **Processes:** which binary a worker really runs, its version, and when it started.
- **Packages:** the databases of dpkg, rpm and apk.
- **Settings:** PHP configuration files whose location is known. CLI settings never count for PHP-FPM or Apache.

## The advisories

The list is as of 2026-12-17. It has the two PHP2Shell advisories of October 2026, all 17 php-src advisories published on 2026-11-19, and all 15 that the php.net announcement of 2026-12-17 released together. Older and newer advisories are not checked.

The fixed releases are those of each GHSA page as published, per branch. For PHP 8.6, the November advisories take 8.6.0 from the PHP 8 ChangeLog. "Not affected" has the PHP branches that the page leaves out of the affected versions. A branch that is in neither column stays "no verdict" for that advisory. "Settings" says whether the advisory names PHP settings that help until the update; `CVE-2026-150728` names one that its page does not recommend, so it is not listed.

| Advisory | What it is | Fixed in PHP | Not affected | Settings |
|---|---|---|---|---|
| [CVE-2026-109618](https://www.php.net/archive/2026.php#2026-10-21-5) | PHP request parsing out-of-memory corruption | 8.2.35, 8.3.36, 8.4.27, 8.5.12 |  | yes |
| [CVE-2026-109619](https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp) | PHP stale request-owned global state | 8.2.35, 8.3.36, 8.4.27, 8.5.12 |  | yes |
| [CVE-2026-115560](https://github.com/php/php-src/security/advisories/GHSA-658j-r8rw-q6mx) | PHP session upload progress and serialization handler interaction | 8.2.36, 8.3.37, 8.4.28, 8.5.13, 8.6.0 |  | yes |
| [CVE-2026-126714](https://github.com/php/php-src/security/advisories/GHSA-fm2m-fjf5-v3cp) | PHP partially overwritten session files | 8.2.36, 8.3.37, 8.4.28, 8.5.13, 8.6.0 |  | yes |
| [CVE-2026-129289](https://github.com/php/php-src/security/advisories/GHSA-qc49-hpvq-g2w6) | PHP-FPM request smuggling through an unread HTTP request body | 8.2.36, 8.3.37, 8.4.28, 8.5.13, 8.6.0 |  | yes |
| [CVE-2026-129496](https://github.com/php/php-src/security/advisories/GHSA-gr4f-wgx5-jpfv) | PHP timezone cache use-after-free | 8.2.36, 8.3.37, 8.4.28, 8.5.13, 8.6.0 |  | yes |
| [CVE-2026-129474](https://github.com/php/php-src/security/advisories/GHSA-8mjj-2r7p-4hg2) | PHP use-after-free in magic method backtraces | 8.5.13, 8.6.0 | 8.2, 8.3, 8.4 | yes |
| [CVE-2026-129182](https://github.com/php/php-src/security/advisories/GHSA-2fjv-p558-g82m) | PHP use-after-free via last\_fatal\_error\_backtrace after shutdown | 8.5.13, 8.6.0 | 8.2, 8.3, 8.4 | yes |
| [CVE-2026-129481](https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7) | PHP use-after-free after interrupted session shutdown | 8.3.37, 8.4.28, 8.5.13, 8.6.0 | 8.2 | yes |
| [CVE-2026-129291](https://github.com/php/php-src/security/advisories/GHSA-jm4m-qfqx-967m) | PHP-FPM epoll use-after-free (local privilege escalation) | 8.2.36, 8.3.37, 8.4.28, 8.5.13, 8.6.0 |  | yes |
| [CVE-2026-127960](https://github.com/php/php-src/security/advisories/GHSA-mmf9-xm3v-hg2x) | PHP denial of service through folded HTTP response headers | 8.2.36, 8.3.37, 8.4.28, 8.5.13, 8.6.0 |  | yes |
| [CVE-2026-128064](https://github.com/php/php-src/security/advisories/GHSA-f6gg-rchx-xw8j) | PHP mixed-case HTTPS and FTPS URLs can expose data in plaintext | 8.2.36, 8.3.37, 8.4.28, 8.5.13, 8.6.0 |  | no |
| [CVE-2026-128090](https://github.com/php/php-src/security/advisories/GHSA-68fq-fh7h-f8gr) | PHP PHAR OpenSSL signature bypass via algorithm downgrade | 8.2.36, 8.3.37, 8.4.28, 8.5.13, 8.6.0 |  | no |
| [CVE-2026-15353](https://github.com/php/php-src/security/advisories/GHSA-q23r-hr55-xmpg) | PHP SOAP information disclosure through malformed array dimensions | 8.2.36, 8.3.37, 8.4.28, 8.5.13, 8.6.0 |  | no |
| [CVE-2026-129506](https://github.com/php/php-src/security/advisories/GHSA-4646-p932-gw34) | PHP SOAP use-after-free when processing DTD entity references | 8.2.36, 8.3.37, 8.4.28, 8.5.13, 8.6.0 |  | no |
| [CVE-2026-129501](https://github.com/php/php-src/security/advisories/GHSA-x8r7-mg3g-74hg) | PHP double free during DOM XML serialization | 8.4.28, 8.5.13, 8.6.0 | 8.2, 8.3 | no |
| [CVE-2026-129438](https://github.com/php/php-src/security/advisories/GHSA-mg3p-mxj9-g2mm) | PHP incorrect RFC 3986 URI serialization for oversized input | 8.5.13, 8.6.0 | 8.2, 8.3, 8.4 | no |
| [CVE-2026-129292](https://github.com/php/php-src/security/advisories/GHSA-3mg3-cr28-46gc) | PHP-FPM status endpoint XSS via unescaped user and script fields | 8.2.36, 8.3.37, 8.4.28, 8.5.13, 8.6.0 |  | yes |
| [CVE-2026-129538](https://github.com/php/php-src/security/advisories/GHSA-5j3f-64r7-f564) | PHP-CGI out-of-bounds read and write during PATH\_INFO correction | 8.2.36, 8.3.37, 8.4.28, 8.5.13, 8.6.0 |  | yes |
| [CVE-2026-151113](https://github.com/php/php-src/security/advisories/GHSA-6mvj-rw88-vq2q) | PHP Apache module use-after-free during internal redirects | 8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1 |  | no |
| [CVE-2026-150630](https://github.com/php/php-src/security/advisories/GHSA-q3c8-9r63-7m6r) | PHP Apache module memory corruption after an included script is aborted | 8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1 |  | yes |
| [CVE-2024-8928](https://github.com/php/php-src/security/advisories/GHSA-626f-5vcj-8h2p) | Temporary files left behind by aborted requests can fill the disk | 8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1 |  | yes |
| [CVE-2026-150739](https://github.com/php/php-src/security/advisories/GHSA-2cjx-4p9f-p5vq) | Unbounded loop in DateTimeZone::getTransitions() can lead to denial of service | 8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1 |  | yes |
| [CVE-2026-150387](https://github.com/php/php-src/security/advisories/GHSA-q8fm-p8fx-h6r6) | PHP-FPM sample status page XSS via status values inserted as HTML | 8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1 |  | no |
| [CVE-2026-151070](https://github.com/php/php-src/security/advisories/GHSA-2pc2-jj6q-5rph) | MySQL string escaping bypass with the gb18030 charset can lead to SQL injection | 8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1 |  | no |
| [CVE-2026-151083](https://github.com/php/php-src/security/advisories/GHSA-588p-2r25-9crr) | Mysqlnd over-reads in greeting and column definition packets | 8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1 |  | no |
| [CVE-2026-150691](https://github.com/php/php-src/security/advisories/GHSA-72xx-jh52-448m) | JIT memory corruption after a process is terminated during a compilation | 8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1 |  | yes |
| [CVE-2026-150690](https://github.com/php/php-src/security/advisories/GHSA-846w-7xwm-8x7c) | OPcache shared cache type confusion can crash PHP workers | 8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1 |  | yes |
| [CVE-2026-151112](https://github.com/php/php-src/security/advisories/GHSA-jh9v-8282-q3w8) | PDO Firebird BLOB fetch can return uninitialized memory | 8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1 |  | no |
| [CVE-2026-150728](https://github.com/php/php-src/security/advisories/GHSA-8mvj-9vcm-2r68) | Session files handler leaks path existence in strict mode | 8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1 |  | no |
| [CVE-2026-151055](https://github.com/php/php-src/security/advisories/GHSA-m3cq-rxj5-32q9) | SOAP WSDL schema attribute that refers to itself can crash PHP | 8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1 |  | no |
| [CVE-2026-151056](https://github.com/php/php-src/security/advisories/GHSA-2j6r-mvv5-p6pf) | SOAP WSDL schema group references resolved without a depth limit can crash PHP | 8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1 |  | no |
| [CVE-2026-128988](https://github.com/php/php-src/security/advisories/GHSA-8w5p-3fr7-83xp) | Shell escaping bypass with legacy charsets can lead to command injection | 8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1 |  | yes |
| [CVE-2026-150185](https://github.com/php/php-src/security/advisories/GHSA-m3cg-vcm6-v2vc) | Stale multibyte state in shell escaping can hang requests on ZTS builds | 8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1 |  | no |

## Packages with known fixes

Distributions fix PHP without changing its upstream version. So a package gets a verdict only when the list has the fixed build of exactly this distribution release:

| Distribution | Known fixed builds |
|---|---|
| Debian 12 (bookworm) and 13 (trixie) | every advisory that lists a fix for the PHP version of this release |
| Ubuntu 24.04 (noble), 26.04 (resolute) and 26.10 (stonking) | every advisory that lists a fix for the PHP version of this release |
| RHEL 10 (`php` with PHP 8.3, and `php8.4`) | the advisories of October, November and December that Red Hat lists in its errata |
| Alpine 3.25 (`php83`, `php84`, `php85`) | October, November and December |
| Alpine 3.24 (`php84`) | October, November and December |
| Alpine 3.24 (`php83`, `php85`) | October and November |
| Alpine 3.23 (`php83`, `php84`, `php85`) and 3.22 (`php82`, `php83`, `php84`) | only the two October advisories |
| Alpine 3.21 (`php82`) | only the two October advisories |
| Everything else | none, so the result is "no verdict", or "not affected" where the advisory leaves out the PHP branch |

This is what Red Hat and Alpine had published on 2026-12-30, and for Alpine 3.25 on 2026-12-31. Where a fixed build is missing, the package can be vulnerable: Alpine 3.24, for example, had none for PHP 8.3 and 8.5 against the December advisories. For `php85`, Alpine does not name `CVE-2026-129474`, `CVE-2026-129182` and `CVE-2026-129438`, so these three stay "no verdict".

The audit does not know yet when only the packages of a distribution are not affected, so these advisories stay "no verdict" too. Red Hat says so for RHEL 10 and `CVE-2026-151113`, `CVE-2026-150630`, `CVE-2026-151112` and `CVE-2026-150185`.

A package name counts only on the distribution of its rule. For example, `php-common` of Debian and Ubuntu holds shared files, while the one of RHEL carries the runtime.

## How a verdict is reached

There are three ways to a verdict on a patch. The evidence names the one that was used as `patch_basis`.

**A package of the distribution** (`vendor_rule`)

- The exact fixed build counts as fixed. A newer build counts only when it continues the same build line of the distribution, or is a plain release at or above the upstream fix. Debian and Ubuntu builds are ordered like `dpkg --compare-versions`.
- For RHEL and Alpine, only the PHP release in the package version is compared. Another build of the same release, such as `8.4.29-r1` instead of `8.4.29-r0`, counts as fixed when this PHP release has the upstream fix. A pre-release such as `8.4.29_rc1-r0` stays "no verdict".
- Red Hat often has several builds of one PHP release, for example `8.3.38-1.el10_3` for RHEL 10.3 and `8.3.38-1.el10_0` for the extended support of RHEL 10.0. The list has one of them, and `REPORT.md` names this one on every RHEL 10. Install the build of the same PHP release that your RHEL release offers; the audit accepts it.
- Red Hat's extended support can also ship a fix under an older PHP release, for example `8.3.19-1.el10_0.2`. The audit does not know these builds and says that they need an upgrade.
- An installed package proves nothing about a running worker. For Debian and Ubuntu, the audit compares the MD5 of the loaded executable with the list that dpkg has for the package. For an Apache module without a version in its name (`libphp.so`), it looks for the one package that lists this file.
- `/usr/bin/phpX.Y` on Debian and Ubuntu is proven in the same way with the package `phpX.Y-cli`. The link `/usr/bin/php` and binaries elsewhere, such as in `/usr/local/bin`, stay "no verdict", unless the advisory does not affect their PHP branch.
- For RPM and Alpine, the audit cannot match a PHP file with its package yet. So running processes and binaries such as `/usr/bin/php84` stay "no verdict", unless the advisory does not affect their PHP branch.
- All this trusts the local package database. It cannot prove that nobody manipulated the host.

**An upstream build** (`upstream_release`), for example an official Docker image

- This applies only when the dpkg or apk database was read completely, has no package with `php` in its name, and the PHP belongs to no package. A virtual package of Alpine, such as `.phpexts-rundeps`, does not count: its name starts with a dot and it has no files. An rpm query lists only `php*` names, so it never qualifies.
- The plain version of PHP is then compared with the fixed release of its branch. Any other version label stays "no verdict".
- The audit does not see patches that someone added to such a build.

**The PHP branch alone** (`upstream_branch`)

- An advisory can leave out a whole PHP branch, mostly because the affected code came with a later one. The table above names these branches. A PHP of such a branch is "not affected".
- This needs the version of the PHP, but neither a known fixed build nor a proven package, so it works on every distribution. An unknown or contradictory version stays "no verdict", and so do all packages when the package list is incomplete, for example because of a half-installed package.
- When the list has a fixed build of the distribution for this package and advisory, that build decides instead. For an upstream build, `patch_basis` stays `upstream_release`.
- The audit does not see code that a distribution or somebody else moved into an older branch.
- `CVE-2026-129474` is special: PHP 8.2 to 8.4 contain the underlying error, but php-src knows no way to trigger it remotely there, so its advisory does not count them as affected. The report says so in the reason.

**When no command may run**, the audit reads the PHP version from the file, and on Alpine also the package list. The same three ways apply to these facts. A version text in a file proves as much as the output of `php -v`: it is what the binary says about itself. [Containers](containers.md#how-the-audit-isolates-its-commands) has the details.

When details of a process contradict each other, for example its name, its binary and its version, the audit reports no version for it.

## Session settings

`CVE-2026-115560` depends on settings. The audit reads upload progress, the serializer, `session.save_handler` and `session.save_path` from configuration files, and removes credentials from the save path. The result is a separate fact, never part of the patch verdict: it can ask for a review, but it never proves a PHP safe.

- An unset `session.save_path` counts as shared between the pools of one installation, and on Debian and Ubuntu between all packaged PHP versions (`/var/lib/php/sessions`).
- If `php-cli.ini`, `php-fpm-fcgi.ini` or `php-apache2handler.ini` exists beside a `php.ini`, PHP loads that file instead, and so does the audit. `conf.d` is read in addition. If PHP-FPM runs with such a file and no Apache with PHP runs, the settings in that folder do not count for Apache.
- PHP-FPM settings are matched to a worker through `-y`, `--fpm-config` or the title of the master process. A worker inherits them only from a master with the same binary and version.
- A setting with missing, contradictory, symlinked or truncated sources stays unknown.

## Not observed

- `.user.ini`, `.htaccess`, `ini_set()`, and session handlers that an application registers itself
- the PHP options `-c` and `-n`, the variables `PHPRC` and `PHP_INI_SCAN_DIR`, `PHPIniDir` of Apache, and an ini file in the current directory or beside the PHP binary
- extensions that the command line loads on this host: the audit starts PHP with `-n` and reads the extension settings from the files
- your application, Composer packages and PECL extensions
- traces of an attack

## Limits

| What | Limit | Beyond it |
|---|---|---|
| Running PHP-FPM and Apache processes | 16 are read | Further ones are neither assessed nor counted. `REPORT.md` warns (`runtime.workers`). |
| Processes on the host | the first 4096 are looked at | The same warning. |
| PHP entries (workers, binaries, packages) | about 50 with the 34 advisories, at most 128 | The least relevant ones are counted, not assessed, and `REPORT.md` warns. The JSON report names up to 12 of those that did not fit into its size. |
| JSON report | 4 MiB | Report generation fails only when the evidence alone is larger, or a single fact is near 1 MiB. |
| One observation in it | 1024 facts, 256 sources, 1 MiB | It is split into several. |

Running web workers are assessed first, then binaries of the command line, then packages, then further identical workers. Entries beyond 128 are in the coverage entry `advisory.assessment_targets`, entries beyond the size in `advisory.assessment-budget`, and `summary.omitted_subject_count` adds up both.
