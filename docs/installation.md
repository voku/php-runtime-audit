# Installation

[Back to the README](../README.md)

The audited server needs no PHP. `runtime-audit` is one static Linux executable with its own PHP inside, for `x86_64` and `arm64`.

## Verify the download

This also downloads the license texts of the bundled software. If you pass the executable on, include that file.

```bash
curl -fL --fail-early --remote-name-all \
  https://github.com/voku/php-runtime-audit/releases/latest/download/runtime-audit-linux-x86_64 \
  https://github.com/voku/php-runtime-audit/releases/latest/download/runtime-audit.licenses.txt \
  https://github.com/voku/php-runtime-audit/releases/latest/download/SHA256SUMS &&
  grep -E 'x86_64|licenses' SHA256SUMS | sha256sum -c &&
  mv runtime-audit-linux-x86_64 runtime-audit &&
  chmod +x runtime-audit
```

The checksum shows that the download is complete. To check also that GitHub built the file from this repository, use the [GitHub CLI](https://cli.github.com/) after `gh auth login`:

```bash
gh attestation verify runtime-audit --repo voku/php-runtime-audit
```

`./runtime-audit --version` shows the version, the commit and the built-in PHP version. Only a new build brings new advisories and security updates of the built-in PHP, so use the latest release.

## Required rights

Run the audit as root, or as an account with the same read access to `/proc` and to the package database. It needs `setpriv` and `unshare` to run its few commands without network access. Debian, Ubuntu and RHEL have them in the package util-linux, Alpine in busybox, so usually nothing needs to be installed. [Containers](containers.md#how-the-audit-isolates-its-commands) explains what happens without them.

Apart from the output files that you name, the audit writes nothing to disk. It changes no package and restarts no service. The executable ignores the `php.ini` of the server and writes no temporary files.

## Common problems

**"Permission denied" although the file is executable.** Its folder is probably on a `noexec` mount, often `/tmp` or `/home`. Copy the file to another folder, for example `/usr/local/sbin`.

**`REPORT.md` says "No command ran".** The audit could not isolate its commands, so it did not run them and only read files. On Debian, Ubuntu and RHEL, most results stay "no verdict" then. The report warning names the cause; [Containers](containers.md#how-the-audit-isolates-its-commands) has the solutions.

**`REPORT.md` says "PHP-FPM worker version unknown".** The kernel did not let the audit read the worker. On a host, run it as root. In a container, see [PHP-FPM in a container](containers.md#audit-the-php-fpm-workers-of-an-image).

**`report` rejects the JSON file of `inventory`.** Use both commands from the same release. Releases up to 0.1.4 reject a report over 1 MiB.

## With installed PHP: the PHAR

Each release also has `php-runtime-audit.phar`. The machine that runs it needs PHP 8.2 or newer.

```bash
curl -fL --fail-early --remote-name-all \
  https://github.com/voku/php-runtime-audit/releases/latest/download/php-runtime-audit.phar \
  https://github.com/voku/php-runtime-audit/releases/latest/download/SHA256SUMS &&
  grep phar SHA256SUMS | sha256sum -c

php -d register_argc_argv=1 php-runtime-audit.phar inventory > runtime-report.json
php php-runtime-audit.phar report --report REPORT.md < runtime-report.json > remediation-plan.json
```

With PHP 8.5 or newer, `inventory` needs the option `-d register_argc_argv=1`, for example on Ubuntu 26.04 and 26.10 or in `php:8.5` containers. Older versions accept it too.

## From the source

This needs PHP 8.2 or newer and Composer.

```bash
composer install --no-dev --no-interaction --prefer-dist
php -d register_argc_argv=1 bin/php-runtime-audit-inventory > runtime-report.json
php bin/php-runtime-audit-report --report REPORT.md < runtime-report.json > remediation-plan.json
```

## Build the executable yourself

`bash tools/build-standalone.sh` builds it. The script pins the PHP version and its checksum.

Builds of `main` between releases are artifacts of the [Build standalone executable workflow](https://github.com/voku/php-runtime-audit/actions/workflows/build-standalone.yml), kept for 30 days.
