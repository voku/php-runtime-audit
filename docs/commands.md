# Commands

[Back to the README](../README.md)

| Executable | PHAR | Source |
|---|---|---|
| `./runtime-audit inventory` | `php -d register_argc_argv=1 php-runtime-audit.phar inventory` | `php -d register_argc_argv=1 bin/php-runtime-audit-inventory` |
| `./runtime-audit report` | `php php-runtime-audit.phar report` | `php bin/php-runtime-audit-report` |
| `./runtime-audit evidence` | `php php-runtime-audit.phar evidence` | `php bin/php-runtime-audit-evidence` |
| `./runtime-audit profile` | `php php-runtime-audit.phar profile` | `php bin/php-runtime-audit` |

`--help` lists the commands. Without a command, the executable and the PHAR run `inventory`.

## inventory

Collects the evidence of this host, compares it with the bundled advisories, and prints one JSON report of at most 4 MiB. This file is raw data for `report`, not for reading.

## report

```bash
./runtime-audit report --report REPORT.md < runtime-report.json > remediation-plan.json
```

Reads the JSON report from stdin, prints the JSON plan, and writes `REPORT.md` to the path after `--report`. It collects no new evidence. Use the release that created the JSON report. [Reading the report](reading-the-report.md) explains both files.

## evidence

```bash
php bin/php-runtime-audit-evidence validate tests/fixtures/evidence/v1/observation.valid.json
```

Validates one evidence record (observation, applicability, assessment, coverage or finding) against its JSON schema.

- It accepts only a local file of at most 1 MiB, no URL and no UNC path, and rejects duplicate JSON keys.
- It never opens the sources that a record names. Whether a source is current follows only from the digests in the record; without a digest it stays `unknown`.
- Schema version `1.0` is in `resources/schemas/evidence/v1/`. Unknown record types and versions are rejected.

## profile

For coding agents: reads an intent (`runtime-patch`, `configuration`, `incident-triage` or `source-review`) and known facts as JSON from stdin, and prints which bounded audit profile to read next. It never gives a verdict.

## Test against real PHP workers

The tests use offline fixtures. With Docker and the development dependencies, you can also run the collector against real, disposable containers:

```bash
bash tests/fixtures/runtime/run-disposable-runtime-checks.sh
```

The script uses pinned PHP-FPM and Apache images, without network access or published ports while it collects, and removes only its own containers. Downloading the images may need network access. It runs no exploit.
