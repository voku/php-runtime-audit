---
name: Bug report
about: Something behaved incorrectly — including a wrong verdict
title: ''
labels: bug
assignees: ''
---

**Is this a security vulnerability in the tool itself?** If so, please use
[private vulnerability reporting](https://github.com/voku/php-runtime-audit/security/advisories/new)
instead of this template — see [`SECURITY.md`](../../SECURITY.md).

## Describe the bug

<!-- A clear description of what happened vs. what you expected. -->

## Environment

- Output of `./runtime-audit --version` or `php php-runtime-audit.phar --version` (from source: the commit):
- PHP version used to **run** the tool (not needed for `./runtime-audit`):
- Target host's PHP version/SAPI (CLI, FPM, Apache mod_php):
- Target host's distribution (Debian/Ubuntu/RHEL-family/Alpine/other):

## Reproduction

<!--
Steps to reproduce. If this is about a wrong verdict, please attach the
relevant excerpt of `runtime-report.json` (redact anything sensitive —
file paths and package versions are usually fine, but double-check).
-->

## Additional context

<!-- Anything else that would help, e.g. a container image tag if this came from the disposable-worker test harness. -->
