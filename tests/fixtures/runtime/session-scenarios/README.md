# Disposable session-store scenarios

Configuration-only inputs for `tests/fixtures/runtime/run-disposable-runtime-checks.sh`
(issue #38, slice 4). Each directory is mounted read-only into a pinned, network-less
official PHP container: `pools.conf` as an extra PHP-FPM pool file, `session.ini` as a
`conf.d` fragment, and `php.ini` and `php-fpm-fcgi.ini` as the main configuration files. Expected results live in `assert-disposable-session-report.php`.

The scenarios contain no exploit payloads. Only the ground-truth probe below
creates and reads one plain-string session, inside the disposable container. The
redis DSN credential is a fixture marker that must never appear in any report.

Four scenarios have settings that differ or conflict inside one container:

- `fpm-cli-settings-differ`: `session.ini`, which both the command line and FPM read, is harmless;
  only the FPM pool sets the risky values.
- `fpm-admin-and-plain-directives`: one pool sets the same directive as `php_admin_value` and as
  `php_value`. The audit does not resolve which one wins, so it reports a conflict.
- `fpm-own-ini-risky` and `fpm-own-ini-harmless`: FPM loads `php-fpm-fcgi.ini` instead of the
  `php.ini` beside it, and the command line loads the `php.ini`; only one of the two files is risky.
  Both name the same store, which must not lead to a comparison with an Apache that does not run.

For these, `session-probe/assert-live-settings.php` compares the audit's evidence with the values
that the CLI binary and a request to the FPM pool really use.

## Validation against ground truth

For the two-pool scenarios (`writer` and `reader`), the script does not stop at checking
that the audit is self-consistent. After the read-only inventory it sends benign FastCGI
requests over the container's own loopback (the container still has no network) to
`tests/fixtures/runtime/session-probe`: one plain-string session is written through the
writer pool and read through the reader pool. `assert-session-ground-truth.php` then
requires the audit's shared-store finding to be raised exactly when the writer's session
file really lands in the reader's live `save_path` and the reader really cannot decode it.

The probe reads settings with `ini_get_all()`, not `ini_get()`: the official images enable
an OPcache shared by all pools of one master, and it folds `ini_get('session.*')` at
compile time, so a script first compiled in one pool reports that pool's value in another.

`fpm-shared-store-mismatch` also runs in a container with `--cap-add SYS_PTRACE`, as
`docs/containers.md` recommends for real container audits. There the audit may read every worker, so the writer and the
reader worker must each be matched to their own pool and to the serializer that pool really uses.
