# Containers and isolation

[Back to the README](../README.md)

## Which way fits

| You want to check | Do this |
|---|---|
| PHP that runs directly on a server | Run the audit as root on that server. |
| The packages and PHP binaries of an image | [Audit the image](#audit-an-image). |
| The PHP-FPM workers of an image | [Start PHP-FPM in a disposable container](#audit-the-php-fpm-workers-of-an-image). |
| A container that serves requests now | Audit a disposable copy of its image. From the host, its workers are in another mount namespace and stay `version unknown`. |

## Audit an image

This starts a new container from `IMAGE` without network access and without privilege escalation. It checks the packages and PHP binaries of the image, not the workers of a container that is already running.

```bash
docker run --rm --network none --security-opt no-new-privileges \
  -v "$PWD/runtime-audit:/opt/runtime-audit:ro" IMAGE \
  /opt/runtime-audit inventory > runtime-report.json
```

Then create the report outside the container: `./runtime-audit report --report REPORT.md < runtime-report.json > remediation-plan.json`.

## Audit the PHP-FPM workers of an image

Start PHP-FPM in the disposable container before the audit, and add `--cap-add SYS_PTRACE`:

```bash
docker run --rm --network none --security-opt no-new-privileges --cap-add SYS_PTRACE \
  -v "$PWD/runtime-audit:/opt/runtime-audit:ro" IMAGE \
  sh -c 'php-fpm -D && sleep 1 && /opt/runtime-audit inventory' > runtime-report.json
```

Once PHP-FPM drops its privileges to the pool user, the kernel no longer lets the audit read the `exe`, `ns/mnt` and `root` links of a worker in `/proc` without that capability. Without it, those workers stay `version unknown`, and `REPORT.md` warns about it (`runtime.workers`).

The capability also permits tracing every other process in the container. The audit uses it only to read the `/proc` entries of the workers. Add it only to such a disposable container without network, never to a live one that serves requests.

## How the audit isolates its commands

The audit runs a few commands: the PHP binaries it finds, and the package query. Each one runs in a fresh user and network namespace, created with `/usr/bin/setpriv --no-new-privs` and `/usr/bin/unshare --user --map-root-user --net` from util-linux.

A process that is already isolated runs the commands directly. This is the case when it has only a loopback interface, `no-new-privileges` is set, and neither `CAP_NET_ADMIN` nor `CAP_SYS_ADMIN` is in any capability set, including the bounding set. The containers above fulfil this.

If neither is possible, no command runs. The report then has no facts from commands, the patch status stays unknown, and `REPORT.md` says why under "Report warnings" (`runtime.command_isolation`). Facts from `/proc` and from configuration files are collected either way.

| Cause in the warning | What to do |
|---|---|
| `setpriv` or `unshare` is missing or not executable | On Debian, Ubuntu and RHEL, install util-linux. On Alpine, use the container above. |
| The sandbox self-test failed | Usually user namespaces were refused: by Docker's default seccomp profile in a container with network access, or by a host policy such as Ubuntu's restriction of unprivileged user namespaces. Run the audit as root on the host, or in the container above. |

Any other clean non-zero exit of the self-test is reported like the second cause. A self-test that times out, is cut off or cannot start gives no warning: each command still runs in its own sandbox and fails closed.

## Alpine

Alpine puts `setpriv` in `/bin` (from busybox or its `setpriv` package), not at `/usr/bin/setpriv`, unless `/usr` is merged. With a merged `/usr`, `/usr/bin/setpriv` is the one of busybox, which cannot run the self-test. Use the container above in both cases.
