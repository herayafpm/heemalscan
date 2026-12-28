# HS026 Failure and Security Tests

> [Bahasa Indonesia](README.md) | **English**

This suite runs HTTPS and mTLS integration tests with PostgreSQL, the Linux worker, watcher, and quarantine helper. The runner prepares a new database cluster with a private Unix socket, a dedicated cgroup v2, and a temporary filesystem for cross-device scenarios. Each HTTPS suite gets an empty copy of the migration schema. The runner fails if a required suite is skipped.

## How to run

Build fixtures from the repository root with the project's Go and Node versions. The script produces Linux executables for the host architecture (or a `GOARCH` override) and SQL migrations from the same source.

```sh
bash tests/security/build.sh .cache/security-fixtures
```

Run on Ubuntu 26.04 amd64 or arm64 with PostgreSQL packages and a cgroup v2 that provides CPU, memory, and PID controllers. Free space on the `/var/tmp` filesystem must satisfy the test worker reserve of 1 GiB and 1% of filesystem capacity. Use an isolated test environment. The runner requires root to run workers with separate UIDs, create cgroups, and mount tmpfs for cross-filesystem quarantine tests.

```sh
sudo bash tests/security/run.sh .cache/security-fixtures
```

`HS026 security and failure fixtures passed.` marks the completion of the full suite. Afterward, the runner stops the fixture cluster and tears down the temporary filesystems and cgroups. [Coverage and results](../../docs/en/VALIDATION.md#failure-and-security-validation-hs026) · [Upgrade and package recovery tests](../../docs/en/UPGRADE.md)

To also test online updates, run `sudo env HEEMALSCAN_TEST_ONLINE_ADVISORIES=ubuntu-2604-oci bash tests/security/run.sh .cache/security-fixtures`. The test downloads public feeds and activates them on a new test database. Use `osv-npm` to test npm, or the value `1` to test all supported sources.
