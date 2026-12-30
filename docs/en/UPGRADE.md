# HeemalScan Package Upgrade and Rollback

> [Bahasa Indonesia](../UPGRADE.md) | **English**

Run upgrades as root on the central server and every Ubuntu 26.04 amd64 agent. Use packages that support the `upgrade` command as the starting version. On installations before HS024, first install the HS024 base build with the same application version within a maintenance window. Prepare backups as usual and ensure both listeners and agents are healthy again. [Native installation](INSTALLATION.md) · [Backup and restore](BACKUP-RESTORE.md)

## Prepare artifacts and backups

- Prepare two software `.hsupdate` files signed by a trusted issuer. `--previous` must contain the `.deb` package for the installed version. `--candidate` must be newer and match the `server-linux-amd64` or `agent-linux-amd64` channel. Downloading the candidate from the dashboard uses the license's update rights. Keep the signed packages for the running release so they are available for the next upgrade.
- The central server checks `paid_software` on the installation license. The agent uses verified license evidence for that agent. Ensure the package public key is available in `update-trust` on the central server and has been loaded into the agent identity. The issuer uses a software key separate from the license key.
- Prepare `backup.env` and a private backup destination. The pre-upgrade snapshot goes into an `upgrade-UUID` subdirectory so daily retention does not delete it. Ensure the backup decryption private key can be used from the recovery device.
- The central server checks the migration history and PostgreSQL checksums. The candidate may add migrations at the end of the history. The agent supports upgrades within the same SQLite queue format and protocol version. Prepare the candidate's Debian dependencies before running the command. `dpkg` only installs the selected package. [Update packages](DATABASE-API.md#signed-update-packages)

### Agent queue schema 8 to 9 migration

Releases with scan concurrency use SQLite queue schema 9 (the multi-lease `leases` table). `upgrade apply` preflight from a schema version 8 package deliberately rejects queue version changes, so schema 8 agents are not upgraded through the normal path. Run the following steps in a maintenance window after the agent backup has succeeded and been verified:

1. Stop `heemalscan-agent.service` and `heemalscan-quarantine.service`; make sure no scan is running.
2. Keep a private copy of the agent state directory, including `identity/queue.sqlite`, or rely on a verified `backup setup` archive.
3. Install the candidate agent package directly with `dpkg -i` (Debian dependencies are already available).
4. Start the agent service. `OpenSpool` migrates the schema 8 queue to schema 9 locally without deleting still-pending leases; check `heemalscan-agent-admin`/health and the queue before continuing with new scans.

Rollback after the queue migration does not use the usual `upgrade rollback`: stop the agent, reinstall the schema 8 package, then restore `identity`/`queue.sqlite` from the copy made before migration. Without restoring that copy, the schema 8 binary cannot read the `leases` table. [Restore procedure](BACKUP-RESTORE.md#restore-on-a-clean-host)

## Run the upgrade

```sh
sudo heemalscan-server-admin upgrade apply \
  --candidate /root/pusat-baru.hsupdate \
  --previous /root/pusat-terpasang.hsupdate
sudo heemalscan-server-admin upgrade status

sudo heemalscan-agent-admin upgrade apply \
  --candidate /root/agent-baru.hsupdate \
  --previous /root/agent-terpasang.hsupdate
sudo heemalscan-agent-admin upgrade status
```

The upgrade holds central job claims and dashboard changes, then waits for active leases to finish. The agent waits for a local job cycle before stopping. Queued work and established deadlines still follow the queue policy. Use `--drain-timeout 3m` to adjust the wait time. Reaching the limit cancels the attempt and returns the previous release to service.

After draining, the upgrade creates a snapshot, installs the `.deb`, runs PostgreSQL migrations if needed, and checks the candidate build's version and health before opening operations. Central checks use TLS and the loopback dashboard. If the certificate uses a DNS name, set `HEEMALSCAN_UPGRADE_TLS_NAME` in `service.env` to match the name in the certificate. The agent is tested with the configured identity, local queue, and helper units. Agent health tests can run while the central server is temporarily unavailable.

The central server sends `X-HeemalScan-Protocol: 1`. Old agents that do not yet send the header use contract v1. An authenticated agent with an operation version outside the window receives HTTP 426 with code `agent_protocol_incompatible`. Target policy reads and certificate rotation use a separate contract v1. Watchers that already hold a verified policy follow the same grace period when the central server is temporarily unavailable. [API contract](../../api/openapi.json)

## Resume or recover

`upgrade status` shows the phase, candidate, previous version, and backup evidence that includes checksums. If the process stops, `upgrade resume` checks the same journal and continues to the next stage. `upgrade rollback` restores the previous package while the upgrade transaction is still running and the schema still matches. Once the upgrade passes the commit point, operations are opened again. A version downgrade after that point requires a separate recovery procedure so new changes are not overwritten.

If a migration has already changed the schema and the candidate fails, the central server remains stopped with phase `restore_required`. Use the previous `.deb` from `previous_deb` and the `previous.sha256` checksum in the status. On a clean host, install that package and use `backup restore` with the archive and `backup.sha256` checksum. Prepare an empty database with a non-superuser PostgreSQL account. Check health, license, and waiting jobs before pointing agents to the recovered central server. The old database can be kept for investigation. [Clean host recovery](BACKUP-RESTORE.md#restore-on-a-clean-host)

The repo provides `tests/packaging/build-upgrade-fixtures.sh` to create versioned signed test packages, as well as `HEEMALSCAN_TEST_UPGRADE` on `tests/packaging/lifecycle.sh` to test package rollback, migration interruption, and recovery from a snapshot. Use a disposable VM and place the Linux `heemalscan-update-package` executable in the fixture directory together with the test packages. Test migration numbers are calculated from the repo's last migration and recorded in `migration-base`.

`tests/packaging/vm-run.sh` creates a disposable KVM VM from the Ubuntu 26.04 cloud image, installs PostgreSQL through cloud-init, copies the artifacts, and runs `lifecycle.sh`. The host requires `/dev/kvm`, `qemu-system-x86_64`, `qemu-img`, `cloud-localds`, and `ssh`. Build `dist/deb` and `dist/issuer/linux-amd64` first. Without a second argument, the script runs the basic package test; with a fixture directory, the script runs the upgrade test. Passing VMs are deleted, while failed VMs are kept along with serial logs for inspection.

```sh
bash tests/packaging/build-upgrade-fixtures.sh FIXTURE_DIR
cp dist/issuer/linux-amd64/heemalscan-update-package FIXTURE_DIR/
sudo bash tests/packaging/vm-run.sh ubuntu-26.04-minimal-cloudimg-amd64.img FIXTURE_DIR
```

`tests/packaging/release-upgrade-vm.sh CLOUD_IMAGE OLD_DIR NEW_DIR` tests a real release upgrade in a separate VM, for example `v0.13.0` packages to `v0.14.0`. Each directory must contain amd64 server/agent `.deb` files; the new directory must also contain `heemalscan-license-issuer` and `heemalscan-update-package`. The script activates a `paid_software` license, enrolls an agent, signs packages with a temporary test key, runs server and agent `upgrade apply`, then verifies versions, migrations, preserved data, and service health.
