# HeemalScan Backup and Restore

> [Bahasa Indonesia](../BACKUP-RESTORE.md) | **English**

Run backups on the central server and every agent. The central server stores the PostgreSQL application schema, configuration, installation identity and keys, TLS, and active upload blobs that match the database metadata. Agents store configuration, certificates and identity, the SQLite queue, and quarantine journals and blobs that match their checksums. The central archive also records the IDs of active agents that need their own backups.

Scheduled backup stops the package units during snapshot capture and starts previously active units again. Choose a schedule according to the maintenance window. PostgreSQL keeps running and uses a shared transaction snapshot for metadata and dump. The archive is written directly in the encrypted age format. Each item in the archive has a SHA-256 recorded in the encrypted manifest. The `.hsbackup` file is published only after a successful write. [age format](https://age-encryption.org/v1) · [PostgreSQL snapshot](https://www.postgresql.org/docs/18/app-pgdump.html)

## Setup and schedule

On the trusted recovery device, create a key with `age-keygen -o recovery.key` or with the Linux binary `heemalscan-backup keygen recovery.key`. Keep two copies of the private key that are accessible when a host is broken. Copy only the public recipient `age1…` to the central server and agents. Store each host in its own private destination directory, outside package configuration and state. Keep a replica of the archive off-host so local disk failure does not lose the backup.

Create the destination directory and a root configuration file with mode 0600. For the central server use `/etc/heemalscan-server/backup.env`. For the agent use `/etc/heemalscan-agent/backup.env`.

```ini
HEEMALSCAN_BACKUP_DIR=/mnt/backup/heemalscan-host-01
HEEMALSCAN_BACKUP_RECIPIENTS="age1PEMULIHAN"
HEEMALSCAN_BACKUP_KEEP=7
```

On the central server, `backup.destination`, `backup.interval_hours_after_setup`, `backup.retain_successful_snapshots`, and `backup.enabled` can be set through **Settings**. The package backup helper reads those effective settings from the central server; `backup.env` is still required for the age recipient and can be used as a fallback when central settings have not been filled in. After a successful snapshot, the helper records destination verification evidence on the central server and the admin can enable `backup.enabled`. While not active, the timer does not run snapshots; manual `backup setup` and `backup run` are still allowed for initial verification. To change the interval after activation, run `backup setup` again.

```sh
sudo install -d -m 0700 /mnt/backup/heemalscan-host-01
sudo heemalscan-server-admin backup setup
sudo heemalscan-agent-admin backup setup
```

Run the command appropriate to the package on each host. `setup` runs the first snapshot and enables the timer if the snapshot succeeds. The daily default follows the host time zone and can be rescheduled with `systemctl edit heemalscan-server-backup.timer` or `heemalscan-agent-backup.timer`; on the central server, the interval from **Settings** is applied as a timer while central settings are available. To change the schedule manually, add a `[Timer]` section, an empty `OnCalendar=` value, and the new schedule, then restart the timer. The default retention keeps seven successful snapshots per central or agent ID; on the central server, the `backup.retain_successful_snapshots` value overrides that default. New failures do not trigger retention. `backup run` triggers a snapshot outside the schedule. `backup status` prints the latest JSON evidence with time, source, archive name, SHA-256, and coverage. See `journalctl -u heemalscan-server-backup` or `heemalscan-agent-backup` for diagnosis.

`backup status --last-success` retrieves the evidence of the last successful snapshot after a new attempt fails.

Incomplete archives are not published. The agent reports `partial` if active state is still locked, the queue is inconsistent, there are unfinished quarantine actions, or blobs are missing or changed. Review the agent and helper journals before retrying capture. For multiple VPSs, collect `backup status` JSON from each host through trusted admin access. `heemalscan-backup coverage pusat.json agent-01.json agent-02.json` compares the latest evidence with the active agent list in the central snapshot. Missing or partial IDs and evidence older than 36 hours produce a `partial` status and a nonzero exit code. This shows per-host coverage at the time each was captured.

## Verification, rotation, and key loss

Store the SHA-256 evidence from the source host through a trusted admin channel. Use that value when checking the archive copy. Create periodic restore tests from the copy outside the host.

```sh
heemalscan-backup verify --archive /media/backup/snapshot.hsbackup \
  --identity /media/recovery/recovery.key --sha256 HASH_DARI_BUKTI_SUMBER
```

For rotation, create a new recovery key. Add the new and old recipients in one space-separated `HEEMALSCAN_BACKUP_RECIPIENTS` value. Run a snapshot, then verify with the new key. After it succeeds, remove the old recipient from the configuration for the next snapshot. Keep the old key for as long as archives addressed only to it are still needed. Old archives require the private key of one of their recipients. If all copies of those keys are lost, choose an archive that can still be opened or create a new snapshot from sources that still exist.

## Restore on a clean host

Use the archive and SHA-256 from a trusted source. Prepare an Ubuntu host and install the package with the application version recorded in the evidence. Leave the package default directories and units in their initial state. Stop the old central server and old agents being replaced before starting their replacements. For the central server, create a non-superuser role and a new target database that does not yet contain application objects. Store the target URL in a file such as `/root/restore-db.env` with mode `0600 root:root` and one line `HEEMALSCAN_DATABASE_URL=...`. Set `sslmode=verify-full` for remote PostgreSQL. The PostgreSQL client on the host must support the source dump version.

```sh
sudo heemalscan-server-admin backup restore /root/restore-db.env \
  --archive /media/backup/pusat.hsbackup --identity /media/recovery/recovery.key \
  --sha256 HASH_PUSAT

sudo heemalscan-agent-admin backup restore \
  --archive /media/backup/agent.hsbackup --identity /media/recovery/recovery.key \
  --sha256 HASH_AGENT
```

Restore verifies the contents, applies ownership with the local account, and imports the central dump in a single transaction. The target connection file replaces the source database credentials. Do not run migrations or `init` before restore because restore requires default directories and an empty database. Decrypted temporary files are created with private access and cleaned up when the command finishes. If the host dies in the middle of restore, review the `.heemalscan-restore-*` directories in `/etc` and `/var/lib` before continuing. To retry from the archive, start again on a new installation and database. [PostgreSQL restore](https://www.postgresql.org/docs/18/app-pgrestore.html)

After restore, review listener addresses, names in certificates, access to external CAs, and the target URL. Run central preflight, start the central server, and check `/health/ready`. Sign in and check license status as well as target and quarantine data. Start replacement agents after the central server is ready. If the central and agent copies are from different times, monitor certificate rotation, heartbeat order, and job status before restoring operations. Agents whose certificates no longer match need to be re-enrolled according to the enrollment procedure.

Folder approvals and quarantine journals remain bound to the original filesystem identity. Reapprove folders moved to a new host or filesystem. To read blobs from backup when the old folder identity has changed, use `backup unpack --archive ... --identity ... --sha256 ... --destination /root/review-baru` and review the blobs in `state/quarantine` in the recovery environment. This command extracts to a new private directory. Project working directories and external hold directories are managed by the project host's backup. Test recovery before reapplying the schedule on a new host.

## Integration tests

Enable `HEEMALSCAN_TEST_BACKUP=1` when running `tests/packaging/lifecycle.sh` on a disposable VM as in the package guide. The test creates synthetic quarantine files through the helper, enables the timer, compares coverage, tries rotation, and restores the package along with a new database. With `HEEMALSCAN_TEST_EXPORT=/path/fixture-baru`, the test produces a fixture bundle for `tests/packaging/restore-host.sh --disposable-vm BUNDLE SERVER.deb AGENT.deb` on a second VM. This bundle contains temporary test keys and credentials. [Preparing the package test VM](INSTALLATION.md#run-package-tests)
