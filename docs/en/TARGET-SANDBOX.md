# Linux Targets and Sandbox

> [Bahasa Indonesia](../TARGET-SANDBOX.md) | **English**

Directory and project targets are registered from the dashboard, then approved by an operator on the Linux server that owns the directory. Each approval records the target ID, version, approved path, and the device and inode identity in the agent's private SQLite. Replacing the directory at the same path requires re-approval.

## Prepare the host

1. Apply migration `0006_target_sandbox.sql` with `npm run db:migrate`, then run the central server and agent according to the [enrollment guide](AGENT-ENROLLMENT.md).
2. Create dedicated system accounts with a UID and GID for the Linux amd64 worker. Both must differ from the controller identity and from project accounts. The agent requires permission to run processes with those UIDs/GIDs. The worker starts with no supplementary groups. Give the worker read permission and directory traversal on the target directory via ACLs or appropriate filesystem permissions.
3. Prepare an empty cgroup v2 subtree dedicated to the worker with the `cpu`, `memory`, and `pids` controllers enabled on `cgroup.subtree_control`. The agent controller needs to be able to create subgroups, write limits, use `cgroup.kill`, and run children directly into the subtree through the kernel. The agent runs outside the pool. On systems using systemd, prepare the subtree under a delegated unit and provide the same subtree when the agent is restarted.
4. Prepare the `heemalscan-worker` executable from the Linux build. Use an absolute path without symlinks. The file must be owned by root or the controller, with write permission only for the owner. The kernel requires Landlock ABI 6 or newer, seccomp that can be applied to all threads, `openat2`, and direct process launch into cgroup v2.

## Register and approve

In the HTTPS dashboard, open **Targets**, choose an agent, enter a name, then enter an absolute path such as `/srv/proyek`. The path must be canonical. System root directories, `/proc`, `/sys`, `/dev`, symlinks, and targets that overlap the agent's private storage are rejected. The dashboard returns an ID with a pending approval status.

Run the following command on the Linux host that owns the target. Fill the variables with that host's configuration. Stop the `run` loop while the administrative command is running because the agent identity directory is locked by a single process.

```sh
heemalscan-agent approve-target \
  --state-dir "$STATE_DIR" \
  --worker-bin "$WORKER_BIN" \
  --worker-cgroup "$WORKER_POOL" \
  --worker-uid "$WORKER_UID" --worker-gid "$WORKER_GID" \
  --target "$TARGET_ID" --root /srv/proyek
```

The local path must exactly match the proposal. After the sandbox successfully opens the directory with the worker UID, the agent stores the approval and reports the result over mTLS. Use **Reload status** in the dashboard to see the active status or the validation failure reason. Include the same worker options when running `heemalscan-agent run` or `sync`. Each lease rechecks the central status, version, and directory identity before the worker starts. **Disable** revokes access for the old version and requests cancellation of related jobs.

## Worker limits

The worker receives a descriptor for the approved directory. Landlock restricts read access to file contents to that subtree. Seccomp blocks network access, executing additional programs, and metadata operations that modify files. CPU, memory, swap, and process count limits apply to the entire cgroup. The supervisor stops the worker and cleans up the subgroup after the timeout expires. If the sandbox cannot be installed, the check fails. [Landlock documentation](https://docs.kernel.org/userspace-api/landlock.html) · [cgroup v2 resource settings](https://docs.kernel.org/admin-guide/cgroup-v2.html)

Local starting points use 50% of one core, 512 MiB memory, 60 seconds, zero swap, and 64 kernel tasks per worker. The agent takes the smaller of the central policy's and the local operator's CPU, memory, and time limits. Disk reserve uses the larger of 1 GiB and 10% on the agent's storage volume. The central server or operator can tighten that reserve. Preserve existing SQLite quotas during upgrade.

## Quarantine IPC helper

`heemalscan-quarantine serve` accepts one JSON package per Unix `SOCK_SEQPACKET` connection. The helper verifies the peer UID via `SO_PEERCRED` and uses the operator's local manifest. Store the manifest in a private directory owned by root or the helper account. Use a helper-owned socket directory with mode 0750 and a dedicated controller group. Allowed UIDs must be non-root and differ from the helper and worker UIDs. Record the directory device and inode with `stat -c '%d %i' -- /srv/proyek` after verifying the path.

```json
{
  "targets": [
    {
      "target_id": "00000000-0000-4000-8000-000000000001",
      "root_path": "/srv/proyek",
      "device": 2049,
      "inode": 12345
    }
  ]
}
```

```sh
heemalscan-quarantine serve \
  --socket "$HELPER_SOCKET" --manifest "$HELPER_MANIFEST" \
  --peer-uid "$CONTROLLER_UID" --socket-gid "$CONTROLLER_GID"
```

The `check` operation accepts `target_id` and `relative_path`. It verifies the metadata of a regular file with a single hard link inside the allowed root and returns `{"ok":true}` or `{"ok":false}`. Traversal, absolute paths, symlinks, nested mounts, and oversized payloads are rejected. The `--vault` option opens transactions and status reads from authorized agents. Load manifest changes by restarting the helper.

## Single-file inspection

To inspect a file in an approved target, run `inspect-file` on the agent host with the same worker configuration as during approval. The path is relative to the target directory. The command checks target status and effective settings over mTLS, and respects the target's exclusion list. Like `approve-target`, the command requires exclusive access to local state.

```sh
heemalscan-agent inspect-file \
  --state-dir "$STATE_DIR" \
  --worker-bin "$WORKER_BIN" \
  --worker-cgroup "$WORKER_POOL" \
  --worker-uid "$WORKER_UID" --worker-gid "$WORKER_GID" \
  --target "$TARGET_ID" --path uploads/file.zip
```

The worker opens the verified regular file without following symlinks, hard links, or nested mounts. It reads content as a stream, identifies the type from the initial content, computes SHA-256, and rechecks identity and metadata before returning the hash. ZIPs that require random access are copied to an anonymous non-executable file in memory and sealed before reading. TAR and GZIP are processed as streams. Archive entries are not created in the target directory. ZIP, TAR, and GZIP can be nested. RAR, 7z, BZIP2, XZ, Zstandard, and unavailable ZIP methods produce status `unsupported`. [Linux path resolution](https://man7.org/linux/man-pages/man2/openat2.2.html) · [Linux anonymous staging](https://man7.org/linux/man-pages/man2/memfd_create.2.html)

Default configuration is 100 MiB per file, 500 MiB total expansion, 10,000 entries, and depth 5. Expansion and entry count limits are shared across all archive layers. Each GZIP member counts as an entry and a TAR layer inside it adds depth. Staging capacity also counts toward the worker memory limit.

The JSON contains `status`, a `reason` code if any, media type, size, hash if the file was read completely, and archive statistics. `inspected` confirms that the pipeline completed. `partial` indicates a limit was reached, an entry path was rejected, or the archive is corrupt. `unsupported` covers encrypted archives, special entries, unsupported formats, and excluded files. `failed` covers changed files, access denied, and worker time or memory limits. The command produces exit code 0 when the JSON result is successfully written. Use the `status` field to read the inspection result.

CLI inspection results are displayed locally. Directory scans from the dashboard and the watcher use the same worker pipeline.

## Docker image archives

Export an existing local image with `docker image save`. HeemalScan reads the exported TAR and follows references in `manifest.json`, including archives with SHA-256 blob storage. [Docker export command](https://docs.docker.com/reference/cli/docker/image/save/) · [Docker manifest format](https://github.com/moby/docker-image-spec/blob/main/spec.md)

```sh
docker image save --output image.tar nama-image:tag
```

Upload `image.tar` via **Inspect file**, or place the archive in the agent target directory that has been approved. For `.deb` installations, use `heemalscan-agent-admin inspect-file --target "$TARGET_ID" --path image.tar` while the agent service is stopped, because the command needs exclusive access to local state.

The `image_archive` result displays tags when available, declared OS and architecture, configuration digest, and layer count. The worker verifies the SHA-256 of the configuration and layer contents, including blob digests when the archive name contains those digests. Findings come from physical layers referenced by the manifest. Files overwritten or deleted in later layers can still produce findings. Symlinks, hard links, and whiteout markers are skipped when scanning physical content. Inspection runs offline without loading the image or executing its contents. [Layer and whiteout semantics](https://github.com/opencontainers/image-spec/blob/main/layer.md#whiteouts)

File, expansion, entry, depth, and worker limits still apply. Each archive supports up to eight images and 128 layers per image, with at most 256 KiB per manifest or image configuration file. TAR and GZIP layers are supported. Archives with missing references, mismatched digests, or reached limits report incomplete coverage. Docker save with compression layers on the outer TAR uses the general archive path.

## OCI image archives

Upload an OCI image TAR via **Inspect file** or inspect a file in an approved agent target. The archive uses `oci-layout` version `1.0.0`, `index.json`, and local blobs referenced by SHA-256 descriptors. Nested indexes can contain multiple platforms. For hybrid exports with a recognized Docker compatibility manifest, the result uses the Docker format and Docker tag. [OCI layout](https://github.com/opencontainers/image-spec/blob/main/image-layout.md) · [OCI image index](https://github.com/opencontainers/image-spec/blob/main/image-index.md)

The `oci_layout` result displays the manifest and configuration digests, OS, architecture, variant when available, and layer count. The platform comes from the verified configuration. Physical layer scanning uses the same rules as Docker; layers shared between images are inspected once. Manifest, configuration, and layer descriptors are checked by size and SHA-256. Layer blobs are verified before decompression. [OCI descriptors](https://github.com/opencontainers/image-spec/blob/main/descriptor.md)

Docker archive limits also apply to OCI. OCI indexes are limited to four levels and 256 descriptors. Layers may be TAR or GZIP. Blobs must be available in the archive; metadata pointing to URLs does not trigger connections. Missing blobs, differing sizes, mismatched digests, and not-yet-supported media such as Zstandard or attestation artifacts reduce the reported coverage. Coverage that is successfully inspected still appears in partial results.

## Image packages and advisories

Private upload and agent CLI report installed packages per Linux image. The worker reads Composer metadata `vendor/composer/installed.json`, package manifests in `node_modules`, and Python `.dist-info/METADATA` in `site-packages` or `dist-packages`. Detected ecosystem, package, and version names are included in the report. Internal paths and raw metadata contents are not sent.

The inventory projects metadata visible in the verified layer arrangement. Entry replacements and regular or opaque whiteout markers are applied in memory without extracting the image. Links are not followed. If one layer of an image was not successfully inspected, that image's inventory is marked partial without a package list. Initial limits are 512 packages per image, 128 KiB for the total package entries per archive, and 512 KiB per package metadata file. Current coverage is limited to supported application package metadata. [OCI layer change semantics](https://github.com/opencontainers/image-spec/blob/main/layer.md#applying-changesets)

On dashboard uploads, the central server matches detected versions against the active local Packagist, PyPI, npm, and Ubuntu 26.04 advisory datasets. The report shows catalog status, advisory IDs, severity, affected versions, and fixed versions if supported by the catalog that is still current. Results are stored according to the catalog at scan time. To use catalog updates, re-inspect the archive. After choosing a manual upgrade, update the package, rebuild the image, and upload the new archive for verification. The agent CLI produces a local inventory without matching against the central catalog.

### Ubuntu 26.04 system packages

The worker checks the `ID=ubuntu`, `VERSION_ID=26.04`, and `VERSION_CODENAME=resolute` identities in `os-release` in the final layer. The inventory reads binary names, architectures, and versions recorded as installed in `/var/lib/dpkg/status`. Ubuntu's default `os-release` link is mapped to the standard `usr/lib/os-release` entry in the image. The dpkg database is limited to 2 MiB and still shares the package count limit with the application inventory. If a layer contains an internal archive with unsupported compression, the worker records partial content analysis coverage and completes layer verification for the inventory. [Debian package format policy](https://www.debian.org/doc/debian-policy/ch-controlfields.html)

The dashboard compares binary packages against fix thresholds from Ubuntu Security Notices (USN) using `dpkg` version ordering, including epochs, `~`, and Ubuntu revisions. The report links to USNs and summarizes related CVEs in those notices. The catalog covers published security fixes for image packages with explicit names. Host kernel, Ubuntu Pro, other distributions, and kernel package pattern rules are outside this coverage. [Ubuntu OVAL for images](https://documentation.ubuntu.com/security/security-updates/oval/#scanning-an-official-cloud-image)

## Detection rules

`inspect-file` adds an `analysis` object after the pipeline obtains a stable file hash. The result lists the rule version, analysis coverage, and findings list. Built-in rules look for heuristic signals in PHP, JavaScript, TypeScript, and Python. Text and configuration files receive cross-language rules for credentials and obfuscation indicators. For other binary formats, the worker only has SHA-256 hash signature coverage. Baseline `1.3.0` contains 50 rules, including three `dataflow` rules for bounded identifier tracking (string literals and inline comments are ignored, and numeric casts/sanitizers are not treated as tainted; a lightweight structural parser for PHP/JavaScript/TypeScript/Python also tracks local function parameters/returns, destructuring, and chained assignments; fuzz seeds exercise parser robustness): backdoor and dynamic execution heuristics for PHP, JavaScript/TypeScript, and Python; reverse shell and download-then-execute patterns; obfuscation indicators; secret token formats (AWS, GitHub, Slack, Stripe, Google, SendGrid, npm, JWT, database URL, PGP key); and one synthetic diagnostic signature to verify the hash matching path. All pattern and obfuscation rules only produce `review`, secret rules produce `notify`, and only high-confidence exact hashes can become `quarantine_candidate`. Fifteen medium- or low-confidence pattern rules, for example request input followed by `eval`, `system`, or `os.system` on the next line, match signals spread across a three-line window. Other rules and high-confidence rules remain single-line. `assert` with request input is split into single-line `php.assert-request` because `assert` in legitimate code is often adjacent to request reads. Signals separated further apart or in different files are not combined. Comment lines are skipped. Long Base64 literals are only flagged when the same line calls a decoder or execution, so legitimate embedded assets no longer cause findings. The baseline does not yet contain real malware signatures; signatures are installed via signed update packages.

| Field | Meaning |
| --- | --- |
| `analysis.status` | `analyzed` for completed rule coverage. `partial` when some part or content type is skipped. `unsupported` for content that has not received text analysis. |
| `analysis.reasons` | Reasons for limited coverage, for example format, language, encoding, lines that reached the 16 KiB read limit, archives that stopped before completion, or the finding output limit. |
| `analysis.findings` | Rule ID, category, severity, confidence, action category, and evidence. The worker prioritizes more severe findings and returns up to 12 findings. |
| `evidence` | Fixed evidence code, line number, and archive entry order when relevant. Secret findings are marked `redacted: true`. File contents, entry names, and credential values are not reported. |

Patterns combine signals on the same line or, for windowed rules, across several consecutive lines. Pattern and obfuscation findings produce `review`. Credential findings produce `notify`. The `quarantine_candidate` category is available in the schema for strongly validated malware or backdoor hash signatures. All categories are currently only reported via CLI JSON. An `analyzed` status with an empty list means the executed rules produced no findings.

File names and initial content help choose the language. The autoscan cache needs to consider language classification in addition to content hash and rule package version.

The worker carries the built-in [rule package](../../internal/detect/baseline.json) from the build. Use the [JSON schema](../../internal/detect/rules.schema.json) to compose a v1 format rule package. The validator checks structure, ID uniqueness, Go regexp syntax, and action compatibility with the rule type.

```sh
heemalscan-worker --validate-rules < internal/detect/baseline.json
```

The validator command returns the valid package version. Activation of a new package is done through rebuilding and replacing the worker binary. Signed update packages follow HS021.

## Autoscan and manual scan

Run `heemalscan-agent run` with the same worker options as `approve-target`. The agent examines active, approved targets on that host, performs an initial scan, and installs a recursive watcher. Creation or move of subdirectories triggers re-traversal. For watched files, close-write and move-in trigger inspection after a stability delay, which defaults to two seconds. Changes observed during inspection invalidate that hash result and reschedule it. On initial scan and when recovering missed events, the agent uses metadata modification times and re-verifies file identity. [inotify documentation](https://man7.org/linux/man-pages/man7/inotify.7.html)

The initial mode is observation. The agent stores hashes, coverage, and findings locally. Files that were inspected and then deleted are marked `missing` without showing the old hash. Open **Jobs** in the dashboard to request a quick or full scan and see the number of inspected files. A quick scan may use hashes already verified while file identity, configuration, profile, and worker binary still match. A full scan re-reads files. Replacing the binary invalidates the cache so the new rule version can run.

The agent combines events per path. Kernel overflow or more than 4,096 pending paths trigger a re-traversal of the target. Periodic reconciliation re-reads files every 24 hours by default. If the watcher installation limit is reached, the agent attempts fallback reconciliation every minute. Initial limits per target are 8,192 watches and 200,000 entries at depth 64. Manual scanning reports `partial` when inspection is impeded or some content is not covered.

The agent rechecks authorization with the central server between monitoring cycles. When the connection is lost, a running agent may use verified policy for at most 15 minutes since the last confirmation. A new startup requires central verification. The target exclusion list applies to directory traversal and autoscan.

Use the following command while the `run` process is stopped to read up to 100 recent records per target. Add `--path RELATIVE` to view a single file.

```sh
heemalscan-agent scan-status --state-dir "$STATE_DIR" --target "$TARGET_ID"
```

Local observation storage is limited to about 8,192 records per agent and uses the existing spool quota. The agent prioritizes finding reports not yet accepted by the central server when queue space is limited. The dashboard displays job summaries and metadata of reported findings. File contents and worker diagnostic details remain on the agent host. [Job queue](JOB-QUEUE.md)

## Private uploads through the dashboard

Enable this feature on a Linux amd64 central server with PostgreSQL and HTTPS. Apply migration `0007_dashboard_uploads.sql` via `npm run db:migrate`. Prepare a separate staging directory with mode 0700 owned by the central account. Prepare a worker with a dedicated UID/GID and a delegated cgroup v2 subtree as in the sandbox section. The central worker receives a single file read descriptor. It runs with the same filesystem and network restrictions as the agent worker.

Add the following options to the server command that already uses TLS certificate and key.

```sh
heemalscan-server --tls-cert "$TLS_CERT" --tls-key "$TLS_KEY" \
  --upload-staging-dir "$STAGING_DIR" \
  --upload-worker-bin "$WORKER_BIN" --upload-worker-cgroup "$WORKER_POOL" \
  --upload-worker-uid "$WORKER_UID" --upload-worker-gid "$WORKER_GID"
```

Administrators and operators can open **Inspect file** and send a single file. Each account gets its own upload target. Owners can read their own list, details, text previews, and private downloads. Job history follows existing dashboard permissions. File names are displayed as text, preview data is sent in JSON up to 4 KiB, and downloads are sent as binary attachments. Previews are snippets of the original file opened at the owner's request. Findings still use redacted evidence.

| Initial limit | Value |
| --- | --- |
| Single file content | 100 MiB. Change with `--upload-max-mib`. |
| Central staging quota | 1 GiB. Change with `--upload-quota-mib`. |
| Activity per account | At most 3 uploads being received, waiting, or processing. |
| Staging history | At most 64 per account and 256 for the entire central server. |
| Content receive time | 90 seconds. |
| File and detail retention | 24 hours since reservation. |

The server creates a reservation before reading content and records a queue job after data and filesystem entries are synced to disk. A dropped connection removes the reservation and partial file. If the database is temporarily unreachable, periodic cleanup reconciles unfinished reservations after five minutes. An accepted upload follows the queue and retention. If a job is cancelled after acceptance, the status becomes cancelled and the blob remains recorded until expiry.

The central server uses the same inspection pipeline and rules in observation mode. Listener settings and agent communication are not needed for central upload scans.

## Linux agent target quarantine

Enable **Target quarantine mode** from target settings after reviewing observation results. Run the agent with the usual worker options and add `--quarantine-socket "$HELPER_SOCKET"`. Auto-quarantine requires a SHA-256 signature of the top-level file with a malware or backdoor category, high or critical severity, high confidence, and a `quarantine_candidate` action. Pattern, obfuscation, and signature matches that only appear inside archives remain findings. The built-in rule package contains a diagnostic signature. Auto-quarantine uses verified signatures added to the trusted rule package.

Add `hold_path` to the target manifest entry. That path must be on the same filesystem as the target root. Prepare hold and vault directories outside all target roots, each with mode 0700 and owned by the helper UID. The vault may be on a different filesystem. The source filesystem must support read leases and `RENAME_NOREPLACE`. The helper must have read permission, lease permission for relevant file owners, and the right to move entries in the source directory. The agent daemon, helper, and worker UIDs are separated. [Linux file leases](https://man7.org/linux/man-pages/man2/F_SETLEASE.2const.html) · [Linux rename](https://man7.org/linux/man-pages/man2/rename.2.html)

```sh
heemalscan-quarantine serve \
  --socket "$HELPER_SOCKET" --manifest "$HELPER_MANIFEST" \
  --peer-uid "$CONTROLLER_UID" --socket-gid "$CONTROLLER_GID" \
  --vault "$VAULT_DIR" --quota-gib 5
```

The agent records the intended action in SQLite before sending the request. The helper records the relative path, SHA-256, size, inode identity, UID/GID, mode, timestamp, and rule version. It validates the copy in the vault, then moves the source to hold with an atomic rename. After the source directory and hold are synced to disk, the verified copy is retained and the old inode in hold is cleaned up. Deterministic action IDs make resending match the same journal.

For interrupted actions, the helper resumes verification at startup and the agent requests action status. `contained` is given after the copy is verified, the source path is verified to be empty, and the journal records that the source inode has no remaining hard links. `partial` is also used if the process stopped before the deletion evidence could be saved. `failed` marks actions that failed. Active writes, hard links, quota, and disk reserve can reject an action. The effective quota uses the smaller of the central server and helper limits, with a default of 5 GiB. The helper retains blobs and the quarantine journal.

Open local quarantine history while the `run` process is stopped. The agent SQLite updates its schema when opened. The current schema version is v10.

```sh
heemalscan-agent quarantine-status --state-dir "$STATE_DIR" --target "$TARGET_ID"
```

## Restore and whitelist

Apply migration `0008_quarantine_lifecycle.sql` with `npm run db:migrate`. When updating an installation, use central server, agent, and helper builds from the same version. The agent reports the verified inventory over mTLS. File contents remain in the vault on the agent host. Uploads via the **Inspect file** page are processed separately at the central server in observation mode.

Open **Quarantine**, select a file, then enter a reason for the proposed action. Administrators can manage all targets. Operators require action permission on the target in question. History follows target read permission.

- **Restore once** to return the file to its original path. The agent can quarantine the file again on a later scan if the same detection appears again.
- **Restore and add to whitelist** to return the file and exclude that SHA-256 from quarantine actions on the same target. The validity period can be filled in at approval. Detections are still recorded. When content changes, the old hash does not apply to the new content.
- **Delete permanently** to remove the vault copy after confirmation. Restore keeps the vault copy until this deletion. If the file has been restored, deleting the vault copy does not remove the file at the active path.

The helper validates the hash and directory identity. If the original path is already occupied, including by a symlink, the action fails and the quarantine copy remains available. The helper creates a new inode with normal permissions and restores the recorded UID/GID. Restore can fail if the helper is not authorized to set that ownership or if there is insufficient reserve space on the source filesystem. Setuid bits, setgid bits, ACLs inherited from hold, and extended attributes from the old file are not restored.

The central server records action submissions and results. If the agent is offline, the action waits until the agent can pick it up. The helper journal allows retries with the same action identity. If the original path state cannot be determined after a disruption, the dashboard marks it **Needs manual review**. The local journal remains stored after the blob is deleted. Currently the agent accepts at most 4,096 local quarantine records and the helper accepts at most 4,096 restore or delete journals.

To revoke an active exclusion, open the **Whitelist** list and confirm revocation. Revocation and expiry change the policy revision used by the watcher when reloading targets. Before an automatic quarantine action, the agent checks the hash policy directly with the central server. If that check fails, the agent records partial coverage, defers the move, and retries on the autoscan cycle.

## Findings and agent health

Apply migration `0009_operations.sql` with `npm run db:migrate` before updating the central server and agent. **Findings** shows the latest report per file that has findings or limited coverage on targets the account can read. The view separates severity and confidence level. The agent sends relative paths, categories, rule identities, and finding positions over mTLS. File snippets, detected credentials, and archive member names remain on the agent host.

The central server retains the last finding when a newer report only records partial, skipped, or failed inspection. The finding timestamp shows the age of that evidence. A complete report with no findings or a report that the file no longer exists clears the latest finding for that path. The list shows observations accepted by the central server. Scan history and private upload results remain available in **Jobs** and **Inspect file**.

Administrators can view CPU, RAM, free space on the agent queue filesystem, local report backlog, and the number of scans waiting at the central server via **Server & agent**. CPU appears after two samples. The central server marks agents that exceed `agent.stale_after_seconds`, with an initial value of five minutes. Times on operational pages follow the `ui.timezone` setting (default Asia/Jakarta). After reviewing observation results, administrators can enable **Target quarantine mode** via **Settings**.

## Dependency and runtime inventory

Apply migration `0010_component_inventory.sql` before updating the central server and agent. From the **Targets** page, open **Open inventory** to view the latest snapshot, evidence provenance, coverage, and observation time. The agent creates snapshots on manual or scheduled scans, initial and periodic reconciliation, and after metadata changes observed by the watcher. The watcher limits collection to one attempt per target every 30 seconds.

| Ecosystem | Declarative evidence | Installed package evidence |
| --- | --- | --- |
| PHP | `composer.lock` and an exact PHP version declaration in `composer.json` | `vendor/composer/installed.json` |
| JavaScript and TypeScript | `package-lock.json` or `npm-shrinkwrap.json` v1–v3 and an exact `engines.node` version | `package.json` of packages in `node_modules` |
| Python | `requirements.txt`, `requirements-*.txt` with `==` pins, and an exact `.python-version` version | `METADATA` in `.dist-info` within `.venv` or the selected environment |
| Go | `go.mod` with exact module versions; local replaces mark partial coverage, remote replaces use the replacement module and version | No installed-module package inventory yet |

Format references include [Composer](https://getcomposer.org/doc/01-basic-usage.md), [npm lockfile](https://docs.npmjs.com/files/package-lock.json/), [pip requirements format](https://pip.pypa.io/en/stable/reference/requirements-file-format/), [Python metadata](https://packaging.python.org/en/latest/specifications/core-metadata/), and [Go module reference](https://go.dev/ref/mod).

The agent records direct and transitive dependencies when metadata allows. Constraints, conditional requirements, includes, local package links, and unsupported formats produce partial coverage. The parser does not follow URLs or symlinks, run installations, or run project hooks. One snapshot is limited to 5,000 components and 4 MiB. The central server displays snapshots as stale after 48 hours, when the target approval version changes, or after target or agent access is disabled. The central server retains the eight latest snapshots and protects snapshots still referenced by vulnerability matching.

To take a snapshot immediately, run the following command on the agent with the same worker configuration as when approving the target.

```sh
heemalscan-agent inventory --state-dir "$STATE_DIR" --target "$TARGET_ID" \
  --worker-bin "$WORKER_BIN" --worker-cgroup "$WORKER_POOL" \
  --worker-uid "$WORKER_UID" --worker-gid "$WORKER_GID"
```

Add `--inventory-python-env ENV_RELATIF` to select one environment inside the target. Add `--inventory-host-runtimes php,node,python` to inspect selected system runtimes. Both options are also available on `run` and `sync`. The agent only inspects allowed root-owned system ELF executables in `/usr/bin`, through fixed version arguments and the worker UID. This evidence is displayed as **Host CLI runtime**. Application or container process versions require separate evidence. [PHP CLI options](https://www.php.net/manual/en/features.commandline.options.php) · [Node.js CLI options](https://nodejs.org/api/cli.html#-v---version) · [Python CLI options](https://docs.python.org/3/using/cmdline.html)

## Vulnerability matching

Apply migration `0012_vulnerability_matching.sql` with `npm run db:migrate` before running the new central build. From **Targets → Open vulnerabilities**, accounts with read permission see results, evidence, and target coverage. The central server checks the matching queue every 30 seconds. New snapshots, freshness status changes, and active dataset changes due to synchronization, import, or rollback trigger re-matching. The last result is marked as the previous result while the latest match is pending.

The engine uses normalized package identities along with ecosystem and compares versions according to Composer, PEP 440, or SemVer formatting on the corresponding OSV ranges. `introduced` and `last_affected` bounds are inclusive. `fixed` and `limit` bounds are exclusive. Advisory aliases are merged per package and target. Lockfile and installed package evidence remain traceable. When available, CVSS v3 vectors from advisories produce a base score. [OSV format](https://ossf.github.io/osv-schema/) · [Composer versions](https://getcomposer.org/doc/04-schema.md#version) · [PEP 440](https://packaging.python.org/en/latest/specifications/version-specifiers/) · [CVSS v3.1](https://www.first.org/cvss/v3.1/specification-document)

Matching versions on stale inventories, unsupported formats, private repositories, and distro or local builds without vendor evidence are marked **Needs verification**. The dashboard lists feeds that are not yet available and matching limits if reached. Advisory coverage comes from OSV Packagist, PyPI, npm, and Go. Vendor backport databases are not yet integrated.

The **Upstream runtime support** section uses official schedules for PHP, Node.js, and Python series listed as of 29 November 2026. Series outside the catalog and support end months without an exact date can have an unknown status. Distribution package support periods follow each vendor's policy. Dependency updates remain the user's responsibility. [PHP schedule](https://www.php.net/supported-versions.php) · [PHP archive](https://www.php.net/eol.php) · [Node.js schedule](https://github.com/nodejs/Release#release-schedule) · [Python schedule](https://devguide.python.org/versions/)

## Remediation guidance and plans

Apply migration `0013_remediation_tracking.sql` before running the latest central build. Open **Remediation guidance and plans** from a finding. Version candidates only appear when a `fixed` record matches the package and all rules in the advisory group support that version. Use lockfile and installed version evidence to plan upgrades, test compatibility, and determine rollback steps. [OSV range semantics](https://ossf.github.io/osv-schema/#affectedrangesevents-fields)

Admins and operators with read and triage permissions can set an owner and deadline. Record a reason for mitigation or risk acceptance, then set an end time for risk acceptance. If that time passes, the plan status returns to **Needs review**. Findings and plans have separate statuses so advisory matches remain visible during mitigation or risk acceptance.

After applying changes manually, save the **Pending verification** status and collect a new inventory through the agent. The central server requires an active agent, complete inventory coverage, fresh feeds, and evidence of an installed version newer than the affected version and meeting the advisory fix bound. Lockfile evidence alone, the package disappearing from the report, a withdrawn advisory, and partial snapshots hold verification. If the vulnerability is observed again after verification, the plan is reopened for review. [Inventory collection](#dependency-and-runtime-inventory)

The **Remediation notifications** section shows deadline and risk changes, due deadlines, expiring risk acceptances, verification results, and findings observed again. Notifications are delivered to owners with access. Active admins receive notifications if an owner is not set or loses access. The same reminder is stored once per recipient.
