# HeemalScan Validation

> [Bahasa Indonesia](../VALIDATION.md) | **English**

> Note: the opening sections of this document record the HS001 foundation validation (27 November 2026) and its limits at that time. Current implementation status and later validation evidence are in the following sections, especially [Local re-validation 26 December 2026](#local-re-validation-26-december-2026) and the [README overview](../README.md).

Date: 27 November 2026. Scope: HS001, version 0.1.0-dev. These results do not state that the scanner, quarantine, authentication, database, or license is already available.

## Checks already performed

| Check | Result |
| --- | --- |
| npm ci from package-lock.json | Passed; 164 packages installed, npm audit reported 0 vulnerabilities at the time of the check |
| React/TypeScript/Vite build | Passed; static assets are embedded in the Go server executable |
| Source/config build formatting | Passed gofmt and Prettier |
| Lint and types | Passed go vet, ESLint, and TypeScript |
| Go unit tests | Passed for server and command packages |
| Native Windows amd64 build | Six executables were successfully built |
| HTTP smoke test of native binary | Dashboard, JS assets, status API, liveness, readiness 503, setup route, and 404 passed |
| Linux amd64 build | Six executables were successfully built with CGO_ENABLED=0 |
| Limited Linux execution | Agent/server --version succeeded on Ubuntu 24.04.5 WSL; agent operations that are not yet available were rejected with exit 2 |
| Local browser | Summary, installation readiness navigation, and status update button work |
| Small viewport | Summary/readiness page was checked at 390 px width; no horizontal overflow was found |
| Browser console | No errors/warnings were recorded in the checked flows |
| Private key blocks in source | Pattern search found no private key blocks |

Unit tests verify the difference between active/not-ready status, rejection of non-loopback binding, missing assets/endpoints, security headers, and rejection of executable operations that are not yet implemented. The Go scope is intentionally only cmd, internal, and web; Go packages belonging to the node_modules dependency are not executed.

The build produces SHA256SUMS and THIRD-PARTY-NOTICES.txt. Checksums are not an issuer signature. A dependency audit is not proof that the entire application is free of vulnerabilities.

## Validation limits

The items below describe the state when the HS001 foundation was validated. Validation sections for subsequent stages replace most of these items.

- Fresh Ubuntu Server 26.04 amd64 only became available as of HS022 (WSL and a KVM VM with Ubuntu 26.04.1); the Ubuntu 24.04 WSL result at the foundation stage does not replace that gate.
- The GitHub Actions workflow (actions pinned to commits) has run in the private repository since 1 December 2026. The `build-and-test` job (including the race detector) and `database` passed starting from commit `151a2c8`; earlier runs did not start due to the Actions budget limit. CI uses Ubuntu 24.04 runners and PostgreSQL 16, while later-stage validation uses Ubuntu 26.04 and PostgreSQL 18, so CI does not replace the Ubuntu 26.04 gate.
- Readiness 503 until PostgreSQL and the queue are configured applies only in database-less mode; since HS006 readiness is 200 when both are available.
- False positive measurements and scanner benchmarks are recorded in HS025 through HS027.

## Schema and contract validation HS002

Date 28 November 2026. Database testing used PostgreSQL 16.16 in a temporary container on WSL.

| Check | Result |
| --- | --- |
| Empty PostgreSQL, concurrent migration, and repetition | One migration was applied. Another process verified the history. |
| Constraints and retention | The database rejects cross-target relations, terminal status without a completion time, and duplicate IDs. Scan history deletion retains finding evidence. |
| Backup and restore | `pg_dump` and `pg_restore` restored the schema and fixture data. The runner accepted the history from the restore. |
| Checksum drift | The runner rejects migration history that was altered in the restored copy. |
| OpenAPI and build | Dashboard types are generated from the contract. `npm run check` checks types, formatting, lint, unit tests, and the HTTP smoke test. |
| HTTP error responses | Wrong methods on active endpoints receive 405. Operations that are still planned receive 404. Both include a correlation ID. |

## Authentication validation HS003

Integration testing used temporary PostgreSQL 16.16 and an HTTPS server with a fixture certificate trusted by the test client.

| Check | Result |
| --- | --- |
| Admin setup | The token is used once. Subsequent bootstrap issuance is rejected once the account has been created. |
| MFA and sessions | A password only creates a challenge. The cookie is issued after MFA. TOTP and recovery codes that have already been used are rejected. |
| Transport, CSRF, and rate limiting | HTTP, different origins, mutations without CSRF, challenges reaching the limit, and attempts exceeding the quota are rejected. |
| Access rights | A viewer only reads assigned targets. An operator requires the right permissions. Grant revocation takes effect on the next request. |
| Logout | Reusing a revoked cookie returns 401. |
| Database | Migrations 0001 and 0002, repetition, backup/restore, and checksum checks passed. |

Account forms use HTTPS and a configured PostgreSQL. Central readiness remains 503 while the queue is not yet available. Ubuntu Server 26.04 runtime validation remains at the release gate.

## Configuration validation HS004

Integration testing over HTTPS used temporary PostgreSQL 16.16.

| Check | Result |
| --- | --- |
| Inheritance | Global, agent, target, and fallback to inherited values work. |
| Validation | Value limits, path traversal, wrong scope, security/license changes, and global combinations that break agent overrides are rejected. |
| Revisions | Concurrent changes to the same version produce one save and one conflict. Saving the same value retains the revision number. |
| Audit | Admin ID and correlation match the response. Numerical effective values are recorded, private paths are masked, and the cursor continues the history. |
| Backup | A destination can be saved with a pending verification status. An activation request is rejected. |
| Migration | Applying, repeating, backup/restore of the test database, and checksum checks cover migration 0003. |

`npm run check` and the Linux amd64 build passed. The smoke test serves the settings page from the Windows binary. The backup verification in the table above concerns configuration status and restoration of the fixture database. The backup service and agent application of settings follow in the related stages.

## Agent identity validation HS005

Testing used the Linux amd64 executable, HTTPS with a fixture certificate, and temporary PostgreSQL 16.16.

| Check | Result |
| --- | --- |
| Central startup | The binary opens two separate HTTPS listeners. Dashboard pages are not available on the agent listener, and agent access without a certificate is rejected. |
| Enrollment | The CLI enrolls successfully and sends a heartbeat. The server rejects used or expired tokens. An invalid CSR does not consume the token. |
| Transport verification | The client does not send the token when the central certificate is not trusted. TLS rejects an expired agent certificate. |
| Access rights and revocation | The agent only reads related targets. Revocation rejects both old and new certificates. Re-enrollment uses a new identity. |
| Rotation | A retry after a lost response obtains the same replacement certificate and keeps the ID and local sequence. |
| Storage and audit | Identity files are private, the lock rejects a second process, and the audit contains no tokens or CSRs. |
| Migration and build | Migration 0004, repetition, fixture backup/restore, `npm run check`, and the Linux amd64 build passed. |

The job queue and policy synchronization do not run yet. Ubuntu Server 26.04 runtime validation remains at the release gate.

## Queue validation HS006

Testing used temporary PostgreSQL 16.16, an HTTPS listener, agent SQLite, and the Linux amd64 executable.

| Check | Result |
| --- | --- |
| Queue and scope | A repeated request uses the same job. Another agent cannot claim or report progress for a job outside its scope. |
| Cancellation | The status remains running when cancellation is requested and changes after agent confirmation. |
| Central restart | The server process is forcibly stopped. The replacement process reads PostgreSQL and reconciles expired leases. |
| Agent restart and results | After a central response is lost, a new CLI process resends the result from SQLite. The center acknowledges the result without creating duplicate actions. |
| Old attempts | A retry obtains a new lease. Events from the old attempt are acknowledged as stale and do not overwrite the active attempt. |
| Offline schedule | The slot is stored when the connection fails. Simulating a write failure on a new schedule still allows sending old results. |
| Result ordering | The center accepts out-of-order events, recognizes redelivery, and rejects payload conflicts. |
| Migration and build | Migration 0005, repetition, fixture backup/restore, `npm run check`, and the Linux amd64 build passed. |

The test result uses status `scanner_unavailable` for jobs that require the scan engine. Ubuntu Server 26.04 runtime validation is at the release gate.

## Target, sandbox, and pipeline validation HS007-HS008

Runtime testing used Linux amd64 on Ubuntu 24.04 WSL and temporary PostgreSQL 16. `npm run check` and `npm run build:linux` passed.

| Check | Result |
| --- | --- |
| Target approval | The center enforces sessions and CSRF for admins and mTLS for agents. Other agents and certificates that are not sent are rejected. The target waits until approval succeeds. |
| Version and identity | Approval attempts with a different path are rejected. The agent rejects a directory replaced at the same path. Disabling a target increments the version and requests cancellation of related jobs. |
| Sandbox | A separate worker UID can open the allowed directory. Reads through symlinks outside scope, writes to the target, and internet socket creation are rejected. |
| Process limits | OOM, timeout, disk reserve, and directory permission tests produce distinct failures. The controller can still run workers after OOM and timeout. |
| Local helper | Allowed UIDs can inspect regular file metadata. Other peers, move operations, foreign targets, traversal, symlinks, hard links, FIFOs, and oversized packets are rejected. |
| File pipeline | PHP and ZIP hashes are consistent through the agent CLI and the actual worker. Stream tests cover 100 MiB minus one byte, exactly 100 MiB, and 100 MiB plus one byte. |
| Archive pipeline | ZIP, TAR, and nested GZIP pass. Tests cover expansion limits, count, depth, multiple GZIP members, dangerous paths, encrypted archives, special entries, unsupported formats, and bad CRC. |
| PostgreSQL | Concurrent migration, repetition, constraints, fixture backup/restore, and drift rejection pass through migration 0006. |

Kernel sandbox tests are enabled with `HEEMALSCAN_TEST_CGROUP_PARENT` pointing to a separate cgroup v2 test subtree. Helper tests require `HEEMALSCAN_TEST_PRIVILEGED_LINUX=1` and root UID on the test host. To test the full CLI with PostgreSQL, add `HEEMALSCAN_TEST_AGENT_BIN` and `HEEMALSCAN_TEST_WORKER_BIN` pointing to Linux binaries from the same build. Build the worker with `CGO_ENABLED=0` for whole-Go-thread restriction.

Runtime testing on Ubuntu Server 26.04 amd64 is still a release gate.

## Rule engine validation HS009

| Check | Result |
| --- | --- |
| Language rules | Positive and negative fixtures pass for PHP, JavaScript, TypeScript, and Python. A single signal without its counterpart does not trigger a pattern rule. |
| Package compilation | The validator accepts baseline `1.0.0`. Wrong schema versions, duplicate IDs, invalid regexps, and too-weak quarantine policies are rejected. |
| Signatures and actions | Fixture hashes match exactly. Signatures allowed as candidates require high confidence. Obfuscation produces review. |
| Secrets and report limits | Credential values and ZIP entry names do not appear in JSON. Heavier findings are retained when output reaches 12 findings. |
| Coverage | Binary content, unsupported languages, and long lines produce analysis statuses explaining which parts were skipped. |
| CLI path | The Linux worker inspects PHP fixtures and ZIP entries inside the sandbox. Repetition produces identical JSON. mTLS and PostgreSQL 16 integration passed on WSL. |
| Build | `npm run check` and `npm run build:linux` passed. |

Detection and false positive benchmarks on the project corpus are still a release gate. Ubuntu Server 26.04 amd64 runtime testing is still open.

## Autoscan validation HS010

| Check | Result |
| --- | --- |
| Initial scan and subdirectories | The Linux agent enrolls via mTLS, opens an approved active target, and stores initial observations. Files in new subdirectories are detected. |
| Progressive upload | A file remains pending longer than the stability delay while a write descriptor is still open. After it is closed, the result contains the SHA-256 of the complete content. |
| Rename and delete | A rename from outside the target triggers inspection. A deleted file is marked `missing` and its previous hash is discarded. |
| Changes during scan and restart | The fixture worker holds the process while the file is replaced. The controller discards the old hash and repeats the read of the new file. A restarted agent catches changes and deletions that occurred while the process was down. |
| Burst and overflow | Repeated events for the same path are merged. Simulated kernel overflow and the local queue trigger a rescan. Recovery testing with a real worker found content that changed while the watcher received no event. |
| Cache invalidation | Quick scan reuses matching hash results. Replacing a binary triggers a reread and produces a new cache generation. |
| Central queue and schedule | Summaries from manual and scheduled scans reach PostgreSQL with file counts and partial status. Agent scope, lease, and durable delivery regression tests passed. |
| SQLite | Migration v2 to v3 preserves local approvals and unacknowledged events. |
| Build | `npm run check` and `npm run build:linux` passed. |

Linux testing used Ubuntu 24.04 WSL, a temporary cgroup, and temporary PostgreSQL 16. The Ubuntu Server 26.04 amd64 release gate is still open.

## Dashboard upload validation HS011

| Check | Result |
| --- | --- |
| Account and scope | No session is rejected. A viewer cannot upload. Mutations without CSRF are rejected. Admin and operator receive their own targets. Another account gets 404 for details, preview, and blobs. |
| Private staging | Blobs are stored with mode 0600 in a 0700 directory. Public routes, asset routes, and guessed staging paths do not serve blobs. |
| Streaming | The limit is tested with requests without Content-Length. A file exactly at the limit is accepted. One byte over the limit, multipart with extra fields, and uploads exceeding the account slots are rejected. |
| Cleanup | A connection dropped during transfer leaves no active reservation or partial file. The janitor cleans up abandoned reservations and expired files. |
| Worker and queue | The Linux worker reads the private descriptor and returns the same hash. Expired central leases are reconciled and the job is successfully re-claimed. |
| Preview and download | HTML is served as escaped JSON. Owner downloads use a binary attachment, `no-store`, and `nosniff`. |
| Migration and regression | Migration 0007, repetition, fixture backup/restore, and drift rejection passed. Authentication and agent tests still pass. |
| Build | `npm run check` and `npm run build:linux` passed. |

HTTPS and worker tests used PostgreSQL 16 and Ubuntu 24.04 WSL. Runtime testing on Ubuntu Server 26.04 is still open.

## Quarantine transaction validation HS012

| Check | Result |
| --- | --- |
| Per-target policy | Observation default. Boolean overrides are accepted on targets and rejected at global scope. Effective values and quotas are projected to the agent. |
| Detection evidence | Automatic decisions require a top-file SHA-256 signature, malware/backdoor category, and high confidence. Partial, weak, diagnostic fixtures, and archive entries are rejected. |
| Local IPC | The designated controller UID can move fixtures and read journal status. Other UIDs and unknown operations are rejected. |
| Filesystem | Tests pass with source and vault on the same filesystem and on two different filesystems, using a temporary tmpfs as a cross-filesystem vault. The copy hash is verified and the source path disappears. |
| Rejection and races | Wrong hash, hard links, active writers, insufficient move permissions, quota, and disk reserve do not produce `contained`. A file swapped before capture is returned. A replacement file that appears after capture remains and the status is partial. |
| Helper journal | Faults are simulated at journal storage boundaries, after blob creation, after rename, after unlink, and after deletion evidence is persisted. Recovery preserves data and only confirms containment when the required evidence is complete. |
| Agent journal | SQLite migration preserves approvals and the outbox. Intent is stored before IPC. When the first reply is lost, the agent uses a status lookup without sending a new action. |
| Build and regression | `npm run check` and `npm run build:linux` passed. PostgreSQL tests for authentication, agents, and dashboard uploads still pass. |

Quarantine fixtures use synthetic data on Ubuntu 24.04 WSL. Testing with production signature packages and Ubuntu Server 26.04 remain at the release gate.

## Restore and whitelist validation HS013

| Check | Result |
| --- | --- |
| Restore and deletion | The helper returns content with the same SHA-256 and normal permissions. A file or symlink at the original path remains intact when there is a conflict. Deleting the blob after restore retains the file at the original path. |
| IPC and recovery | Authorized UIDs can request restore through the socket. Other UIDs are rejected. Retries after faults at the staging, publication, and deletion stages reach the same result. |
| HTTPS and mTLS | Mutations without CSRF or by a viewer are rejected. The assigned agent receives the command. Other agents cannot read the target policy or provide action results. An expired lease produces a new token with the same action ID. |
| Agent bridge | The agent reports SQLite items via mTLS, receives dashboard commands, forwards them to the fixture helper socket, and returns results to PostgreSQL. The filesystem helper is tested separately through a real socket. |
| Whitelist and audit | A one-time restore does not add an exclusion. Restore with whitelist stores approval for the exact SHA-256 and target. Other hashes, other targets, revocation, and expiry are tested. Action submission and results are recorded in the audit. |
| Schema upgrade | SQLite migration v4 to v5 preserves old items for initial reporting. PostgreSQL migration 0008 is tested together with parallel migration, backup, restore, and checksum drift rejection. |
| Build and regression | `npm run check` and `npm run build:linux` passed. Authentication, agent, and dashboard upload tests with PostgreSQL 16 passed. |

The helper fixture runs on Ubuntu 24.04 WSL. The API is tested over HTTPS and temporary PostgreSQL 16. Ubuntu Server 26.04 runtime validation is still open.

## Findings and health dashboard validation HS014

| Check | Result |
| --- | --- |
| Account and agent scope | Agents without certificates and agents not yet assigned a target are rejected. A viewer receives metadata only after having read permission on the target. The health inventory is only available to administrators. |
| SQLite delivery | The agent sends metadata, including obfuscation and diagnostic categories, receives an acknowledgement, and marks the local report as sent. Internal worker evidence does not leave the spool. |
| Re-reporting and coverage | Redelivery does not duplicate records. Old reports are ignored. Partial coverage with no new findings retains previous evidence. Complete inspection with no findings clears the latest results. |
| Heartbeat | Percentages outside the range are rejected. Valid metrics appear in the agent list. An agent past the five-minute limit is marked late. |
| Migration and regression | PostgreSQL 0009 passed parallel migration, backup, and restore. Authentication, agent queue, quarantine, and private upload regressions passed. `npm run check` and `npm run build:linux` passed. |

Validation used temporary PostgreSQL 16 and Ubuntu 24.04 WSL. Runtime testing on Ubuntu Server 26.04 is still open.

## Dependency and runtime inventory validation HS015

| Check | Result |
| --- | --- |
| Parsers and evidence types | Composer, npm v1–v3, requirements, and installed package metadata fixtures are checked. Installed and declarative version differences are recorded separately. Transitive dependencies, npm scoped packages, and Python name normalization are covered. |
| Limited sources | Wildcard constraints and pins, local packages, includes, symlinks, and conditional requirements do not produce guessed versions. |
| Agent and worker | The CLI collects metadata through the worker sandbox. Project hooks in fixtures are not called. The optional probe returns the system Python version with host CLI runtime evidence type. |
| Reconciliation | Dependency version changes while the agent is stopped are detected after restart and appear in the latest snapshot on the dashboard. |
| Snapshot publication | Other agents and callers without certificates are rejected. A viewer without a grant cannot read the inventory. Reports are stored atomically, safe against replay, and bound to the target version. Pagination uses the same snapshot. |
| Freshness and migration | Old snapshots are marked stale and late reports do not replace a new snapshot. The last eight snapshots are retained. PostgreSQL migration 0010, backup and restore, and SQLite queue migration on fixtures passed. |
| Build and regression | `npm run check`, `npm run build:linux`, worker isolation, and authentication, agent, quarantine, and upload integration tests passed. |

Testing used Ubuntu 24.04 WSL and temporary PostgreSQL 16. Verification on Ubuntu Server 26.04 and direct probes for PHP and Node.js are still open.

## Advisory update validation HS016

| Check | Result |
| --- | --- |
| Online sources | The adapter fetches and activates real OSV dumps on a temporary PostgreSQL 16 database. Testing recorded 7,495 Packagist records and 27,109 PyPI records. |
| Source isolation and retry | An HTTP 429 fixture on one source does not change another source's dataset. The next request follows `Retry-After`. A 304 response retains the snapshot and updates the check time. |
| Changes, withdrawal, and staging | Revisions with fixed versions and new withdrawal times appear in the active dataset. A corrupt record cancels promotion and leaves the last valid dataset. |
| Offline packages | Different keys, package content changes, corrupt archives, member paths outside the format, and archives over the limit are rejected. Package acceptance requires an admin session, dashboard Origin, and CSRF. |
| Rollback | The previous dataset can be reactivated and a source paused. Redelivery of an identical package does not cancel a rollback. A package with an already-superseded serial is rejected. |
| Migration and regression | Migration 0011 is tested with backup and restore. Linux amd64 build, `npm run check`, and authentication, agent, and upload regressions passed. |

Integration testing ran on Ubuntu 24.04 WSL. Runtime validation on Ubuntu Server 26.04 is still open.

## Vulnerability matching validation HS017

| Check | Result |
| --- | --- |
| Version boundaries | Unit tests cover OSV inclusive and exclusive boundaries, adjacent ranges, disjoint intervals, explicit versions, prerelease versions, and PEP 440 epochs and postreleases. |
| Rematching | Importing a signed offline package, withdrawing an advisory, and rolling back replace results on the same inventory snapshot. Pagination with an old result ID returns HTTP 409. |
| Isolation and deduplication | Accounts without target permission are rejected. Normalized PyPI names and alternate PURL names match the same package. Advisory aliases are merged on the same package while lockfile and installed metadata evidence remains available. Finding identity survives stale inventory and rollback. |
| Coverage and certainty | Local build and private repository fixtures require verification. Matches from stale snapshots are downgraded to needs verification. npm appears as not yet having a feed. Final runtime support status is displayed separately. |
| Advisory data upgrade | Migration 0012 is tested after activating 7,495 Packagist records and 27,109 PyPI records on schema 0011. The migration creates 13,828 Packagist package index entries and 32,266 PyPI entries from already-stored data. |
| Build and regression | `npm run check`, Linux amd64 build, migration, backup and restore, and HTTPS authentication, agent, and upload tests passed. |

Integration testing used Ubuntu 24.04 WSL and temporary PostgreSQL 16. Verification on Ubuntu Server 26.04 and backport validation through vendor feeds are still open.

## Remediation plan validation HS018

| Check | Result |
| --- | --- |
| Guidance from advisories | Candidate versions must be listed as `fixed` and satisfy all rules in the advisory group. Tests cover ranges with multiple fix boundaries and ranges that only have `last_affected`. |
| Access and retry | HTTPS tests cover target separation, rejection of viewers and operators without triage when writing, CSRF, owner selection, creation retries, and rejection of old plan versions. |
| Deadlines and risk | Deadline and risk expiry reminders are created once per recipient. Other users cannot mark notifications belonging to the owner. Mitigation and risk acceptance retain the advisory status. |
| Verification evidence | Offline agents, partial snapshots, declared-only versions, older versions, and lack of fix evidence hold back verification. A complete snapshot after a request with an installed version meeting the fix stores the time and snapshot ID. A matching observation reopens the plan. |
| Build and migration | `npm run check`, Linux amd64 build, migration 0013, backup and restore, and HTTPS authentication, agent, quarantine, and upload regressions were tested. |

Integration testing used Ubuntu 24.04 WSL and temporary PostgreSQL 16. Direct testing on Ubuntu Server 26.04 is still open.

## License issuance and verification validation HS019

| Check | Result |
| --- | --- |
| Signatures and format | Modified payloads, different signers, unknown `key_id`, different bindings, duplicate fields, alternative serializations, and unknown format versions are rejected. |
| Validity and rights | Tests cover validity start and end boundaries, invalid dates, trials longer than 30 days or three agents, quota, features, and the release date of perpetual updates. |
| Issuer registry | Tests cover older revisions, reuse of a key ID with a different key, recovery of artifacts after a failed write, trust rotation, and perpetual transfer after the update period ends. The export command restores an identical byte copy. |
| Linux execution | Customer and issuer Linux amd64 builds are run on Ubuntu 24.04 WSL. The trial flow, renewal with key rotation, transfer between PKI identities, revocation verification, and re-export passed. Customer and issuer checksum lists are verified separately. |
| Build and fixture | `npm run check`, `npm run build:linux`, and `npm run build:issuer:linux` passed. Test keys are created temporarily and the builds do not package the issuer key. |

Activation, quota enforcement on enrollment, and scheduled revocation checks are covered by HS020. Direct testing on Ubuntu Server 26.04 is still open.

## License activation and quota validation HS020

| Check | Result |
| --- | --- |
| Activation | Offline import passes when the issuer service is unavailable. Online activation uses an HTTPS challenge. Expired challenges, replayed proofs, and codes from another installation are rejected. A legitimate retry returns the same proof. |
| Quota and permissions | An installation without an active license is rejected when requesting a token. Two agents racing for the last slot result in one successful enrollment. A lower quota retains enrolled agents. Dashboard APIs are tested for admin, viewer, and CSRF. |
| Revocation and transfer | Transfer is rejected on the wrong installation. A check to the issuer fetches revocation proof at transfer time. Revocation import and agent assignment verification are tested. |
| Validity and data corruption | Restart at expiry and a clock rollback retain rights limits. Corrupt signature data makes the license invalid. When the license expires or is revoked, the update gate rejects paid rights, while restore and authorized scan scheduling pass. |
| Build and integration | `npm run check`, customer and issuer Linux amd64 builds, migration 0014, backup and restore, and HTTPS and PostgreSQL 16 tests passed on Ubuntu 24.04 WSL. The issuer executable is also tested with a challenge verified over TLS. |

Integration of paid package installation is in HS021. Direct testing on Ubuntu Server 26.04 is still open.

## Update package validation HS021

| Check | Result |
| --- | --- |
| Format and signatures | Tests cover content changes and extra bytes, unknown signing keys, key rotation, engine versions below requirements, and signed rule packages with content that cannot be compiled. |
| Update rights and rollback | HTTPS tests cover rejection without rights, packages outside the update period, and old releases still covered by a perpetual license. Redelivery of the same package retains the rollback choice. An isolated worker detects fixtures using the selected rules. |
| Delivery to agents | mTLS tests check active rule selection, rejection when local rights do not qualify, storage of valid packages in SQLite, selection of built-in rules, and reactivation of an already-received local copy. |
| Advisories and software | Advisory import stores signed manifest metadata and rollback restores the previous dataset. Paid software package downloads pass for qualifying licenses and are rejected after revocation. |
| Issuer CLI | The Linux binary signs and verifies rule files and `.deb` fixture files built with `dpkg-deb`. Rule verification with an under-requirement engine is rejected. |
| Build and integration | `npm run check`, customer and issuer Linux amd64 builds, migration 0015, backup and restore, and HTTPS authentication, agent, upload, and vulnerability matching regressions passed. |

Integration testing used Ubuntu 24.04 WSL and temporary PostgreSQL 16. Installer validation on Ubuntu Server 26.04 is covered in HS022.

## Ubuntu installer validation HS022

| Check | Result |
| --- | --- |
| Package build | Both amd64 `.deb` packages are built and checksums are verified. `npm run check` and ShellCheck passed. `preinst` rejects Ubuntu 24.04. |
| Installation and preflight | A clean installation provides accounts, private configuration, and systemd units without enabling them. Both listeners are checked before start. Ports already in use are rejected. Repeated initialization preserves authentication keys, installation identity, and certificates. |
| Center and database | Bundled SQL applies migrations 0001–0015 on PostgreSQL 18. The second attempt verifies all checksums. The HTTPS dashboard rejects clients that do not trust the local CA. TOTP bootstrap and upload scanning with the isolated worker passed. |
| Agent and helper | A trial license is signed and imported. The agent enrolls over HTTPS, sends heartbeats over mTLS, approves a target, and scans fixtures using the worker. The quarantine unit opens a private socket with the appropriate UID, GID, and mode. |
| Reinstall and removal | Reinstallation preserves configuration, PKI, and agent state. `remove` stops units and retains data. `purge` is rejected when a bind mount exists under state. After the mount is removed, purge deletes local package data and retains the database and project files. |

The flow passed on Ubuntu 26.04 WSL and an Ubuntu 26.04.1 amd64 KVM VM with kernel `7.0.0-44-generic`. The VM uses a single host for the center and agent. [Ubuntu image for the VM](https://cloud-images.ubuntu.com/minimal/releases/resolute/release-20261124/) · [How to repeat the test](INSTALLATION.md#run-package-tests)

## Backup and restore validation HS023

| Check | Result |
| --- | --- |
| Confidentiality and verification | Unit tests cover archive contents, outer and inner checksums, ciphertext changes, symlink files, file/directory collisions, and out-of-scope names. Mismatched keys are rejected. |
| Schedule and rotation | The timer is active after the first snapshot. A snapshot during rotation can be opened by the new recipient, an old snapshot rejects it, and the next snapshot rejects the old key. Running units are restarted after backup. |
| Retention and coverage | Fixture retention leaves two successful snapshots. An intentionally moved quarantine blob triggers `partial` status, retains the snapshot and last success evidence, and marks that agent in the coverage report. |
| Clean installation restore | The test uses a new PostgreSQL 18 database and reinstalls packages before restore. Admin login, active license, agent identity and mTLS communication, quarantine metadata, ownership, and blob SHA-256 are recovered. Corrupt archives, wrong keys, and restoring again into a directory that already contains data are rejected. |
| Cross-host restore | An archive from an Ubuntu 26.04 WSL source is moved to a new Ubuntu 26.04.1 VM. The center recovers with a new PostgreSQL database and role. Recovery-code login, license, agent heartbeats, metadata, file ownership, and blob SHA-256 match. The old project folder is not available on the destination VM. |
| Build and regression | `npm run check`, Linux amd64 build, building both `.deb` packages, and package checksum and ShellCheck validation passed. |

The backup and restore cycle passed on Ubuntu 26.04 WSL and an Ubuntu 26.04.1 amd64 KVM VM. [How to repeat the test](BACKUP-RESTORE.md#integration-tests)

## Upgrade and rollback validation HS024

| Check | Result |
| --- | --- |
| Preflight and drain | Changed package contents are rejected before maintenance. Wait limits with an active lease retain the old daemon and lease. The barrier test blocks new claims, gives already-running work time, and limits candidate startup to health checks. |
| Migration and downgrade | Checksum tests reject history changes or removal. Fixture SQL that fails before commit restores the old package version with the original schema. Pending job IDs and statuses match. |
| Process continuation | The upgrade unit is stopped while fixture SQL runs. The journal remains in the `migrating` phase with the `frozen` marker. `upgrade resume` reruns the migration, checks the candidate, and then opens operation. |
| Agent and protocol | The agent upgrades with the same identity and queue format. Job requests with an unsupported protocol version receive HTTP 426, while mTLS target policy remains readable. |
| Recovery after schema change | The candidate fails the health check after the migration commits. The center stops in `restore_required` and the old package is not installed on the new schema. The pre-upgrade snapshot and previous package restore the center on a clean installation with a new PostgreSQL role and database. Pending job IDs and statuses still match. |

The entire package flow passed on Ubuntu 26.04 WSL and an Ubuntu 26.04.1 amd64 KVM VM with systemd and PostgreSQL 18. Installation regression, scheduled backup, restore, `npm run check`, Go static checks for Linux, and package checksums also passed. Testing used a release signed by a temporary fixture key. [Guide and how to repeat the test](UPGRADE.md)

On 1 December 2026, the upgrade fixture was fixed so test migrations come after the repository's latest migrations (now 0019 and 0020 after 0018), because fixed numbers 0016 and 0017 conflicted with HS031 and HS032 migrations. The full upgrade test was repeated on a disposable Ubuntu 26.04.1 KVM VM with PostgreSQL 18.6 and packages from that commit; all three scenarios (corrupt package and failed SQL, migration interruption and agent upgrade, health failure after schema change and snapshot recovery) passed.

## Detection corpus validation HS025

Baseline `1.0.0` was tested on 22 synthetic evaluation fixtures separate from 4 tuning fixtures and 4 quarantine policy fixtures. Coverage includes PHP, JavaScript, TypeScript, Python, credential placeholders, obfuscation shapes, diagnostic signatures, ZIP, TAR, differences between extension and content type, and archive entry limits. [Provenance and how to repeat the test](../../tests/corpus/README.en.md)

| Evaluation metric | Result |
| --- | --- |
| Coverage | 18 complete, 2 partial, 2 unsupported. |
| True positive | 10 fixtures with indicators that produce findings. |
| True negative | 6 clean fixtures with complete analysis and no findings. Four clean fixtures without complete coverage are still recorded in coverage. |
| False positive | 1. `benign-base64-asset` was flagged for review by `generic.encoded-literal`. |
| False negative | 1. `javascript-split-lines` missed two tokens on different lines because the baseline rule matches patterns per line. |
| Precision and recall | 10/11 each (90.9%). |
| Quarantine eligibility | 0 of 11 clean evaluation fixtures qualify. The test signature allows an exact hash on the primary file with complete inspection. Different hashes, findings on archive members, and an exact hash on a partial archive do not qualify. |

These numbers apply to synthetic indicators in fixtures, including diagnostic hashes. The quarantine test measures the agent's eligibility decision. File move and restore attempts are recorded in the quarantine and restore stages.

All three inspection paths produce identical output on Ubuntu 26.04 WSL and an Ubuntu 26.04.1 amd64 KVM VM with kernel `7.0.0-44-generic`. The sandbox script places fixtures in `/var/tmp` so disk reserve limits are measured on the VM storage. `npm run check`, ShellCheck, and `go vet` for the Linux agent and worker passed. All agent package tests passed on Ubuntu WSL after SQLite queue migration fixtures for versions 2 and 4 were corrected to match the old schema.

## Failure and security validation HS026

| Scenario | Evidence |
| --- | --- |
| RBAC, CSRF, and sessions | Cross-target access and cross-upload-owner access are rejected. Mutations require authority and a CSRF token. Session cookies are protected and replay after logout is rejected. |
| mTLS and revocation | Agents without certificates, expired certificates, and old and new certificates from revoked agents are rejected. Rotation retry after a lost reply preserves the agent identity. |
| Path isolation, races, and archives | The worker rejects reads and writes outside tested boundaries as well as network connections. File replacement during scan discards old results and triggers re-inspection. Corrupt archives, out-of-scope formats, and archive limits produce appropriate statuses. |
| Quota and disk reserve | Upload slots and size, license quota, quarantine quota, and disk reserve are tested. The worker accepts work again after OOM and timeout. The source remains readable when quarantine quota or disk reserve is exceeded. |
| Overflow, offline, and retry | Overflow triggers filesystem reconciliation. Changes while the agent is stopped are detected when it starts again. Events from the SQLite queue are resent after a lost response. Old attempts do not overwrite the latest results, and replayed quarantine commands retain their result. |
| Masking and keys | Fixture credential values and archive member names do not appear in scan results. Enrollment tokens do not enter the audit. CA keys and installations with group-readable mode are rejected. Backup verification, update signatures, and license key rotation passed. |
| Quarantine and restore | Cross-filesystem restore preserves the hash. A file appearing at the destination path is preserved on collision. Inodes, modes, and contents of neighboring files remain the same throughout quarantine, restore, and vault copy deletion. |

All five HTTPS suites and ten Linux/Go suites required by the runner passed on Ubuntu 26.04 WSL and an Ubuntu 26.04.1 amd64 KVM VM with kernel `7.0.0-44-generic`. Both use a temporary PostgreSQL 18 cluster and fixture data. `npm run check`, ShellCheck, and `go vet` for the server and Linux quarantine IPC packages also passed. The package test that stops services mid-upgrade and restores the snapshot is recorded in [HS024](#upgrade-and-rollback-validation-hs024). [How to repeat HS026](../../tests/security/README.en.md)

## Benchmark and release gate validation HS027

Six Ubuntu 26.04.1 amd64 VMs run the central and agent packages with PostgreSQL 18, a five-agent license, mTLS, and signed rule updates. The five-agent test produced 50,000 hashes. The single-agent test produced 100,000 hashes in 34 minutes 33 seconds. The local quarantine p95 target was met for 41 B and 1 MiB fixtures with an empty queue. All 100 burst files were quarantined and accepted by the center.

The benchmark found and verified two fixes. The agent launcher stages temporary package verification files in a private directory, and changing the systemd cgroup path keeps the cache when the policy is the same. Cache testing on packages from the fixed build produced 1,000 hits from 1,000 files. The entire HS026 suite on Ubuntu WSL, `npm run check`, Linux amd64 build, and package checksum checks passed again. [Metrics, profiles, and support limits](BENCHMARK.md)

## Docker image archive validation HS028

Testing on Ubuntu 26.04.1 WSL used a TAR produced by Docker Engine 29.1.3 from a local fixture image. The export contains `manifest.json`, OCI layout, and SHA-256 blobs. Private upload over HTTPS and `inspect-file` on an mTLS agent verify the digest, record the tag, `linux/amd64`, and layer count, and produce masked credential findings from layer contents. Tests ensure another account gets HTTP 404 when opening the upload result.

Programmatic fixtures cover legacy TAR, GZIP layers, symlinks and whiteouts, duplicate manifests, changed config or blob digests, and depth limits. Plain TAR still uses the general archive pipeline. `npm run check`, the Linux regression suite, Linux amd64 build, and `.deb` checksums passed. [Coverage and usage](TARGET-SANDBOX.md#docker-image-archives)

## OCI image archive validation HS029

The OCI archive for integration testing was created from Docker Engine 29.1.3 output by removing Docker's `manifest.json`. `oci-layout`, `index.json`, and SHA-256 blobs are retained. Private upload over HTTPS with PostgreSQL 18 and `inspect-file` on an mTLS agent verify the `oci_layout` format, manifest digest, `linux/amd64` identity, and masked credential findings. Another account gets HTTP 404 when opening the upload report.

Programmatic fixtures cover nested indexes for `linux/amd64` and `linux/arm64/v8`, single scanning of shared layers, missing blobs, mismatched sizes or digests, not-yet-supported media, and descriptor and index depth limits. Tests ensure blobs with wrong digests are rejected before decompression, and that findings already obtained remain available during partial coverage. [Coverage and usage](TARGET-SANDBOX.md#oci-image-archives)

The entire security regression suite passed on Ubuntu 26.04.1 WSL with archive exports and built-in fixtures. The Linux isolation test covers acceptance of a 9 KiB inspection report and rejection of output exceeding 16 KiB in both inspection modes. `npm run check`, Linux amd64 build, and both `.deb` package checksums passed.

## Image package and advisory validation HS030

Multi-layer fixtures check replacement of Composer metadata, removal of npm packages, opaque whiteouts on Python directories, and rejection of links and ignoring declarations without installation evidence. Verification covers packages from OCI blobs shared by two platforms, as well as archives with wrong layer digests that leave a partial inventory without a package list. Reports are tested to ensure they contain no internal paths or raw metadata contents.

Upload integration tests install a signed synthetic PyPI dataset and check CVE, critical severity, installed version, and fix version suggestions. Tests cover an empty catalog, an expired catalog that hides fix versions, and the npm ecosystem without a catalog being marked as not yet available. Archive reports are stored and tested over HTTPS with PostgreSQL 18. Another account receives HTTP 404 when requesting results. The inventory is also checked through the agent CLI. [Coverage and usage](TARGET-SANDBOX.md#image-packages-and-advisories)

The entire security regression suite passed on Ubuntu 26.04.1 WSL with built-in fixtures and a rerun including Docker exports and OCI archives from HS028 and HS029. `npm run check`, `go vet` for changed packages on Linux, Linux amd64 build, and both `.deb` package checksums passed.

## npm advisory catalog validation HS031

A live update over HTTPS from OSV activated 233,234 npm records on temporary PostgreSQL 18. The dump dated 30 November 2026 is 222,710,659 bytes, and online promotion completed in 62 seconds on Ubuntu 26.04.1 WSL. The CLI also successfully validated the entire dump and signed it as `.hsadv` with a temporary test key. [Official OSV dump](https://google.github.io/osv.dev/data/#per-ecosystem-downloads)

HTTPS tests cover promotion of a signed npm package, rollback via the API, and scoped package matching on targets and OCI archives. Activating a source triggers rematching on the same target snapshot. A version exactly at the SemVer `fixed` boundary removes the match after a new snapshot is received. Update tests ensure a failure on one source does not block npm. Migration 0016 was applied to a version 0015 database and rerun, with the paused active PyPI dataset status still retained.

The entire security regression suite, `npm run check`, API type checks, Linux `go vet`, ShellCheck, Linux amd64 build, and both `.deb` package checksums passed. [How to repeat the online update test](../../tests/security/README.en.md)

## Ubuntu image system package validation HS032

Importing `ubuntu-2604-oci` from the official Canonical OVAL (`oci.com.ubuntu.resolute.usn.oval.xml.bz2`) activated 558 records on temporary PostgreSQL, and the `.hsadv` package signed with a temporary test key was accepted. An Ubuntu 26.04 base image in OCI format produced a complete dpkg inventory of 87 packages; 40 of them matched USNs with vendor fix versions and CVE references. Upload integration tests cover OCI layout and `docker save`, non-Ubuntu distributions not being matched, versions exactly at the fix boundary no longer matching, and `dpkg` version ordering. Migration 0017 was applied twice to a version 0016 database with the paused npm dataset status still retained. Testing ran on Ubuntu 26.04.1 WSL; logs are stored in `.cache/hs032`. [Coverage and usage](TARGET-SANDBOX.md#ubuntu-2604-system-packages)

## Baseline 1.1.0 detection rule validation HS033

Baseline `1.1.0` contains 46 rules. Unit tests check each rule with one sample that must match and a legitimate control that must not match, such as PDO `->exec(`, `RegExp.exec`, `array_map('trim', ...)`, backticks in SQL, and database URLs containing placeholders. Token-like values are assembled from fragments so the repository contains no secret-shaped strings. All rules are verified to comply with action limits: pattern and obfuscation rules are only `review`, secrets are only `notify`.

The corpus now consists of 77 evaluation fixtures, 7 tuning fixtures, and 4 quarantine policy fixtures. Evaluation results on Ubuntu 26.04 WSL, both through the stream and the sandboxed worker:

| Evaluation metric | Baseline 1.0.0 (22 fixtures) | Baseline 1.1.0 (77 fixtures) |
| --- | --- | --- |
| True positive | 10 | 47 |
| True negative | 6 | 24 |
| False positive | 1 | 0 |
| False negative | 1 | 2 |
| Precision and recall | 90.9% and 90.9% | 100% and 95.9% |

The two accepted false negatives are `javascript-split-lines` (two tokens on different lines, due to the per-line rule boundary) and `encoded-shape-evaluation` (a Base64 literal without a decoder call, due to narrowing `generic.encoded-literal`). The `benign-base64-asset` false positive disappeared due to the same narrowing, so that fix was made after seeing that fixture. The 100% precision figure on synthetic fixtures shows the rules do not trigger on the designed controls, not the false positive rate on real code; measurement on real codebases has not been done. Old fixtures are retained, while the expectations for the two fixtures above and the contents of the `encoded-shape` tuning fixture were adjusted according to the notes.

Baseline 1.1.0 was also scanned on 90,702 text files in 111 local projects (PHP, JavaScript, TypeScript, Python, configuration, including `vendor`; `node_modules` skipped). None of the 38 backdoor, reverse shell, and download-and-execute rules produced findings. The first scan found one noisy rule and one adjustment:

| Finding | Count | Assessment and action |
| --- | ---: | --- |
| `php.chr-chain` | 3 | False positives on PDF and barcode libraries (PNG headers and character sets containing control bytes). The rule was narrowed to only count `chr()` containing printable ASCII characters. |
| `secret.google-api-key` | 13 | Firebase client keys (`google-services.json`, `firebase.ts`) that are indeed loaded in the app. Correct as a finding, but severity was lowered to `low`; key restriction is done in the Google console. |
| `secret.database-url-password` | 11 | Ten in `.env.example`, `docker-compose.yml`, CI, and documentation; one in a real `.env`. Left as a low-confidence notification. |
| `generic.escaped-bytes`, `secret.literal-credential`, `secret.private-key-header` | 26, 82, 9 | Existing rules; mostly in `vendor`. Unchanged at this stage. |

This scan only measures noise on the product owner's own code, which is assumed clean. The result is not proof that the rules detect real backdoors, and findings on customer files may differ. Details of paths and finding contents are not stored in the repository.

The HS026 security regression suite passed fully on Ubuntu 26.04 WSL with the new baseline, as did `npm run check`. [Corpus and how to repeat](../../tests/corpus/README.en.md)

## Hash signature catalog validation HS034

| Aspect | Result |
| --- | --- |
| Format and limits | Unit tests reject wrong magic or version, category and severity outside policy, short or uppercase hashes, invalid family codes, missing or extra columns, tabs, CRLF, empty lines, overly long lines, duplicate hashes, and entry counts above 250,000. Parsing 250,000 entries took about 0.4 seconds on the development laptop. |
| Signed package | The `signatures` package is packaged and verified via the CLI. Wrong channel, catalog version differing from the manifest, corrupt payload, and duplicate hashes are rejected. |
| Center | HTTPS tests with PostgreSQL 18 cover import, hash matching, parse cache, viewer rejection, deactivation, and reselection. Migration 0018 was applied to a new database. |
| Upload | A dashboard upload whose hash is in the catalog produces a `signature.exact-hash` finding first with the `quarantine_candidate` action. |
| Agent | mTLS tests ensure the catalog reaches the agent, is not replaced by a release outside license rights, is removed when the center deactivates it, and returns when the old version is selected. The local catalog has mode 0600 and is rejected if the signature is corrupt, the key is untrusted, or the file is readable by another account. |
| Evidence version | Catalog findings carry the catalog version. Agent observation reports and quarantine requests use that version, not the rule package version. |
| Scan cache | With a real Linux worker, cached results are rechecked when a file hash enters the catalog and when a hash is revoked, without changing the target cache key. Results that already conform to the catalog still use the cache. |

The entire HS026 security regression suite, agent tests with the worker, and `npm run check` passed on Ubuntu 26.04 WSL and Windows. The real catalog has not been tested because there is no hash source yet; testing uses synthetic content hashes.

## Multi-line detection validation HS035

Pattern rules can now use a `window` of 2–8 lines. Unit tests check signals on consecutive lines, exactly at the three-line boundary, four lines apart, empty lines and comments as gaps, reverse order, isolation between files, and rejection of windows for high-confidence rules, secret rules, hash signatures, and single-signal rules.

| Evaluation metric | Baseline 1.1.0 (77 fixtures) | Baseline 1.2.0 (83 fixtures) |
| --- | --- | --- |
| True positive | 47 | 51 |
| True negative | 24 | 27 |
| False positive | 0 | 0 |
| False negative | 2 | 1 |
| Precision and recall | 100% and 95.9% | 100% and 98.1% |

`javascript-split-lines` is now detected; this fixture was the reason for the change, so the fix was made after seeing that case. Six new fixtures cover signals one or two lines apart, signals five lines apart, `assert` with `$_GET` on the next line, and `new Function` far from `req.query`. The remaining false negative is `encoded-shape-evaluation` from HS033.

Initial unit tests found that `assert($ready)` followed by `$_GET` on the next line was also flagged. `assert` was then moved to a single-line rule. Noise was measured on 6,601 `node_modules` files from projects and 8,139 Go module cache files with baselines 1.1.0 and 1.2.0; finding counts per rule were identical, so the window does not add findings in that third-party code. This corpus is dominated by JavaScript and Go, so noise on large PHP and Python codebases has not yet been measured.

Test samples that resemble webshells are assembled from markers at runtime. Windows Defender blocks test files that contain those patterns literally.

## Outbound notification validation HS036

| Aspect | Result |
| --- | --- |
| Channel validation | Unit tests reject non-HTTPS URLs, URLs with credentials, unknown or duplicate events, levels below medium, names with newlines, email recipients with CR/LF, hosts containing ports, and SMTP security modes without TLS. |
| Webhook | The test HTTPS server receives the event header, timestamp, and a matching HMAC signature. The payload does not contain `link_path` and includes a dashboard link. Status 500 and 429 are retried; 400 and a 302 redirect fail immediately. The metadata address `169.254.169.254` is blocked and untrusted certificates fail as `tls`. |
| Email | Test SMTP servers with STARTTLS and direct TLS accept PLAIN authentication only after TLS, two recipients, WIB time, and a dashboard link. A subject containing CR/LF cannot inject headers. A server without STARTTLS is rejected. |
| Secrets | Secrets are bound to a channel ID and cannot be opened for another channel. PostgreSQL tests ensure webhook keys and SMTP passwords are not stored as plaintext, do not appear in the list API, and are not recorded in the audit. |
| Collection and delivery | With PostgreSQL 18, five events (high agent finding, quarantine, late agent, two summarized vulnerabilities, seven-day license reminder) were delivered to a webhook with a valid signature; low findings were not sent; file paths were excluded when the option was disabled. Re-collection does not duplicate deliveries. A 502 response stores pending status, one attempt, code `http_502`, and a reschedule time. |
| Management | Viewers are rejected. Test send reaches the webhook. Updates and deletions check versions, key rotation produces a new key, rotation for email channels is rejected, deletion also deletes history, and the audit records creation, changes, rotation, and test sends. |

Integration tests run in the HS026 suite on Ubuntu 26.04 WSL and are added to the `database` job in CI. Delivery to actual third-party email or webhook services has not been tested; tests use local HTTPS and SMTP servers.

## Local re-validation 26 December 2026

- `scripts/test-migrations.sh` passed against PostgreSQL 16.16 in a Docker container on Ubuntu 24.04 WSL: concurrent migration, repetition, constraints, backup/restore, and checksum drift detection.
- `scripts/test-auth.sh` and `TestAgentIdentityOverHTTPSWithPostgres`, `TestVulnerabilityMatchingOverHTTPSWithPostgres`, `TestSignedUpdatesOverHTTPSWithPostgres`, and `TestOutboundNotificationsOverHTTPSWithPostgres` passed against PostgreSQL 16.16.
- New `cmd/server` unit tests for option validation, rejection of insecure PostgreSQL URLs, and initial commands passed on Windows and Linux.
- `go vet ./...`, `go test ./...`, and `go test -race ./...` on Ubuntu 24.04 WSL passed for all packages except the ZIP archive tests in `internal/filepipe` and the corpus that depends on them. The WSL 5.15 kernel does not yet support `MFD_NOEXEC_SEAL` for archive staging; Ubuntu 26.04 evidence remains the release gate.
- `ui.timezone` is now applied to all dashboard pages via the HTML meta filled by the server from global configuration. Frontend tests check Asia/Jakarta, UTC, other time zones, and invalid zone fallback; PostgreSQL integration tests ensure the `/` page follows time zone changes.
- Audit retention follows `storage.audit_retention_days` through a periodic cleanup service. Unit and PostgreSQL 16.16 integration tests ensure events 60 days old are removed at a 30-day limit, 10-day events remain, and invalid policy does not touch the database.
- Job retry uses effective per-agent `agent.retry_initial_seconds`, `agent.retry_max_seconds`, and `agent.retry_max_attempts`. PostgreSQL 16.16 integration tests ensure new jobs copy the attempt limit, the first failure is rescheduled according to the configured initial backoff, and failure on the last attempt becomes `failed` with code `temporary_unavailable`.
- The agent heartbeat interval follows `agent.heartbeat_seconds` from the heartbeat ack. Unit tests check selection of intervals from 5–1800 seconds and the one-minute fallback; PostgreSQL 16.16 integration tests ensure agent configuration changes are sent back in the heartbeat ack.
- Scan detail retention deletes old `agent_scan_observations` without findings and retains observations that carry findings. Operational log retention deletes old terminal notification delivery history (`sent`/`failed`) and retains the `pending` queue. PostgreSQL 16.16 integration tests verify both limits.
- The agent offline queue quota is received through the heartbeat ack, stored in agent state, and applied to SQLite `PRAGMA max_page_count` at open and during heartbeat. Linux tests verify the initial quota, quota changes, and rejection of out-of-range values; PostgreSQL integration tests verify the default value and agent value are sent in the heartbeat ack.
- Quota warning percentages (`storage.quota_warning_percentages`) are read from global configuration and used in the upload summary (`quota_bytes`, `used_bytes`, `quota_warning`). Unit tests check `warning`/`critical` thresholds, and PostgreSQL integration tests verify configuration values.
- Managed backup integration adds the `backup_verifications` table (migration 0020), the `heemalscan-backup settings` and `record-verification` commands, and reading of destination/retention/interval/active status by `backup-control`. Destination verification is stored after a successful snapshot, and `backup.enabled` is only accepted once that destination is verified. PostgreSQL 16.16 integration tests verify rejection of activation before evidence exists, acceptance after evidence is recorded, and reading `BackupSettings`. `backup-control` syntax is checked with `bash -n`; systemd/timer execution on an Ubuntu 26.04 VM is still required before release.
- Scan concurrency follows `scan.full_scan_concurrency_per_agent` and `scan.file_worker_concurrency_per_agent` through the heartbeat ack. The center allows multiple running jobs per agent according to the limit and the number of slots requested by the agent; the agent uses a multi-lease SQLite queue and a dynamic worker limiter. PostgreSQL 16.16 integration tests verify two parallel claims and rejection of a third claim at a limit of two, as well as heartbeat ack values. WSL Linux tests verify storage of two local leases, completion of one lease without disturbing the other, queue migration from schema 8 to schema 9 with pending leases, initial/changed SQLite quota limits, and the dynamic worker limiter. File traversal within one target remains sequential; worker concurrency applies across active scans.
- Follow-up validation 26 December 2026: `scripts/test-migrations.sh` passed with migration 0020 against PostgreSQL 16.16; `go test -race` for the command, config, jobs, agents, backup, retention, uploads, and server packages, plus selected agentclient Linux tests, passed; `internal/upgrade` passed on Linux; `shellcheck packaging/deb/backup-control` passed.
- An Ubuntu 26.04.1 LTS VM (kernel `7.0.0-48-generic`, PostgreSQL 18.7) was run with nested KVM on WSL 2 using `tests/packaging/vm-run.sh`. The basic package lifecycle passed: dashboard authentication and upload worker in systemd units, agent enrollment and sandbox with mTLS heartbeat, reinstall, remove, and purge. With `HEEMALSCAN_TEST_BACKUP=1`, the backup lifecycle also passed: scheduled backup, two-recipient rotation, key loss, retention, partial failure, and clean restore along with login, license, agent heartbeat, and quarantine blobs. `vm-run.sh` now forwards that variable to the VM. VM testing also covers backup settings from the center: destination/retention/interval are read from the configuration revision, snapshots record destination verification, the timer uses the interval drop-in, and `backup.enabled=false` skips scheduled backup while `true` runs it. This testing found and fixed a `settings --shell` parsing bug in `heemalscan-backup`.
- The full HS026 security suite passed on an Ubuntu 26.04.1 VM via `tests/security/vm-run.sh` with fixtures built from the same commit: all five HTTPS/mTLS suites, detection corpus, workerbox/Landlock, filepipe/`MFD_NOEXEC_SEAL`, quarantine, backup, license, updatepkg, and notifications. This testing found and fixed the reading of a NULL `agent_id` in `jobs.Service.Maintain` for central upload jobs, as well as the update of old SQLite fixture schemas in agent Linux tests. The catalog remains 33 `applied` settings, 0 `partial`, and 0 `pending`.
- After Linux artifacts and `.deb` packages were rebuilt from the latest commit, the VM upgrade lifecycle with the upgrade fixture passed: rejection of corrupt packages, rollback of SQL failure with the queue intact, resumable migration interruption, agent upgrade preserving identity, and a post-migration failure that blocks downgrade and restores the queue from the snapshot.
- The basic package lifecycle on the VM now also runs an end-to-end parallel scan test: agent configuration is set to `full_scan_concurrency_per_agent=2` and `file_worker_concurrency_per_agent=2`, two real scan jobs are created on the same target, both are observed with status `running` at the same time, and then both finish `completed` with real workers.
- All 36 test `-race` binaries for Go packages that have tests passed on the Ubuntu 26.04 VM (equivalent to `go test -race ./...` for packages with tests), including `filepipe`, `agentclient`, `workerbox`, `server`, `upgrade`, and `notify`.
- The manual agent queue migration from schema 8 to 9 was validated on an Ubuntu 26.04 VM with a synthetic `.deb` package from a pre-multi-lease commit binary (`spool-version` 8): the old binary creates a schema 8 `queue.sqlite`, then after `dpkg -i` of the schema 9 package the new binary migrates the queue to schema 9 with a `leases` table and without the `lease` table. Reproducible runners are available in `tests/security/build-race-fixtures.sh`, `tests/security/vm-race.sh`, and `tests/packaging/vm-spool-migration.sh`.
- Notification email now uses the time zone from the global `ui.timezone` setting (with Asia/Jakarta fallback) instead of fixed WIB. Unit tests verify the `UTC` and `Asia/Jakarta` formats; `npm run check` and the VM runner ShellCheck passed.
- Online advisory validation on the Ubuntu 26.04 VM with `HEEMALSCAN_TEST_ONLINE_ADVISORIES=ubuntu-2604-oci` passed: `TestOfficialOSVRefreshWithPostgres` downloads and activates the Canonical OVAL feed on a PostgreSQL 18 database. The dashboard uses a white page background with a dark sidebar; a demo screenshot with production data has not been run, while the second-VM cross-host restore test later passed on 28 December 2026 (see [Release 0.1.0 validation](#release-010-validation-28-december-2026)).

## CI validation 28 December 2026

- `Foundation checks` on commit `c749903` passed in GitHub Actions (run `52219281023`): the `build-and-test` job (5m 20s) ran `npm run check`, `go test -race ./cmd/... ./internal/... ./web`, Linux/amd64 and issuer builds, `.deb` packaging, and `SHA256SUMS` verification; the `database` job (2m 6s) passed migrations, authentication, agent identity, vulnerability matching, signed updates, and outbound notifications with PostgreSQL 16.
- `Release gate Ubuntu 26.04` passed in GitHub Actions (run `52221064349`, 6m 19s) on an Ubuntu 26.04 runner with PostgreSQL 18, covering the same check set.

## Release 0.1.0 validation 28 December 2026

- The second-host restore test (`tests/packaging/restore-host.sh`) passed with the `0.1.0` release packages on two Ubuntu 26.04.1 LTS VMs (kernel `7.0.0-48-generic`, PostgreSQL 18.7). The first VM ran `tests/packaging/lifecycle.sh` with `HEEMALSCAN_TEST_BACKUP=1` and `HEEMALSCAN_TEST_EXPORT` and exported encrypted central and agent bundles. A clean second VM restored the central server and agent using a new PostgreSQL role and database, then verified login, active license, mTLS heartbeat, quarantine metadata, and quarantine blobs.
- The `Foundation checks` workflow passed for the `0.1.0` release pull request (#3) and its squash commit; the Dependabot pull requests #1 (`cross-spawn` 7.1.2) and #2 (`minimatch` 11.0.28) also passed and were merged.

## Release 0.1.1 validation 28 December 2026

- `Foundation checks` on the `0.1.1` release pull request (#6) passed: `build-and-test` (3m 22s) and `database` (1m 31s), including `.deb` package builds and checksum verification.
- CodeQL analysis for Go (1m 47s) and JavaScript/TypeScript (55s) passed on that pull request.
- `Release gate Ubuntu 26.04` on tag `v0.1.1` passed (run `52229456377`, 4m 47s) with PostgreSQL 18.
- The `Release assets` workflow passed when the release was published (run `52230149940`, 2m 49s) and attached 10 assets to GitHub Release `v0.1.1`: two `.deb` packages, three Linux amd64 issuer binaries, `LICENSE`, `NOTICE`, two third-party notice files, and `SHA256SUMS`.

## External notification validation 28 December 2026

- Real HTTPS webhook delivery to `webhook.site` passed: the central server sent a `POST` with `X-HeemalScan-Event: notification.test`, timestamp, delivery ID, and `X-HeemalScan-Signature: sha256=...`; the external endpoint received the 301-byte payload and the delivery status was `sent`.
- Real email delivery through `smtp.ethereal.email:587` with STARTTLS passed (`sent`); the message `[HeemalScan] Uji notifikasi HeemalScan` appeared in the inbox for the test recipient. External test-service credentials were temporary and are not stored in the repository.

## Go module inventory and OSV Go validation 28 December 2026

- The `go.mod` parser reads direct and `// indirect` dependencies, supports remote replacements, and marks local replacements and invalid versions as partial coverage; Linux unit tests in `internal/inventory` passed.
- Migration `0021_go_advisories.sql` passed PostgreSQL migration testing (concurrency, retries, constraints, backup/restore, and checksum drift detection).
- The `osv-go` source was tested online with `TestOfficialOSVRefreshWithPostgres` and activated 10,292 Go advisory records in the test database.
- OpenAPI enums were updated for ecosystem `Go` and source `osv-go`, and client types were regenerated.

## Release 0.2.0 validation 28 December 2026

- `Foundation checks` and `CodeQL` (Go and JavaScript/TypeScript) passed on the `0.2.0` release pull request (#16), including `.deb` package builds, migration, authentication, and HTTPS integration tests.
- `Release gate Ubuntu 26.04` on tag `v0.2.0` passed (run `52236339203`).
- The `Release assets` workflow for `v0.2.0` passed (run `52236895583`) and attached 11 assets including `SHA256SUMS.sigstore.json`. Local verification: `sha256sum -c --strict SHA256SUMS` passed for every asset, `cosign verify-blob` returned `Verified OK`, and `gh attestation verify` passed.
- VM packaging test with the `0.2.0` packages passed: installation, preflight, TLS, PostgreSQL, systemd, reinstall, remove, and purge.
- VM upgrade/rollback test with the `0.2.0` fixture passed: corrupt package rejection, SQL failure rollback, resumable migration interruption, agent upgrade preserving identity, and post-migration failure blocking downgrade and restoring the queue from snapshot.
- Online refresh of all advisory sources with `HEEMALSCAN_TEST_ONLINE_ADVISORIES=1` passed on a fresh PostgreSQL database in 132.98 seconds: `osv-go` 10,292 records, `osv-npm` 234,876, `osv-packagist` 7,659, `osv-pypi` 27,478, and `ubuntu-2604-oci` 806.
- Bilingual UI was verified with headless screenshots in Indonesian and English (`?lang=en`/`?lang=id`) for admin pages, overview, and sign-in; Indonesian remains the default.

## Aprensec hash feed connector validation 28 December 2026

- The Aprensec feed page and its dataset JSON-LD metadata state that the file hashes are `CC0-1.0`, with no account or API key; the feed contains hashes that the provider says were confirmed by at least two independent sources and are not known-good files.
- `heemalscan-update-package catalog fetch --registry aprensec.hsreg` fetched the official CSV online on 28 December 2026 (response SHA-256 `66c9bb9720f75996145e5e293b5b3111f45fc9eb1ec6780c020f4a981ab887fd`, 3,578 hashes, 105 families, `listed_max=2026-12-28`) and added 3,578 entries to a registry outside the repository. A second run returned `added=0` and `skipped=3578` with no duplicates.
- `catalog build --version 2026.12.28` produced an `HSSIG1` catalog with 3,578 entries from source `aprensec` (file SHA-256 `ff4983cf0e7f89ef543dbc9de8dfd89869a47bf41228968e5616a91b421628d0`) that passed engine parser validation; the real hashes and catalog were not committed to the repository.
- `internal/sigcatalog` unit tests passed for CSV parsing (including UTF-8 BOM), family code normalization and length limits, rejection of bad headers/hashes/duplicates/malformed rows/empty feeds, HTTPS validation, non-200 status, network failure, and provenance notes.

## Release 0.3.1 validation 28 December 2026

- Pull requests #19 (0.3.0 features), #20 (update-1 public key), #21 (0.3.1 release), and #22 (upgrade fixture version) passed `Foundation checks` and `CodeQL`; `Release gate Ubuntu 26.04` on tag `v0.3.1` (commit `ed9fb83`) passed (run `52254269252`). Release `v0.3.0` was withdrawn before assets uploaded and superseded by `v0.3.1`.
- The `Release assets` workflow for `v0.3.1` passed (run `52254272322`) and attached 20 assets: amd64 and arm64 `.deb` packages, issuer binaries, CycloneDX/SPDX SBOMs, the signed Aprensec hash catalog with text and metadata, the `update-1` public key, the APT keyring, licenses, notices, and checksums. Local verification: `sha256sum -c --strict SHA256SUMS` passed for 18 files, `cosign verify-blob` returned `Verified OK`, and `gh attestation verify` passed.
- The release catalog `heemalscan-malware-hashes.hsupdate` (version `2026.12.28`, serial `20261228`, 3,578 entries, payload SHA-256 `ff4983cf...`) passed `heemalscan-update-package verify` with `update-1.pem`; metadata records the CC0-1.0 feed with SHA-256 `66c9bb97...` and 3,578 hashes.
- The `Aprensec catalog refresh` workflow was dispatched manually (run `52255300703`), passed in 40 seconds, and uploaded the `aprensec-catalog` artifact (277,551 bytes); the daily catalog version `2026.1228.818`, serial `1798445937`, verified with the `update-1` key. Both workflows derive the public key from the signing key and never print the private key.
- Release SBOMs `heemalscan-0.3.1.cdx.json` (CycloneDX 1.5, 251 components) and `heemalscan-0.3.1.spdx.json` (SPDX 2.3, 252 packages) were generated from 24 artifacts (17 Go modules, 234 npm packages); unit tests `sbom.test.mjs`, `refresh-aprensec.test.mjs`, and `apt-repo.test.mjs` passed.
- ARM64: eight Linux arm64 binaries were built as AArch64 ELF; `arm64` `.deb` packages verified with `Architecture: arm64`; basic `--version` execution of server, agent, and `heemalscan-update-package` under `qemu-aarch64-static` reported `os:linux`, `arch:arm64`. A full arm64 KVM VM was not available in this validation environment.
- The APT repository `https://herayafpm.github.io/heemalscan` is live from the `gh-pages` branch; `InRelease` and `Release.gpg` passed GPG verification with the archive keyring (fingerprint `43910CDEDCFC8B0C2877DF4876631268C2A4D071`), and `apt-get update` over HTTPS followed by a simulated install of `heemalscan-server`/`heemalscan-agent` version 0.3.1 from the live repository passed.
- An Ubuntu 26.04.1 LTS VM (kernel `7.0.0-48-generic`, PostgreSQL 18.7) with `0.3.1` packages passed lifecycle, preflight, TLS, systemd, parallel scans, and the end-to-end catalog test: a signed synthetic catalog was imported through the API, synced to the agent, and `inspect-file` produced a `signature.exact-hash` finding (`aprensec.fixture`, `quarantine_candidate`) with the catalog version. The `0.3.1` upgrade/rollback fixture test also passed: corrupt package rejection, SQL failure rollback, resumable migration interruption, agent upgrade to `0.3.2~dev` preserving identity, and post-migration failure `0.3.3~dev` blocking downgrade and restoring the queue from snapshot.
- A Debian 13 (trixie, kernel `6.12.122+deb13-cloud-amd64`, PostgreSQL 17.12) VM with `0.3.1` packages passed lifecycle, preflight, TLS, systemd, dashboard upload, signed signature catalog sync to the agent, mTLS heartbeat, parallel scans, reinstall, remove, and purge. Debian 13 arm64 support is built as packages but was not tested on an arm64 VM.

## Release 0.3.2 validation 28 December 2026

- Pull requests #30 (new icon, social preview, SBOM licenses, 0.3.2 release) and #31 (RPM packages) passed `Foundation checks` and `CodeQL`; `Release gate Ubuntu 26.04` on tag `v0.3.2` (commit `3baa453`) passed (run `52272753934`).
- The `Release assets` workflow for `v0.3.2` passed (run `52272759297`) and attached 24 assets: 4 `.deb` packages (amd64/arm64), 4 `.rpm` packages (x86_64/aarch64), issuer binaries, SBOMs, the signed Aprensec hash catalog, public key, APT keyring, licenses, notices, and checksums. Local verification: `sha256sum -c --strict SHA256SUMS` passed for 22 files, `cosign verify-blob` returned `Verified OK`, `gh attestation verify` passed, and `heemalscan-update-package verify` passed for the release catalog `2026.12.28`/serial `20261228` with `update-1`.
- Release SBOMs `heemalscan-0.3.2.cdx.json` (CycloneDX 1.5, 251 components, 187 with licenses) and `heemalscan-0.3.2.spdx.json` (SPDX 2.3, 252 packages, 188 declared licenses) were generated from 24 artifacts; SBOM, Aprensec refresh, and apt-repo unit tests passed.
- The landing page, new favicon, `apple-touch-icon`, and `assets/social-preview.png` were verified live at `https://herayafpm.github.io/heemalscan/` (all HTTP 200); the page loads live catalog metadata and APT/catalog links.
- An Ubuntu 26.04.1 LTS VM (kernel `7.0.0-48-generic`, PostgreSQL 18.7) with `0.3.2` packages passed lifecycle, preflight, TLS, systemd, signature catalog E2E, scheduled backup/rotation, and clean restore (login, license, agent heartbeat, quarantine metadata and blobs). The `0.3.2` upgrade/rollback fixture test (candidates `0.3.3~dev`/`0.3.4~dev`) also passed.
- The full HS026 security suite passed on the Ubuntu 26.04 VM (`HS026 security and failure fixtures passed.`), and online refresh of all advisory sources passed in 133.80 seconds: `osv-go` 10,292, `osv-npm` 234,876, `osv-packagist` 7,659, `osv-pypi` 27,478, and `ubuntu-2604-oci` 806 records.
- A real APT upgrade from `0.3.1` to `0.3.2` on a fresh Ubuntu 26.04 VM passed: both `0.3.1` packages were installed first, the signed APT repository was added with its keyring, then `apt-get update && apt-get install heemalscan-server heemalscan-agent` reached `0.3.2` and the binaries reported the correct version.
- Debian 13 (kernel `6.12.122+deb13-cloud-amd64`, PostgreSQL 17.12) with `0.3.2` packages passed lifecycle, preflight, TLS, systemd, dashboard upload, signature catalog E2E, mTLS heartbeat, parallel scans, reinstall, remove, and purge.
- x86_64 and aarch64 RPM packages built and verified their architecture metadata. `dnf install` of both x86_64 release RPMs in a Fedora 43 container (with dependency resolution) succeeded, binaries reported `0.3.2`, accounts/directories/systemd units/service.env were created correctly, and `rpm -e` removed binaries while preserving configuration. The full systemd lifecycle on a Fedora/RHEL VM has not been run.
- ARM64: binaries, `.deb`, and `.rpm` packages have the correct architecture; `--version`/`--protocol-version`/`--spool-version` smoke tests under `qemu-aarch64-static` passed; ARM64 Go tests for `sigcatalog`, `updatepkg`, `detect`, and `licensing` passed under `qemu-aarch64-static`. `filepipe`/`inventory` tests could not run fully under qemu-user because of unsupported syscalls (`function not implemented`). A full ARM64 VM attempt under TCG eventually booted and installed the packages after very slow emulation, but the lifecycle failed at central service startup because PostgreSQL/port readiness was not met under TCG; full ARM64 systemd lifecycle validation remains pending.

## Automation hardening validation 28 December 2026 (post-0.3.2)

- Release `v0.3.2` remains the latest public release; the automation, SBOM, key, and RFC documentation changes in PR #36 (`95c13b4`) are not a new release yet.
- `Foundation checks` on PR #36 passed for push (`52288417505`) and pull request (`52288424347`): `build-and-test` (4m53s/4m24s, including `arm64-qemu-smoke.sh`), `database` (1m30s/1m26s), and the new native `arm64` job on `ubuntu-26.04-arm` (4m36s/4m20s) running `npm run check`, `go test -race`, arm64/aarch64 builds/packages, and the full HS026 security suite. CodeQL Go (1m39s) and JavaScript/TypeScript (55s) passed.
- A Fedora Cloud 43 x86_64 VM (image `Fedora-Cloud-Base-Generic-43-1.6.x86_64.qcow2`, SHA-256 `846574c8a97cd2d8dc1f231062d73107cc85cbbbda56335e264a46e3a6c8ab2f`, kernel `6.17.1-300.fc43.x86_64`, SELinux `Enforcing`) ran `tests/packaging/rpm-vm-run.sh` with `tests/packaging/rpm-lifecycle.sh`: `heemalscan-server`/`heemalscan-agent` installation via `dnf`, account/directory/systemd unit/`service.env` permission checks, preflight, local TLS, PostgreSQL, signed catalog E2E, dashboard upload, mTLS agent heartbeat, parallel scans, reinstall via `dnf reinstall`, and removal via `dnf remove` while preserving configuration/state. Manual purge was verified; aarch64 RPMs and RHEL-compatible distributions other than Fedora have not been full-lifecycle VM tested.
- `tests/packaging/rpm-container.sh x86_64` passed in a Fedora 43 container (install, binary/account/unit/permission checks, `rpm -e`). The script was also added to the `Release gate Ubuntu 26.04` workflow.
- `tests/packaging/apt-upgrade-vm.sh` passed on a fresh Ubuntu 26.04 VM against the live APT repository: install `0.3.1` packages, add the signed repository, then upgrade to `0.3.2` through `apt-get`.
- `tests/packaging/arm64-qemu-smoke.sh` passed for `0.3.2` artifacts: arm64 `--version`/`--protocol-version`/`--spool-version` and Go unit tests `sigcatalog`, `updatepkg`, `detect`, `licensing` under `qemu-aarch64-static`; a native `arm64` CI job on `ubuntu-26.04-arm` was added for `npm run check`, Go race tests, arm64 packaging, and the HS026 security suite.
- SBOM: `scripts/sbom.mjs` now reads Go module licenses from `LICENSE` files in the local module cache; the rebuilt `0.3.2` SBOM contains 251 CycloneDX components with 205 licenses (188 npm + 17 Go) and 252 SPDX packages with 206 declared licenses. `scripts/schemas/` stores the upstream CycloneDX 1.5 and SPDX 2.3 schemas; `scripts/sbom-schema.test.mjs` and `npm run sbom:validate` validate documents against those schemas. `npm run check` passed with 11 Node tests.
- Signing keys: `scripts/backup-signing-keys.sh` was tested in WSL with a temporary copy of the key directory and a test passphrase: it verifies the `update-1.key`/`update-1.pem` pair and the APT GPG key, writes a mode `0600` AES-256 encrypted archive, decrypts and byte-compares every file, and rejects a mismatched key. Creating the actual offline encrypted copy with the owner's passphrase remains a manual owner action; the backup/rotation/emergency runbook was added to `docs/SIGNATURES.md` and `docs/en/SIGNATURES.md`.
- The security design for Git repository and commit-history integration was added as an RFC in `docs/GIT-INTEGRATION.md` and `docs/en/GIT-INTEGRATION.md`; implementation has not started and no Git feature is claimed for releases.

## Release 0.4.0 validation 29 December 2026

- PR #38 (`feat: Git integration stage 1, screenshots/placeholders, and 0.4.0 release`) passed `Foundation checks` and `CodeQL` for push (`52436604026`) and pull request (`52436611308`): `build-and-test` (4m31s/4m40s), `database` (1m28s/1m30s, including the new `scripts/test-gitrepos.sh`), and the native `arm64` job on `ubuntu-26.04-arm` (6m18s/5m46s) running `npm run check`, `go test -race`, arm64/aarch64 builds/packages, ARM64 `.deb` and `.rpm` container verification, and the HS026 security suite.
- Git integration stage 1: migration `0022_git_repositories.sql` applied in PostgreSQL migration tests; `internal/gitrepos` unit tests (HTTPS/SSH URL validation, host allowlists, AES-256-GCM encryption, credential metadata, pre-database validation) and `TestGitReposWithPostgres` passed on local PostgreSQL 16.16 and in the CI `database` job. The API returns credential metadata only; secrets do not appear in responses, logs, or audit. Clone, commit-history scanning, and code execution are not enabled yet.
- UI: the sign-in card was enlarged and recaptured over HTTPS (`passwordField=true`, no HTTP-mode notice); dashboard, login, and mobile screenshots were updated in `docs/images/` and `packaging/pages/assets/`. All text-like form inputs and textareas have placeholders or clear default select options; the `/git` page was added to navigation and routes.
- Release `v0.4.0` (tag on commit `cc367ff`): `Release assets` workflow (`52437523282`) passed in 5m4s and attached 24 assets (4 `.deb`, 4 `.rpm`, 3 issuer binaries, 2 SBOMs, the signed hash catalog with text/metadata/public key, APT keyring, licenses/notices, `SHA256SUMS`, and the Sigstore bundle). `Release gate Ubuntu 26.04` (`52437523267`, 6m16s) and `Foundation checks` on `main` (`52437498672`, 5m50s) passed. Local verification: `sha256sum -c --strict SHA256SUMS` passed for 22 files, `cosign verify-blob` returned `Verified OK`, `gh attestation verify` passed, and `heemalscan-update-package verify` passed for catalog `2026.12.28`/serial `20261228` with `update-1` and engine `0.4.0`.
- SBOMs `heemalscan-0.4.0.cdx.json` (251 components, 204 licensed) and `heemalscan-0.4.0.spdx.json` (252 packages, 205 declared licenses) passed CycloneDX 1.5/SPDX 2.3 schema validation via `scripts/validate-sbom.mjs`.
- Package/container verification: `tests/packaging/deb-container.sh amd64` passed in an Ubuntu 26.04 container; `rpm-container.sh` passed in a Fedora 43 container; the `0.4.0` release RPMs also passed install/verify/uninstall in a Rocky Linux 10 container. A Fedora Cloud 43 x86_64 VM with SELinux enforcing passed the full lifecycle (preflight, TLS, PostgreSQL, systemd, catalog E2E, dashboard upload, agent heartbeat, parallel scans, reinstall, remove, manual purge). A Rocky 10 VM attempt reached installation, preflight, TLS, and service startup, but the upload worker did not finish within the test timeout, so the Rocky VM lifecycle is not yet marked passed.
- `scripts/verify-key-backup.sh` was tested with `scripts/backup-signing-keys.sh`: encrypted roundtrip decryption/verification of the five key files matched the repository public keys, and an invalid archive was rejected. The additional hash-source evaluation and false-positive feedback workflow were documented in `docs/SIGNATURES.md`/`docs/en/SIGNATURES.md`.
- Release announcement created in Discussions #39: `https://github.com/herayafpm/heemalscan/discussions/39`.

## Release 0.4.1 validation 29 December 2026

- Critical fix: the Git allowlist `GET`/`PUT` endpoints now use method-qualified HTTP patterns, removing duplicate registration that could panic `heemalscan-server` at startup when migration `0022_git_repositories.sql` was present. The new HTTP integration test `TestGitReposOverHTTPSWithPostgres` covers authentication, CSRF, encrypted credential metadata, rotation, allowlists, conflicts, disable, and revocation.
- PR #41 passed `Foundation checks` and `CodeQL` for push (`52441547188`: build-and-test 4m27s, database 1m36s, arm64 6m47s) and pull request (`52441555993`: 4m57s, 1m32s, 4m54s; CodeQL Go 2m17s, JS 49s). The native `arm64` job on `ubuntu-26.04-arm` now runs the full `tests/packaging/lifecycle.sh` (install, preflight, local TLS, PostgreSQL, systemd, signed catalog E2E, dashboard upload, agent heartbeat, parallel scans, reinstall, remove, purge) in addition to ARM64 `.deb`/`.rpm` container checks and the HS026 security suite.
- Release `v0.4.1` (tag on commit `755471f`): `Release assets` (`52442520943`) passed in 4m56s with 24 assets; `Release gate Ubuntu 26.04` (`52442519783`, 6m56s), `Foundation checks` on `main` (`52442507502`, 6m9s), and CodeQL on `main` (`52442507570`, 1m55s) passed. Local verification: `sha256sum -c --strict SHA256SUMS` passed for 22 files, `cosign verify-blob` returned `Verified OK`, `gh attestation verify` passed, catalog `2026.12.28`/serial `20261228` passed `verify` with engine `0.4.1`, and `0.4.1` SBOMs passed CycloneDX 1.5/SPDX 2.3 schema validation.
- The `Catalog health check` workflow was dispatched manually (`52443525847`) and passed in 32 seconds, verifying the live catalog checksum and `update-1` signature.
- A Rocky Linux 10 VM (kernel `6.12.0-264.16.1.el10_3`, SELinux `Enforcing`) passed RPM installation, preflight, local TLS, and service startup, but the upload worker remained active beyond the test timeout (120 seconds) and the job returned to the queue after its lease expired; the Rocky VM lifecycle is not yet marked passed. Installation/verification/uninstallation of `0.4.1` RPMs in a Rocky Linux 10 container passed. The Fedora Cloud 43 VM remains the full RPM VM lifecycle evidence.
- A `/git` page screenshot was added at `docs/images/git.png` and linked from `docs/GIT-INTEGRATION.md` and the English version. Git integration stage 2 (isolated clone and tree/history scanning) is not implemented yet.
- Release announcement created in Discussions #42: `https://github.com/herayafpm/heemalscan/discussions/42`.

## Release 0.4.2 validation 29 December 2026

- Per-IP rate limiting of 20 requests per 5 minutes per action was added to Git credential, repository, and allowlist mutations; HTTP integration test `TestGitReposOverHTTPSWithPostgres` now also verifies the `429` response.
- PR #44 passed `Foundation checks` (push `52445903243`: build-and-test 5m59s, database 1m32s, arm64 4m45s; PR `52445910302`: 4m1s, 1m27s, 5m54s) and CodeQL (Go 1m51s, JS 1m5s).
- Release `v0.4.2` (commit `e9ae03a`): `Release assets` (`52446746314`, 5m8s) attached 24 assets; `Release gate Ubuntu 26.04` (`52446746569`, 5m48s) and `Foundation checks` on `main` (`52446734493`, 6m16s) passed. Local verification: checksums 22 files OK, `cosign verify-blob` returned `Verified OK`, `gh attestation verify` passed, catalog `2026.12.28` passed `verify` with engine `0.4.2`, and `0.4.2` SBOMs passed CycloneDX 1.5/SPDX 2.3 schema validation.
- Rocky Linux 10 VM diagnosis: manual `/usr/libexec/heemalscan-server/worker --inspect-upload` hung until a 10-second timeout with high system time on kernel `6.12.0-264.16.1.el10_3`, although `--check-host` passed; the Rocky VM lifecycle remains not passed. RPM install/uninstall in the Rocky Linux 10 container still passed.
- Additional hash-source evaluation was re-checked: no new feed met the license/redistribution criteria, so no new parser was added. Git integration stage 2 (isolated clone/commit history) is not implemented yet.
- Release announcement: Discussions #45 (`https://github.com/herayafpm/heemalscan/discussions/45`).

## Release 0.4.3 validation 29 December 2026

- Linux ABI 6 worker sandbox deadlock fix: `workerbox.Enter` now pins the goroutine to one Landlock-restricted thread and relies on seccomp `TSYNC` for all threads, avoiding `LANDLOCK_SCOPE_SIGNAL` blocking Go runtime signals (`tgkill`/`EPERM`, `sched_yield` spin) when `AllThreadsSyscall` was used on kernel 6.12.
- Manual worker test on a Rocky Linux 10 VM (`6.12.0-264.16.1.el10_3`, SELinux Enforcing): file inspection completed in about 0.03 seconds (previously hung until timeout). Full RPM VM lifecycle passed on Rocky Linux 10 and was re-verified on Fedora Cloud 43 (install, preflight, TLS, PostgreSQL, systemd, catalog E2E, upload, heartbeat, parallel scans, reinstall, remove, purge).
- PR #47 passed `Foundation checks` (push `52454002048`: build-and-test 9m40s, database 1m18s, arm64 4m52s; PR `52454008541`: 6m12s, 1m36s, 4m44s) and CodeQL (Go 2m14s, JS 1m0s).
- Release `v0.4.3` (commit `2a82dce`): `Release assets` (`52455346183`, 9m29s) attached 24 assets; `Release gate Ubuntu 26.04` (`52455346542`, 7m0s), `Foundation checks` on `main` (`52455334837`) and `Foundation checks` on the tag (`52455346563`, 6m20s) passed. Local verification: checksums 22 files OK, `cosign verify-blob` returned `Verified OK`, `gh attestation verify` passed, catalog `2026.12.29`/serial `20261229` (payload `dc39afdb...`) passed `verify` with engine `0.4.3`, and `0.4.3` SBOMs passed schema validation.
- The scheduled daily `Aprensec catalog refresh` workflow ran and published the new `2026.12.29` catalog.
- Release announcement: Discussions #48 (`https://github.com/herayafpm/heemalscan/discussions/48`). Git integration stage 2 and new external hash sources remain not implemented.

## Release 0.4.4 validation 29 December 2026

- The new frontend test `web/src/forms.test.ts` verifies that every non-checkbox `<input>` and `<textarea>` has a placeholder; `npm run test --workspace @heemalscan/web` passed 14 tests.
- Native ARM64 CI now installs and purges `.deb` packages in both Ubuntu 26.04 and Debian 13 containers (in addition to `.rpm` aarch64 and native `lifecycle.sh`); PR #50 passed `Foundation checks` (push `52471827155`: build-and-test 6m7s, database 1m25s, arm64 7m14s; PR `52471835401`: 4m52s, 1m21s, 6m37s) and CodeQL (Go 2m10s, JS 1m1s).
- The landing page now includes the `/git` screenshot; the 1280x640 social preview was refreshed with the current dashboard, Fedora 43/Rocky 10 badges, and `0.4.4` branding.
- Release `v0.4.4` (commit `02b6793`): `Release assets` (`52472957357`, 4m41s) attached 24 assets; `Release gate Ubuntu 26.04` (`52472957999`, 7m0s), `Foundation checks` on the tag (`52472958000`, 6m39s), and CodeQL on `main` (`52472942177`, 2m9s) passed. Local verification: checksums 22 files OK, `cosign verify-blob` returned `Verified OK`, `gh attestation verify` passed, catalog `2026.12.29`/serial `20261229` passed `verify` with engine `0.4.4`, and `0.4.4` SBOMs passed CycloneDX 1.5/SPDX 2.3 schema validation.
- Release announcement: Discussions #51 (`https://github.com/herayafpm/heemalscan/discussions/51`). Git integration stage 2 and new external hash sources remain not implemented.

## Release 0.5.0 validation 30 December 2026

- Git integration stage 2: migration `0023_git_scans.sql` applied in migration testing; `internal/gitrepos` integration tests cover scan queueing, claim/lease, token/attempt verification, finding reports, conflicts, and rejection of `include_history`; HTTP test `TestGitReposOverHTTPSWithPostgres` covers `/api/v1/git/repositories/{id}/scans` and scan detail endpoints.
- `internal/agentclient` tests passed for URL validation, clone tree permission preparation, and a real clone from a local HTTP Git server (git-http-backend): hardened Git configuration, a symlink to `/etc/passwd` materialized as a regular file (not executed/followed), commit SHA verified, and temporary directory cleaned after scanning.
- PR #53 passed `Foundation checks` (push `52671388051`: build-and-test 5m6s, database 1m26s, arm64 5m44s; PR `52671393458`: 4m53s, 1m25s, 5m1s) and CodeQL (Go 1m33s, JS 59s). The initial database/arm64 failures (agent calling Git scan endpoints on older test servers and receiving 404) were fixed by treating 404 as the feature not being available on the server.
- Release `v0.5.0` (commit `44e4aa2`): `Release assets` (`52672322345`, 4m9s) attached 24 assets; `Release gate Ubuntu 26.04` (`52672322840`, 7m8s), `Foundation checks` on the tag (`52672322863`, 6m38s), and `Foundation checks` on `main` (`52672307312`, 6m0s) passed. Local verification: checksums 22 files OK, `cosign verify-blob` returned `Verified OK`, `gh attestation verify` passed, catalog `2026.12.29` passed `verify` with engine `0.5.0`, and `0.5.0` SBOMs passed CycloneDX 1.5/SPDX 2.3 schema validation.
- Not yet validated: end-to-end VM test against a local HTTPS/SSH Git server with a synthetic malicious repository, commit-history scanning (`include_history`), and per-commit timeline.
- Release announcement: Discussions #54 (`https://github.com/herayafpm/heemalscan/discussions/54`).

## Release 0.6.0 validation 30 December 2026

- Git integration stage 3: migration `0024_git_operations.sql` applied in migration testing (including two concurrent migrations, constraints, backup/restore, and checksum drift detection). `internal/agentclient` tests passed for the 100-commit/101-line bound parser, tree filtering (`symlink`, submodule, path traversal, `.git`, large blob), HTTPS clone from a local HTTP Git server, SSH clone from an in-process SSH server, commit SHA clone with detached checkout, and a synthetic malicious repository (hook/script not executed, `file://` submodule not fetched, escaping symlink materialized as a regular file).
- The full worker history test `TestGitHistoryScanWithWorker` passed in the Linux security suite on the native ARM64 runner (`52679403996` and `52679411200`): a multi-commit fixture with a malicious file later deleted reported findings on the commits containing it, identical blobs were reused across paths/commits, symlinks/submodules were skipped, unsupported `.gitmodules` produced visible `partial` coverage, and repository hooks were not executed. In local WSL, this worker test cannot run because of the WSL `clone3`/cgroup sandbox environment; worker verification was therefore performed on that ARM64 runner.
- PostgreSQL 16.16 and HTTP integration tests in WSL passed: `TestGitReposWithPostgres` (selected-tree and `include_history` scan queueing, claim/lease, finding reports, summary, HMAC webhook/rotation/dedup/disable), `TestGitReposOverHTTPSWithPostgres` (dashboard scan, summary, and webhook endpoints; 401/202/204/404 validation), `TestGitAgentEndpointsOverHTTPSWithPostgres` (mTLS enrollment, agent scan claim, valid result report, wrong-token 409, scan detail), `TestOutboundNotificationsOverHTTPSWithPostgres` (`git.scan_failed` event and payload), and `TestAgentIdentityOverHTTPSWithPostgres` (including terminal Git scan history retention vs active scans using `storage.scan_detail_retention_days`).
- PR #56 passed all checks after fix `55c3930`: `Foundation checks` push `52679403996` (build-and-test 5m16s, database 1m26s, arm64 6m19s) and PR `52679411200` (build-and-test 4m26s, database 1m47s, arm64 5m57s); CodeQL Go 1m54s and JavaScript/TypeScript 1m3s. The initial arm64 failure (the history test expected `completed` although `.gitmodules` causes `partial` coverage) was fixed and verified.
- Release `v0.6.0` (commit `8f09c29`): `Release assets` (`52680332737`, 4m45s) attached 24 assets; `Release gate Ubuntu 26.04` (`52680332827`, 7m14s), `Foundation checks` on the tag (`52680332769`, 5m52s), and `Foundation checks` on `main` (`52680307176`, 6m2s) passed. Local verification: 22 checksums OK, `cosign verify-blob` returned `Verified OK`, `gh attestation verify` passed, catalog `2026.12.30` passed `verify` with engine `0.6.0`, and `0.6.0` SBOMs passed CycloneDX 1.5/SPDX 2.3 schema validation.
- Not yet validated: full packaged-VM validation for the Git scenarios (HTTPS/SSH clone, history, malicious repository) and webhook delivery from a real Git provider (GitHub) to a public endpoint; current webhook testing uses a locally signed HMAC request. Full real-time PR analysis remains a non-goal.
- Release announcement: Discussions #57 (`https://github.com/herayafpm/heemalscan/discussions/57`).

## Release 0.7.0 validation 30 December 2026

- Full packaged-VM Git validation: a Debian 13 (trixie, kernel `6.12.122+deb13-cloud-amd64`, PostgreSQL 17.12) VM ran `tests/packaging/lifecycle.sh` with `HEEMALSCAN_TEST_GIT=1` using `0.7.0` `.deb` packages built from this commit. Passed: local HTTPS Git server (`git_http.py` + `git-http-backend`), local SSH server with pinned host key, synthetic malicious multi-commit repository (hook/script not executed, `file://` submodule not fetched, symlink does not escape root), 3-commit history scan (findings on later-deleted files remain visible per commit), SSH commit SHA scan, allowlist and known_hosts through the dashboard API/mTLS lease, and a signed GitHub webhook (`X-Hub-Signature-256`, `X-GitHub-Delivery`) that queued a scan and rejected replay. Logs: `PASS: clone HTTPS lokal, scan riwayat multi-commit, dan repositori jahat tanpa eksekusi.`, `PASS: clone SSH lokal dengan known_hosts dari UI dan scan commit SHA terpilih.`, `PASS: webhook GitHub bertanda tangan mengantrekan scan dan replay ditolak.` Basic lifecycle (upload, catalog, heartbeat, parallel scans, reinstall, remove, purge) also passed.
- Real GitHub webhook: an actual `push` event from a temporary private fixture repository was forwarded with `gh webhook forward --events=push` to a local listener; `X-GitHub-Event: push`, `X-GitHub-Delivery` (`1555eb04-0412-11f2-8ed3-00c3805d7992`), and `X-Hub-Signature-256` matched the HMAC-SHA256 of the 9,167-byte body, with ref `refs/heads/main`. The temporary fixture repositories were archived; deletion requires the `delete_repo` scope.
- PostgreSQL 16.16/HTTP integration tests in WSL passed: `TestGitReposWithPostgres` (cancel/retry, scan/finding pagination and filters, GitHub/GitLab/Bitbucket/generic webhooks + replay + dedup, known_hosts via the lease), `TestGitReposOverHTTPSWithPostgres` (cancel/retry/known-hosts/query endpoints), `TestGitAgentEndpointsOverHTTPSWithPostgres`, `TestOutboundNotificationsOverHTTPSWithPostgres` (Git finding summary on the `finding` event + `git.scan_failed`), `TestAgentIdentityOverHTTPSWithPostgres` (including webhook delivery and scan history retention), and agentclient `-race` tests (HTTPS/SSH/commit clone, parsers, SQLite blob cache, spool schema v8→v10 migration).
- PR #59 passed all checks after fixing the legacy schema fixture and `--spool-version` 10 expectations: `Foundation checks` push `52689735023` (build-and-test 4m42s, database 1m42s, arm64 6m9s) and PR `52689741212` (build-and-test 4m3s, database 1m38s, arm64 5m58s); CodeQL Go 1m58s and JS 49s.
- Release `v0.7.0` (commit `c77f4b6`): `Release assets` (`52690623755`), `Release gate Ubuntu 26.04` (`52690624197`), `Foundation checks` on the tag (`52690624288`) and `main` (`52690607714`) passed; local verification: 22 checksums OK, `cosign` Verified OK, attestation passed, catalog `2026.12.30` valid with engine `0.7.0`, SBOMs valid.
- Operational note: three temporary private webhook fixture repositories (`herayafpm/heemalscan-webhook-fixture-1798608479308`, `-1798608534102`, `-1798608599662`) are archived and need deletion after authorizing the `gh` token with the `delete_repo` scope. Full real-time PR analysis remains a non-goal.
- Release announcement: Discussions #60 (https://github.com/herayafpm/heemalscan/discussions/60).

## Release 0.9.0 validation 30 December 2026

- Release 0.9.0 adds the repository edit form, webhook log/retry, and Git finding triage in /temuan. The 0.8.0 Debian 13 VM validation covered HTTPS token clone (GIT_ASKPASS), SSH known_hosts UI clone, history/commit scans, the malicious repository, and GitHub/GitLab/Bitbucket webhooks plus replay. Not yet validated: live PR checks/comments, lockfile vulnerability matching, and Git remediation plans.

## Release 0.10.0 validation 30 December 2026

- Release 0.10.0 adds repo editing/connection test, scan scheduler, webhook log/retry, Git remediation plans in /perbaikan, PR diff analysis + GitHub status/comment reporting, lockfile inventory + advisory matching, and central blob cache. Local integration tests pass for those operations (including the mock GitHub API and blob cache endpoints), and the concurrent migration/backup-restore/drift test passes through `0028_git_pr_inventory_cache.sql`. Debian 13 VM validation with 0.10.0 packages passed for base-head PR diff, lockfile inventory, HTTPS token/SSH clone, history/commit scans, malicious repo, GitHub/GitLab/Bitbucket webhooks + replay, edit/connection test, webhook log/retry, and triage/plan. VM backup/restore validation with `HEEMALSCAN_TEST_BACKUP=1` and `HEEMALSCAN_TEST_GIT=1` passed, including direct verification of `git_repositories`, `git_credentials`, `git_agent_known_hosts`, `git_repository_scans`, `git_webhook_deliveries` (retry), `git_repository_findings` (reviewed), `git_remediation_plans` (planned), and `git_blob_cache` rows in the restored database. Live GitHub check/comment delivery has not been tested against a live account (tested against a local mock API).

## Release 0.11.0 validation 30 December 2026

- Release 0.11.0 adds Git remediation plan notifications + automatic verification/reopen, GitHub (inline comments) / GitLab / Bitbucket PR reporting + log/retry, yarn/pnpm/Pipfile/poetry/pdm/uv lockfile parsers, central blob cache for current-tree and PR diff scans, and Git finding filters/pagination. Local tests pass: PostgreSQL/HTTP integration for Git plan notifications/auto-verification/reopen, mocked GitHub/GitLab/Bitbucket APIs including inline comments and retry, lockfile parsers, blob cache endpoints, outbound notifications, and migration `0029_git_plans_pr_reports.sql` (concurrent, backup/restore, drift).
- Debian 13 VM validation with 0.11.0 packages passed the full Git scenario including `package-lock.json` and `Pipfile.lock` inventory, base-head PR diff, edit/connection test, webhook log/retry, triage, remediation plan, HTTPS token/SSH clone, history/commit scans, malicious repo, and GitHub/GitLab/Bitbucket webhooks + replay.
- Cross-host Ubuntu 26.04 backup/restore validation passed with `HEEMALSCAN_TEST_GIT=1`, `HEEMALSCAN_TEST_BACKUP=1`, and an exported bundle: the first VM ran the Git lifecycle + backup and internal restore verification; the second VM restored the archive into a new database role and verified `git_repositories`, `git_credentials`, `git_agent_known_hosts`, `git_repository_scans`, `git_webhook_deliveries` (retry), `git_repository_findings` (reviewed), `git_remediation_plans` (planned), and `git_blob_cache` rows via direct SQL and `recovered.py`.
- Remaining validation gap: live GitHub/GitLab/Bitbucket status/comment/inline delivery has not been run against real provider accounts (tested against a local mock API); the `/git` screenshot has not been refreshed in this release.

## Release 0.12.0 validation 30 December 2026

- Release 0.12.0 adds per-repository PR providers (including self-hosted GitLab/Bitbucket Server), GitLab/Bitbucket inline comments, cross-scan inline deduplication, outbound PR report failure notifications, per-repository operator grants (read/triage), and Git finding occurrence history. Local tests pass: PostgreSQL/HTTP integration for GitHub/GitLab/Bitbucket/Bitbucket Server self-hosted providers against mock APIs, inline comments + retry/dedup, operator access (read/triage/revoke) and occurrences, outbound notifications, and migration `0030_git_pr_rbac.sql` (concurrent, backup/restore, drift).
- Debian 13 VM validation with 0.12.0 packages passed the full Git scenario including lockfile inventory, base-head PR diff, GitHub/GitLab/Bitbucket webhooks + replay, edit/connection test, webhook log/retry, triage, and remediation plan.
- Cross-host Ubuntu 26.04 backup/restore validation with 0.12.0 passed with `HEEMALSCAN_TEST_GIT=1` and an exported bundle: the first VM ran the Git lifecycle + backup + internal restore verification, and the second VM restored into a new database role and verified Git rows plus `git_blob_cache` via direct SQL and `recovered.py`.
- Remaining gaps: live provider account delivery has not been run (local mock API only), the `/git` screenshot has not been refreshed, deleted-file PR diff scanning and additional OSV ecosystems (NuGet/Cargo/Maven) are not implemented, and the `0.10.0 → 0.11.0` VM upgrade test has not been run.

## Release 0.13.0 validation 30 December 2026

- Release 0.13.0 adds deleted-file PR diff scanning (`--no-renames --diff-filter=D`), inline comments for dependency vulnerabilities, NuGet/crates.io/Maven advisories, `Cargo.lock`/`packages.lock.json`/`pom.xml`/`gradle.lockfile` parsers, NuGet/Maven version comparators, and an explicit PR report failure notification test. Local tests pass for lockfile/manifest parsers, version/advisory matching, `deletedGitPaths` + deleted diff scan units, mocked PR providers, outbound notifications, and migration `0031_advisory_ecosystems.sql` (concurrent/backup-restore/drift).
- Debian 13 VM validation with 0.13.0 packages passed the Git scenario including a deleted-file PR diff and `Pipfile.lock`/`package-lock.json` inventory.
- Cross-host Ubuntu 26.04 backup/restore validation with 0.13.0 passed, verifying Git rows and `git_blob_cache` in the restored database.
- Remaining gaps: live provider account validation, refreshed `/git` screenshot, VM upgrade test, and full hunk/AST analysis.

## Release 0.14.0 validation 30 December 2026

- Release 0.14.0 adds RubyGems advisories (`osv-rubygems`, `Gemfile.lock` parser with platform normalization, RubyGems version comparator, migration `0032_rubygems_advisories.sql`), PR inline comments only on provider diff hunk lines (old side for deleted files, Bitbucket Server anchor/version), bounded identifier data-flow analysis in baseline `1.3.0`, and a refreshed `/git` screenshot.
- Local tests pass: lockfile/manifest parsers including `Gemfile.lock` (`x86_64-linux` normalized to `1.16.0`), RubyGems version matching (`.pre`, `.rcN`), hunk diff parser + mocked inline comments for GitHub/GitLab/Bitbucket Cloud/Bitbucket Server, `TestGitReposWithPostgres` including central blob cache load (500-entry store+lookup completed in about 214 ms on PostgreSQL 16.16) and 30-day retention prune, `TestAgentIdentityOverHTTPSWithPostgres`, `TestGitAgentEndpointsOverHTTPSWithPostgres`, `TestGitReposOverHTTPSWithPostgres`, `TestOutboundNotificationsOverHTTPSWithPostgres`, `TestVulnerabilityMatchingOverHTTPSWithPostgres`, and migration `0032_rubygems_advisories.sql` (concurrent/backup-restore/drift).
- Headless browser UI test against a mock API: a non-admin operator opens `/temuan`, changes Git finding triage to `reviewed` with CSRF, opens `/perbaikan?git_finding=...`, saves a `planned` remediation plan with a reason, and marks a plan notification read. Operator grant (`read`/`triage`) flow remains covered by PostgreSQL/HTTP API integration tests. The `/git` screenshot was recaptured from the 0.14.0 dashboard with local fixture data and copied to the landing-page assets.
- Ubuntu 26.04 VM upgrade/rollback with 0.14.0 fixtures passed: bad packages rejected and rolled back, interrupted migration resumed, agent upgrade preserved identity, and post-schema failure blocked downgrade with the snapshot restoring the queue.
- Debian 13 VM validation with 0.14.0 packages passed the Git scenario including `Gemfile.lock` (RubyGems), `Pipfile.lock`, and `package-lock.json` inventory plus base-head PR diff with a deleted file.
- Cross-host Ubuntu 26.04 backup/restore validation with 0.14.0 passed, verifying Git rows and `git_blob_cache` in the restored database.
- Remaining gaps: live provider check/comment/inline delivery to GitHub/GitLab/Bitbucket accounts has not been run because disposable repositories and credentials were unavailable; a full AST parser is not implemented (only bounded identifier data-flow tracking).

## Release 0.15.0 validation 30 December 2026

- Release 0.15.0 adds SwiftURL (`Package.resolved`), Pub (`pubspec.lock`), and Hex (`mix.lock`) ecosystems/advisories with migration `0033_additional_ecosystems.sql`; GitHub Checks API check runs with hunk annotations (best effort) and `check_run_id`; stale inline comment cleanup per PR number; `cache_entries`/`cache_bytes`/`cache_stale_entries` metrics in the Git summary; and string-literal/inline-comment stripping plus numeric sanitizer handling in bounded data-flow analysis.
- Local tests pass: new ecosystem lockfile/manifest parsers and SemVer matching; `TestGitReposWithPostgres` including Checks API + annotations, stale inline cleanup (DB rows removed), 500-entry blob cache load, 1,000-finding page + 60 concurrent scan leases (about 0.3–0.4 s on PostgreSQL 16.16), and cache summary; migration `0033_additional_ecosystems.sql` (concurrent/backup-restore/drift); `TestGitReposOverHTTPSWithPostgres`, `TestGitAgentEndpointsOverHTTPSWithPostgres`, and `TestVulnerabilityMatchingOverHTTPSWithPostgres`.
- Headless browser E2E against a real server and PostgreSQL (not mock): an admin session grants `triage` through `/git`, a non-admin operator changes Git finding triage to `reviewed` in `/temuan`, then saves a `planned` remediation plan with owner and reason in `/perbaikan`; status and plan are verified through the API.
- Real release upgrade on an Ubuntu 26.04 VM: published GitHub `v0.13.0` server/agent packages upgraded to `v0.14.0` through signed `heemalscan-server-admin upgrade apply` and `heemalscan-agent-admin upgrade apply` with an active `paid_software` license; sentinel data, migration `0032`, RubyGems advisory data, package versions, and server/agent health were verified.
- Debian 13 VM validation with 0.15.0 packages passed the Git scenario including `Gemfile.lock`, `Package.resolved`, `pubspec.lock`, `mix.lock`, `Pipfile.lock`, and `package-lock.json` inventory plus base-head PR diff. One initial run failed the pre-existing parallel scan timing assertion; the rerun passed including two parallel scans with a real worker.
- Cross-host Ubuntu 26.04 backup/restore validation with 0.15.0 passed, verifying Git rows and `git_blob_cache` in the restored database.
- A 100-commit worker history test (`TestGitHistoryScaleWithWorker`) was added for the Linux/CI security suite.
- Remaining gaps: live provider account delivery to GitHub/GitLab/Bitbucket has not been run because disposable repositories and credentials were unavailable; a full AST parser and automatic patch suggestions are not implemented (data-flow analysis remains bounded token analysis).

## Release 0.16.0 validation 31 December 2026

- Release 0.16.0 adds per-ecosystem upgrade guidance to summary comments, vulnerability inline comments, and GitHub check-run annotations; a lightweight structural parser for PHP/JavaScript/TypeScript covering local functions (parameter-to-sink, parameter-to-return), destructuring, chained assignments, literals/comments, and sanitizers; and stale inline comment cleanup verification for GitHub, GitLab, Bitbucket Cloud, and Bitbucket Server.
- Local tests pass: `TestBoundedStructuralDataflow` (function parameter/return flow, destructuring, chained assignments, sanitizers, string literals, property names), `TestVulnerabilityFixSuggestion`, `TestGitReposWithPostgres` (upgrade guidance in summary/inline/check-run, DELETE of stale comments and DB row cleanup for all four providers, 500-entry cache load, 1,000-finding page + 60 concurrent leases), `TestGitReposOverHTTPSWithPostgres`, and `npm run check`.
- Debian 13 VM validation with 0.16.0 packages passed the full Git scenario including lockfile inventory (`Gemfile.lock`, `Package.resolved`, `pubspec.lock`, `mix.lock`, `Pipfile.lock`, `package-lock.json`), base-head PR diff, triage/plan, and installation/preflight/TLS/PostgreSQL/systemd/reinstall/remove/purge.
- No new schema changes in 0.16.0; the latest migration remains `0033_additional_ecosystems.sql`.
- Remaining gaps: live provider account delivery to GitHub/GitLab/Bitbucket has not been run because disposable repositories and credentials were unavailable; a full AST parser for all languages and automatic file patch generation are not implemented (only upgrade guidance).

## Release 0.17.0 validation 31 December 2026

- Release 0.17.0 adds a GitHub `suggestion` block on vulnerability inline comments when the vulnerable lockfile line is present in the PR diff hunk; a Python structural parser (`def`, parameters/return, indentation blocks, destructuring, literals/comments, `int/float/bool/str` sanitizers, `subprocess.*` only with `shell=True`); Gradle version catalog (`libs.versions.toml`) and Yarn Berry support (`__metadata`/workspace `-use.local` skipped); and parser robustness/fuzz-seed tests.
- Local tests pass: `TestBoundedStructuralDataflow` (PHP/JS/TS/Python including function parameter/return, sanitizers, subprocess), `TestFlowParserRobustness` + `FuzzAnalyzeFlow` seed, `TestPRDiffSuggestedLockfileLine`, `TestVulnerabilityFixSuggestion`, `TestGitReposWithPostgres` (GitHub `suggestion` block, stale inline cleanup for all four providers, cache/scale loads), `TestAdditionalLockfileParsers` (Gradle catalog + Yarn Berry), and `npm run check`.
- Real release upgrade on an Ubuntu 26.04 VM: published `v0.15.0` packages upgraded to `v0.16.0` through signed server and agent `upgrade apply`; sentinel data, schema, advisory data, versions, and service health verified.
- Debian 13 VM validation with 0.17.0 packages passed the full Git scenario including lockfile inventory (`Gemfile.lock`, `Package.resolved`, `pubspec.lock`, `mix.lock`, `berry/yarn.lock`, `gradle/libs.versions.toml`, `Pipfile.lock`, `package-lock.json`), base-head PR diff, triage/plan, and installation/preflight/TLS/PostgreSQL/systemd/reinstall/remove/purge.
- No new schema changes in 0.17.0; the latest migration remains `0033_additional_ecosystems.sql`.
- Remaining gaps: live provider account delivery to GitHub/GitLab/Bitbucket has not been run because disposable repositories and credentials were unavailable; a full AST parser for all languages and automatic patches for lockfile lines not present in the PR hunk are not implemented.
