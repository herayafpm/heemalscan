# HeemalScan Implementation Backlog

> [Bahasa Indonesia](../IMPLEMENTATION-BACKLOG.md) | **English**

> Note: this document is a historical implementation and roadmap record (HS001–HS036), not an operator guide. For usage documentation, start from the [documentation index](../README.md); for running tests, see the [test suite index](../../tests/README.md).

This backlog translates the [MVP specification](MVP-SPEC.md) and [architecture](ARCHITECTURE.md) into verifiable work. HS001 through HS012 provide the foundation, PostgreSQL, API, authentication, configuration, audit, agent identity, durable queue, worker isolation, file and archive pipeline, baseline rule engine, Linux autoscan, private upload, and local quarantine transactions. Evidence and validation limits are recorded in the [validation notes](VALIDATION.md).

P0 means required for the MVP release. Each item is complete after implementation, relevant testing, operator documentation, and related secret/dependency license checks. There is no calendar estimate until the foundation and first benchmark are available.

## Stage 1: Foundation and contracts

### HS001 Repository structure and build

Priority P0. Dependencies: none.

Status: implementation available. The dashboard is connected to the status API, six entrypoints are separated, formatter/lint/test/build are provided, and CI workflows are written. Worker/agent/helper/license service only support version metadata and reject other operations. Ubuntu 26.04 runtime testing and remote CI are not claimed complete at this stage.

- Create a Go module, React/TypeScript/Vite, modular package structure, formatter, lint, and build pipeline.
- Separate server, worker, agent/helper, and issuer tool executables.
- Acceptance criteria: backend and frontend can be built from a clean checkout; agent artifacts target Ubuntu 26.04 amd64; the static frontend can be served by the backend; no credentials or signing keys are in the repository/artifacts.

### HS002 Data schema and API contract

Priority P0. Dependencies: HS001.

Status: available. See [migrations and API contract](DATABASE-API.md) for usage and its validation coverage.

- Create PostgreSQL migrations and OpenAPI for planned endpoints, error schema, pagination, status enums, and idempotency.
- Create models for configuration versioning, role/capability, job, finding, inventory, quarantine, and license.
- Acceptance criteria: migration on an empty database succeeds; migration compatibility and restore are tested; invalid requests are rejected; frontend and backend use the same contract.

### HS003 Authentication and access control

Priority P0. Dependencies: HS002.

Status: available. The [authentication guide](AUTHENTICATION.md) covers bootstrap, MFA login, sessions, and permissions.

- Implement admin bootstrap, password hashing, login, TOTP MFA, recovery codes, sessions, CSRF, and rate limiting.
- Implement admin/operator/viewer roles with restore, whitelist, and per-target delete capabilities.
- Acceptance criteria: an account without scope cannot read/modify other targets; login without MFA does not obtain a full session; recovery codes cannot be used twice; sessions can be revoked; secrets do not appear in logs.

### HS004 Configuration and audit

Priority P0. Dependencies: HS002, HS003.

Status: available via the [settings page and API](CONFIGURATION.md).

- Use [defaults](../../config/defaults.example.json) as the basis for the runtime schema, separating security constants, admin configuration, and issuer entitlement.
- Implement global defaults, agent/target overrides, limit validation, revisions, and change audit.
- Acceptance criteria: invalid configuration is rejected without damaging the active version; changes have an actor and safe diff; admins cannot change license quotas; backup is not marked active without a tested destination.

## Stage 2: Agent communication and jobs

### HS005 Enrollment and certificate lifecycle

Priority P0. Dependencies: HS003, HS004.

Status: available via the [agent listener and dashboard](AGENT-ENROLLMENT.md). Cross-agent access tests cover target metadata and jobs.

- Create one-time enrollment tokens defaulting to 15 minutes, CSR, installation CA, unique identity, mTLS, renewal, and revocation.
- Acceptance criteria: token replay is rejected; agents do not send tokens to the central server without TLS verification; agent A's certificate cannot claim agent B's job; revoked/expired certificates are rejected; rotation succeeds without losing local state.

### HS006 Durable queue and result protocol

Priority P0. Dependencies: HS002, HS005.

Status: available via the [job queue and agent synchronization](JOB-QUEUE.md).

- Create a PostgreSQL queue with lease and retry; agent SQLite queue, event ID/sequence, durable acknowledgement, and dedup.
- Implement job claim/progress/cancel as well as a local schedule for offline use.
- Acceptance criteria: killing/restarting the central server/agent, lease expiry, result retry, and reordered results do not duplicate actions; cancel appears as a request until confirmed; data is not removed from the spool before durable ack.

### HS007 Targets and process boundaries

Priority P0. Dependencies: HS004, HS006.

Status: available via [Linux targets and sandbox](TARGET-SANDBOX.md). Runtime testing is performed on the WSL Linux kernel. Ubuntu Server 26.04 remains the release gate.

- Implement root allowlist, path validation, UID/ACL restrictions, a separate worker, and restricted helper IPC.
- Apply CPU/RAM limits to the worker group and its child processes, timeouts, and disk limits.
- Acceptance criteria: the worker cannot escape the root via symlink/traversal or access the network without permission; worker memory exhaustion does not kill the controller; the helper rejects unauthorized operations/paths.

## Stage 3: File engine and autoscan

### HS008 File and archive pipeline

Priority P0. Dependencies: HS007.

Status: available via [single-file inspection in the sandbox](TARGET-SANDBOX.md#single-file-inspection) and used by directory scanning.

- Implement type identification, hashing, staging, streaming, size limits, and safe extraction.
- Acceptance criteria: 100 MiB files and extraction limits are tested just below/above the limits; depth/entry/size are counted cumulatively; encrypted archives, traversal, special files, and timeouts produce the correct status; targets are not executed.

### HS009 Rule engine and baseline detection

Priority P0. Dependencies: HS008.

Status: available via [detection rules in the agent CLI](TARGET-SANDBOX.md#detection-rules). Findings follow the same sandbox coverage and limits as the file pipeline.

- Create versioned rule schemas, a rule compiler/validator, signature/pattern detectors, obfuscation indicators, and secret masking.
- Prepare initial PHP, JS/TS, Python, and cross-language rules with evidence, severity, confidence, action category, and positive/negative fixtures.
- Acceptance criteria: weak patterns/single obfuscation do not trigger auto-quarantine; output is deterministic for the same input/version; secrets are masked; unsupported formats/languages are marked without a safe claim.

### HS010 Watcher and reconciliation

Priority P0. Dependencies: HS006, HS008, HS009.

Status: available via [Linux autoscan and manual scan](TARGET-SANDBOX.md#autoscan-and-manual-scan). Findings are stored locally in observation mode.

- Implement initial scan, recursive watch, new directory creation, close-write/rename, debounce, hash cache, periodic reconciliation, and manual rescan.
- Acceptance criteria: staged uploads, atomic rename, files changing during scan, delete, restart, event overflow, and bursts produce correct scan/reconciliation; new rules invalidate the related cache; initial scan uses observation mode.

### HS011 Dashboard upload inspection

Priority P0. Dependencies: HS003, HS006, HS008, HS009.

Status: available via [private uploads through the dashboard](TARGET-SANDBOX.md#private-uploads-through-the-dashboard). The central worker inspects uploads in observation mode.

- Add streaming upload to private staging and to the scoped user's upload scan target.
- Acceptance criteria: public staging access is rejected; size limits are enforced during streaming; other users cannot download results/blobs without scope; a cancelled upload leaves no untracked blob; previews are escaped.

## Stage 4: Quarantine and operational dashboard

### HS012 Quarantine transactions

Priority P0. Dependencies: HS007, HS009, HS010.

Status: available via [Linux agent target quarantine](TARGET-SANDBOX.md#linux-agent-target-quarantine). The initial mode remains observation.

- Implement per-policy action decisions, a quarantine helper, identity/hash guards, metadata, and a restore journal.
- Acceptance criteria: same-filesystem move, cross-filesystem, race, hard link, permission denied, full disk/quota, and a crash at each step are tested; success is reported only after the source is disabled; partial conditions are not claimed fully contained.

### HS013 Restore and whitelist

Priority P0. Dependencies: HS003, HS012.

Status: available on the **Quarantine** page for Linux agent targets. Actions are recorded in PostgreSQL and carried out by the local helper through the mTLS-authenticated agent. [Restore guide](TARGET-SANDBOX.md#restore-and-whitelist)

- Implement restore once, restore_with_whitelist, permanent delete, whitelist revocation, expiry, and audit.
- Acceptance criteria: name conflicts are not overwritten; destination symlinks are rejected; content is restored matching the hash; privileged metadata is not restored automatically; changed hashes do not pass the old whitelist; restore once can be detected again.

### HS014 Findings and health dashboard

Priority P0. Dependencies: HS003, HS006, HS010, HS011, HS012, HS013.

Status: available for Linux agent targets. The Findings page displays per-file coverage and confidence level. The Server & agent page displays heartbeat and queue metrics. [Operational dashboard guide](TARGET-SANDBOX.md#findings-and-agent-health)

- Create onboarding, summary, agent, target, job, finding, quarantine, exclusion, and settings pages.
- Acceptance criteria: partial/skipped/error coverage is shown; admins enable protection after observation; CPU/RAM/backlog/disk/stale agents are visible; roles are enforced by the API; severity and confidence are displayed separately; time zones are consistent.

## Stage 5: Vulnerabilities and follow-up

### HS015 Project and runtime inventory

Priority P0. Dependencies: HS007, HS010.

Status: available on the Target page for PHP, npm, Python, and Go inventory. The agent stores declarative evidence, installed packages, and host CLI versions separately. [Inventory guide](TARGET-SANDBOX.md#dependency-and-runtime-inventory)

- Parse composer.lock, package-lock.json, exactly-versioned requirements, and installed metadata per the specification.
- Add trusted runtime adapters, freshness, incomplete inventory, and evidence provenance.
- Acceptance criteria: transitive dependencies are recorded when available; unsupported constraints/formats are not translated into guessed versions; project binaries and install hooks are not run; declarative versions are distinguished from observed runtime versions.

### HS016 Advisory ingest and offline packages

Priority P0. Dependencies: HS002, HS004.

Status: available for OSV Packagist, PyPI, npm, and Go. The central server supports automatic per-source updates, Ed25519 offline packages, and rollback from the **Advisories** page. [Update guide](DATABASE-API.md#advisory-data-updates)

- Evaluate source licenses/provenance; implement the first adapters, staging, normalization, aliases, checkpoints, retry/rate limiting, versioned promotion, and offline package verification.
- Acceptance criteria: changed/withdrawn advisories, partial feed failure, invalid signatures, corrupt/large payloads, and dataset rollback are tested; the last valid dataset remains available; data age and per-source failures are visible.

### HS017 Vulnerability matching

Priority P0. Dependencies: HS015, HS016.

Status: available for OSV Packagist, PyPI, npm, and Go. The central server re-matches inventory after a dataset change, merges aliases per package and target, and displays the runtime upstream support schedule. Vendored packages without backport evidence are marked as needing verification. [Matching guide](TARGET-SANDBOX.md#vulnerability-matching)

- Implement package/ecosystem/version matching, ecosystem-specific version range semantics, asset dedup, separate EOL, and re-matching after feed changes.
- Acceptance criteria: introduced/fixed boundaries, prereleases when relevant, package/advisory aliases, stale inventory, and vendor backport evidence are tested; unsupported is not treated as not vulnerable; without file changes, a new advisory still produces findings.

### HS018 Remediation guidance and tracking

Priority P0. Dependencies: HS014, HS017.

Status: available. The vulnerabilities page links advisory guidance, a plan per finding, risk acceptance with an expiry date, inventory verification evidence, and dashboard notifications. [Remediation guide](TARGET-SANDBOX.md#remediation-guidance-and-plans)

- Create structured guidance based on advisory/context, remediation plans, owners, deadlines, mitigations, accepted risk expiry, verification, and deduplicated notifications.
- Acceptance criteria: no versions/commands are guessed when context is insufficient; there is no automatic upgrade; mitigation/accepted risk does not change status to safe; an offline agent is not evidence of resolution; risk/deadline changes trigger relevant notifications.

## Stage 6: Licensing

### HS019 Verifier and issuer CLI

Priority P0. Dependencies: HS001, HS002.

Status: available. The central server provides fingerprint export and offline license checks, while the issuer build provides issue, renew, revoke, transfer, export, and history on a private registry. [Offline license operations](DATABASE-API.md#offline-license-issuance-and-verification)

- Implement canonical payloads, Ed25519, installation binding, trial/subscription/perpetual, quota, features, updates_until, and the issue/renew/revoke/transfer CLI.
- Acceptance criteria: changed payloads, wrong signatures, unknown key_id, different binding, invalid dates, and a trial beyond the limit are rejected; only the public key is in the customer build; test keys are not used in production.

### HS020 Activation and enforcement

Priority P0. Dependencies: HS005, HS014, HS019.

Status: available for offline and online activation, the license dashboard, revocation and validity period checks, and atomic registration quota. Agents verify signed assignments. Paid-package entitlement checks are available as a function for the HS021 installation flow. [Activation and quota](DATABASE-API.md#license-activation-and-agent-quota)

- Create a minimal separate activation service, one-time codes, offline activation, a license dashboard, status checks, reminders, and agent entitlement.
- Acceptance criteria: offline activation works without a mandatory callback; re-activating a code does not duplicate licenses; expiry/revocation blocks additional agents/paid updates but not local scans or restore; an outage does not revoke valid licenses; lowering quota does not delete agents.
- Test restart while expired, clock rollback, invalid data after having been active, cloning/binding mismatch, and transfer; document anti-tamper/offline limits per the specification.

### HS021 Rule updates and package entitlement

Priority P0. Dependencies: HS009, HS016, HS019, HS020.

Status: available for import, verification, and re-selection of signed packages. Rules are used by the worker and distributed to agents. Data uses dataset promotion, while software is prepared as a verified artifact for the installation and upgrade stage. [Update operations](DATABASE-API.md#signed-update-packages)

- Create signed software/rule/data manifests, keys separate from the license key, minimum engine version, entitlement checks, rollback, and retention of the last valid version.
- Acceptance criteria: corrupt/ineligible/incompatible packages do not replace the active version; an older package still entitled can be installed; key rotation is tested; no free-form rule executable is run from a package.

## Stage 7: Distribution and recovery

### HS022 Ubuntu installer and uninstall

Priority P0. Dependencies: HS007, HS014, HS020, HS021.

Status complete. The central and agent `.deb` packages provide accounts and systemd units, TLS and PKI setup, preflight, and remove/purge cycles. The admin prepares the database, applies migrations, and starts units after verification. [Installation guide](INSTALLATION.md) · [Ubuntu 26.04 validation](VALIDATION.md#ubuntu-installer-validation-hs022)

- Create central/agent .deb packages, systemd units, OS/disk/port preflight, service accounts, permissions, TLS bootstrap, and standalone/multi-server runbooks.
- Acceptance criteria: clean install and reinstall are idempotent on Ubuntu 26.04 amd64; existing data/PostgreSQL is not overwritten; no production default password/skip-TLS; uninstall preserves data; purge is explicit and tested.

### HS023 Backup and restore

Priority P0. Dependencies: HS012, HS013, HS019, HS022.

Status complete. Central and agent packages support age snapshots, checksum and coverage checks, daily timers, per-identity retention, and restore to new packages and database. [Backup and restore guide](BACKUP-RESTORE.md) · [Restore validation](VALIDATION.md#backup-and-restore-validation-hs023)

- Create database/config/key material and agent manifest and blob backups, encryption, checksums, post-setup schedules, successful snapshot retention, and restore runbooks.
- Acceptance criteria: restore on a clean host recovers metadata along with quarantined files and license access; a failed backup does not delete the last valid snapshot; partial agent backups are reported; key loss/rotation has a tested procedure.

### HS024 Upgrade and rollback

Priority P0. Dependencies: HS021, HS022, HS023.

Status complete. Package upgrade verifies the release and license entitlement, waits for active jobs, saves backups and journals, and checks the candidate before commit. The flow resumes interruptions, restores a package still compatible with the schema, and holds the central server for restore when the schema has already changed. [Upgrade guide](UPGRADE.md) · [Test results](VALIDATION.md#upgrade-and-rollback-validation-hs024)

- Implement preflight, backup, job draining, migration compatibility, health checks, central/agent protocol versions, and rollback/restore when the migration is incompatible.
- Acceptance criteria: failure injection before/after migration is tested; an interrupted upgrade can be recovered; pending jobs are not lost; incompatible agent versions are rejected with a reason without stopping local scans.

## Stage 8: Release validation

### HS025 Corpus and detection testing

Priority P0. Dependencies: HS009, HS012, HS013, HS017.

Status complete. The synthetic corpus separates tuning fixtures, baseline evaluation, and quarantine feasibility testing. Tests check results through the stream, agent file, and sandbox upload. [Corpus and how to re-run](../../tests/corpus/README.en.md) · [Test results](VALIDATION.md#detection-corpus-validation-hs025)

- Prepare a licensed corpus with sources/provenance, labels, clean and malicious fixtures, and tuning/evaluation separation. Malicious samples are handled in isolation and are not executed.
- Acceptance criteria: supported behavior fixtures are detected according to rules; the release clean corpus is not mistakenly quarantined by auto-quarantine rules; precision/recall, false positives, false negatives, and coverage are reported without generalizing beyond the dataset.

### HS026 Failure and security testing

Priority P0. Dependencies: HS018, HS020, HS024, HS025.

Status complete. The five HTTPS suites and ten Linux/Go suites pass with fixture databases, cgroups, and filesystems on Ubuntu 26.04 WSL and an Ubuntu 26.04.1 amd64 VM. [Runner and how to re-run](../../tests/security/README.en.md) · [Test results](VALIDATION.md#failure-and-security-validation-hs026)

- Run end-to-end RBAC, CSRF/session, mTLS/revocation, path/race/archive, quota/disk, event overflow, offline/reconnect, retry, masking, and key handling.
- Acceptance criteria: no isolation/access violations or lost actions go unreported in mandatory scenarios; critical failure findings are resolved; restore and quarantine do not damage other files.

### HS027 Benchmark and release gate

Priority P0. Dependencies: HS026.

Status complete. The Ubuntu 26.04.1 lab verified the five-agent scan, 100,000-file scan on one agent, cache, burst, connection recovery, and resource limits. Local quarantine P95 with an empty queue is recorded at 2.714 seconds for 41 B and 2.749 seconds for 1 MiB. [Benchmark and support limits](BENCHMARK.md)

- Measure a real Ubuntu 26.04 amd64 installation. Initial benchmark profile: central server 2 vCPU/4 GiB RAM, five test agents 2 vCPU/2 GiB RAM each; use an appropriate test license. These figures are a test profile, not a production minimum or customer quota.
- Initial dataset: 10,000 files per agent, a PHP/JS/Python/asset mix, recorded size distribution; additional scenarios of 100,000 files on one agent and a burst of 100 small-file uploads. Record storage, CPU, file sizes, cache hit ratio, and engine/rules versions.
- Report p50/p95/p99 upload-complete-to-quarantine, initial scan duration, throughput, CPU/RAM, backlog, and recovery time. Initial experimental target: p95 of at most 5 seconds for high-confidence signatures on files <=1 MiB, empty queue, recorded test profile; not an SLA for all scans.
- Acceptance criteria: resource limits are enforced; all P0 pass; the benchmark and support limits are published. If the experimental target is not met, fix or explicitly revise the target/defaults before release; do not turn results into unproven performance claims.

## Execution and demonstration order

Main order: HS001 through HS018, then HS019 through HS027. Define the license interface in HS002 so the enrollment/job service does not require a rewrite when HS020 is applied. HS019 can be worked on earlier after HS002, but it does not need to block local development that uses entitlement fixtures isolated from the production build.

| Milestone | Evidence that must be demonstrable |
| --- | --- |
| Foundation | MFA login, scoped targets, mTLS enrollment, heartbeat, and durable jobs |
| File protection | Upload/change detected, observation scan, quarantine, restore, whitelist |
| Vulnerabilities | New advisories trigger findings on old inventory; remediation plans and verification |
| Distribution | Online/offline activation, Ubuntu installation, upgrade, backup/restore |
| MVP Release | Corpus, failure tests, benchmark, runbooks, and documented coverage limits |

## After MVP

### HS028 Docker image archive inspection

Status complete for `docker image save` export TARs with `manifest.json`, including exports that use SHA-256 blobs. Private uploads and agent file inspection display the image identity and apply existing rules to layer contents. [Docker archive guide](TARGET-SANDBOX.md#docker-image-archives) · [Test results](VALIDATION.md#docker-image-archive-validation-hs028)

### HS029 OCI image archive inspection

Status complete. Private upload and the agent CLI recognize the OCI layout from `oci-layout` and `index.json`. Scanning runs on local blobs referenced by the manifest, supports cross-platform indexes, and checks size and digest before processing layer content. [OCI archive guide](TARGET-SANDBOX.md#oci-image-archives) · [Test results](VALIDATION.md#oci-image-archive-validation-hs029)

### HS030 Application packages and advisories for Docker and OCI archives

Status complete. Installed package inventory per Linux image from Composer, npm, and Python metadata. Private upload uses the Packagist and PyPI advisory datasets active at scan time and shows catalog status and relevant fix versions. [Image package and advisory guide](TARGET-SANDBOX.md#image-packages-and-advisories) · [Test results](VALIDATION.md#image-package-and-advisory-validation-hs030)

### HS031 npm advisory catalog

Status complete. The `osv-npm` source supports online updates, signed archive import, rollback, and SemVer range matching for npm packages on targets and image archives. [Advisory data update guide](DATABASE-API.md#advisory-data-updates) · [Test results](VALIDATION.md#npm-advisory-catalog-validation-hs031)

### HS032 Ubuntu 26.04 system packages in image archives

Status complete. dpkg inventory from the final Docker and OCI layer, image-specific Canonical OVAL updates, and USN reports with related CVEs and vendor fix versions. [Ubuntu system package guide](TARGET-SANDBOX.md#ubuntu-2604-system-packages) · [Test results](VALIDATION.md#ubuntu-image-system-package-validation-hs032)

### HS033 Baseline 1.1.0 detection rule expansion

Status complete. The baseline grew from 8 to 46 rules: backdoor, reverse shell, obfuscation, and clearly formatted secret-token heuristics. The `generic.encoded-literal` rule was narrowed so it does not flag legitimate Base64 assets. The corpus grew to 77 evaluation fixtures and 7 tuning fixtures. Real malware signatures are not included yet and are installed through update packages. [Test results](VALIDATION.md#baseline-110-detection-rule-validation-hs033)

### HS034 Hash signature catalog

Status: mechanism complete. The `HSSIG1` catalog format (250,000 entries, 24 MiB), the signed `signatures` package, central-server import and rollback, delivery to agents over mTLS, matching on upload and agent scanning, and controls on the **Updates** page are available and tested. Sources can be hashes of self-verified cases through the `catalog add`/`catalog build` registry or the free CC0-1.0 Aprensec feed through `catalog fetch`; commercial subscriptions can be added as separate registries. The repository does not bundle real hashes; operators populate registries outside the repository and sign the catalog. [Catalog guide](SIGNATURES.md#hash-catalog-signatures) · [Test results](VALIDATION.md#hash-signature-catalog-validation-hs034)

### HS035 Multi-line detection

Status complete. Pattern rules can use windows of 2–8 consecutive lines. Baseline `1.2.0` applies a three-line window to fifteen medium- or low-confidence rules and separates `assert` into a one-line rule. [Test results](VALIDATION.md#multi-line-detection-validation-hs035)

### HS036 Outbound notifications

Status complete. Admins configure HMAC-SHA256-signed HTTPS webhook channels and SMTP email with mandatory TLS on the **Notifications** page. Agent finding, quarantine, late agent, vulnerability, remediation plan, and license events are queued per channel with dedup and staggered retries. [Guide](NOTIFICATIONS.md) · [Test results](VALIDATION.md#outbound-notification-validation-hs036)

## Outside the MVP gate

Full AST/data-flow analysis (a bounded token/structural pass for PHP/JavaScript/TypeScript/Python is available in baseline 1.3.0), additional language parsers, all lockfile formats, general combined-filesystem analysis, image OS package advisories for other distributions, running-container scanning, full OS audit, active websites, multi-tenant SaaS, Linux distributions beyond Ubuntu 26.04/Debian 13, full real-time PR analysis, SSO, billing, and automatic remediation are follow-up backlog. Git repository integration stages 1-5 (encrypted credentials, URL validation, host allowlists, API, `/git` UI, repo editing/connection test, scan scheduler, isolated clone, current-tree scanning, up-to-100-commit history scanning, PR base-head diff analysis, GitHub status/comment reporting, lockfile inventory and advisory matching, central blob cache, stable findings/triage/remediation plans in `/perbaikan`, metrics/notifications, retention, webhook log/retry, and signed PR webhooks) are available in [GIT-INTEGRATION.md](GIT-INTEGRATION.md).

## Checklist before the first feature code

- [x] Define the supported toolchain/dependency versions and record their licenses in HS001.
- [x] Prepare an Ubuntu 26.04 amd64 test environment (WSL and an Ubuntu 26.04.1 KVM VM; used by HS022–HS032); do not claim Linux tests based only on Windows results.
- [x] Publish the first schema/API and migration in HS002.
- [x] Prepare license/rule fixtures for testing, separate from production keys.
- [x] Start HS001; there is no need to reopen recorded product decisions unless a real implementation conflict is found.
