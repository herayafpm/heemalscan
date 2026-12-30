# HeemalScan MVP Specification

> [Bahasa Indonesia](../MVP-SPEC.md) | **English**

Version 0.1, 27 November 2026. This document establishes product behavior for the first implementation. Product decisions come from discussions with the owner; technical defaults complement those decisions and must be evaluated in the benchmark.

## Product goals and boundaries

HeemalScan provides malware/backdoor, secret, and component vulnerability inspection for systems owned by the user. The product runs locally without having to send source code to the vendor's service. A central installation can serve multiple VPSs through agents.

The MVP covers Ubuntu Server 26.04 LTS amd64. One installation serves one organization. ARM64, other distributions, and multi-tenant services are deferred until they receive their own testing.

| Included in MVP | Later stage |
| --- | --- |
| Files/folders, uploads for inspection through the dashboard, and project directories | (Outside the MVP gate; Git repository integration stages 1-4 are available separately) |
| Signatures, hashes, pattern rules, secret detection, obfuscation indicators | Deep cross-function/file data flow analysis |
| Basic PHP, JS/TS, Python detection and cross-language rules | Additional language-specific semantic analysis |
| Dependency and runtime inventory for supported ecosystems | Comprehensive audit of OS packages, VPS configuration, services, and kernel |
| Autoscan, initial scan, reconciliation, schedule, cancellation | Process behavior monitoring and execution sandbox |
| Quarantine, restore, hash whitelist, audit | Automatic fixing of source code or packages |
| Automatic advisories, manual guidance, remediation tracking | Docker image/layer scanning, container runtime configuration, and live websites |
| License, installer, upgrade, backup/restore | Billing, payments, and reseller portal |

Agents are deployed on VPS from the MVP; the presence of an agent does not mean the entire host or container security has been audited. Allowed bind mount directories can be inspected as ordinary files, without claiming Docker coverage.

## Roles and user journeys

Administrators manage the installation, agents, targets, policies, quotas, users, licenses, and backups. Operators view and handle findings on assigned targets. Viewers only read. Restore, whitelist, and deletion require explicit capabilities; operators do not receive those permissions automatically. All restrictions are enforced in the API.

Onboarding flow: central installation, creating an admin account without a default password, MFA setup, license activation, agent enrollment, directory selection, initial scan in observation mode, results review, then enabling automatic quarantine by the admin.

MVP pages: health summary, servers/agents, targets, scan jobs, findings/evidence details, quarantine, exclusions, advisories, remediation plans, settings, license, and audit. The initial interface language is Indonesian; time is stored in UTC and displayed according to the user's timezone, default Asia/Jakarta.

Uploads through the dashboard are a separate inspection target: stored in a private staging area, not a public directory. Customer application uploads still follow the direct ingress flow in that application; the MVP does not insert an upload gateway.

## Component inventory coverage

The inventory stores package identity, ecosystem, exact version, evidence source, target, observation time, and completeness status. Manifest/lockfile information is separated from components verified as installed or running.

| Ecosystem | Initial input |
| --- | --- |
| PHP | composer.lock; installed Composer metadata if available; runtime version through a trusted adapter |
| JS/TS | package-lock.json and installed package metadata; Node.js version through a trusted adapter |
| Python | requirements with exact versions and dist-info metadata on the selected environment; interpreter version through a trusted adapter |

Transitive dependencies are recorded if available in the lockfile/metadata. Other lockfile formats, constraints without an exact version, local/private packages, and dependencies that cannot be identified are given an incomplete coverage status. Do not guess versions. Runtime adapters only run registered/allowed system executables, without running project scripts, lifecycle hooks, arbitrary shell, or random binaries found in the project.

## Scanning and coverage status

The initial scan builds a directory inventory. Monitoring uses filesystem events, handling creation, modification, and rename-in. Repeated events are coalesced. Write close is an initial signal; stability checks and identity/hash verification are still required, including for uploads written incrementally.

Periodic reconciliation catches changes when the agent is down or events are missed. Monitoring overflow triggers targeted reconciliation and an alert. Files changed during a scan are re-queued with the new version. Missing files are recorded as missing, not declared clean.

Job status: queued, running, completed, partial, failed, canceled. Each file/detector has status checked, skipped, unsupported, error, or changed_during_scan. Results without findings always include coverage, rules, and inspection limits.

Result caching uses content hash, engine version, rule set version, profile, and related detector versions. A change to any element invalidates related cached results. New advisories trigger inventory matching, not necessarily re-reading all files. Whitelist exclusions are still evaluated against the latest policy.

## Detection and action policy

Severity represents impact; confidence represents evidence strength. Obfuscation indicators, a single risky function name, or a weak pattern match are not sufficient for automatic quarantine. The rule set records detector type, evidence, confidence, action category, and its test results.

| Finding | Action after protection mode is enabled |
| --- | --- |
| High-confidence malware/backdoor in uploads | Automatic quarantine |
| Malware/backdoor with strong evidence in source code | Automatic quarantine and high-priority notification |
| Suspicious indications with insufficient evidence | Review |
| Code/dependency vulnerabilities or risky configuration | Report and remediation guidance |
| Secret | Report with masked value |
| System files | Report; manual handling |
| Scan timeout, unsupported format, size limit | Not fully inspected yet; retry for transient failures |
| Hash matches applicable whitelist | Recorded as allowed through an exclusion |

In observation mode, all automatic actions are reports. Policy is configured per directory with canonical paths, prohibition of ambiguously overlapping targets, and explicit exclusions. Cache and logs are not silently excluded. System files by default cannot be targets of automatic quarantine.

## Quarantine and exclusions

Quarantine is outside the web root, separate from scan targets, with opaque names and restricted access. Original data is not served as HTML or executed. Storing a file in a private location does not stop already running processes or already open handles.

Transfer ensures identity and hash match the scanned version. Store original location, hash, size, owner/group, mode, supported metadata, evidence, time, and rule version. For cross-filesystem moves, use copy/verify/persist/unlink with a recovery journal; do not report success before the source has been successfully deactivated. Races, hard links, or other paths that cannot be secured become visible partial/failed quarantines.

User actions: keep quarantined, restore once, restore and whitelist, or delete permanently. Restore once does not create an exclusion; the file can be quarantined again on the next scan. Restore checks paths, symlinks, and conflicts; existing files are not overwritten automatically. High-privilege metadata such as setuid/capability is not restored without special policy and audit.

Default whitelist: SHA-256 hash, specific target, reason, grantor, timestamp, and optional expiry. Applies to malware/backdoor actions against that content, not to closing CVE findings or a different secret. No global name/path whitelist is available in the MVP. Content changes make the exclusion no longer match. Exclusion revocation triggers re-evaluation.

## Advisories and follow-up

The central server downloads data from trusted source adapters: OSV and vendor/distribution advisories according to coverage. Each adapter must pass a license, attribution, offline use, and redistribution rights evaluation before being bundled for customers. Avoid assuming all public sources may be resold.

Updates use staging, structure/source validation, per-source checkpoints, and atomic promotion. Failure of one source does not remove valid data from other sources. Store origin, time, version, hash, advisory aliases, changes to affected ranges, and advisory withdrawals. Deduplicate by identity/alias without merging different packages.

After an update, match the inventory against new/changed advisories and mark outdated inventory for agent refresh. EOL status is separate from CVE. Vendor/distribution backports must be accounted for; upstream version alone is not enough to declare a distribution package vulnerable. When context is unknown, show uncertainty.

Remediation guidance contains official sources, installed version, available fixed version, exploitation prerequisites, migration/upgrade steps, testing, restart/redeploy, and rollback appropriate to the target. Commands are only generated when environment identity is clear enough; otherwise provide inspection steps. No automatic upgrade execution. If a patch/mitigation is not available yet, state so. The MVP does not depend on external AI services.

Follow-up status: needs review, remediation planned, temporary mitigation, risk accepted temporarily, awaiting verification, verified complete. Store owner, reason, deadline, action evidence, and risk acceptance validity period. Mitigation/accepted risk is not the same as safe. A vulnerability is complete only after an equivalent inspection shows the affected condition is gone. An unreachable target is not evidence of completion. For malware, record contained separately from a statement that the whole server is free of compromise.

MVP notifications are in the dashboard. Deduplicate on finding/asset/important change; remind deadlines and operational failures without repeating identical notifications. Email/webhook integration is a later extension, not an MVP dependency.

## Configurable defaults

Admins can change global configuration and per-agent/target overrides with validation, audit, versioning, and agent acknowledgement. License limits only change through a new license; customer admins cannot raise them through ordinary configuration.

| Setting | Default |
| --- | --- |
| Full directory scan | 1 per agent |
| File workers | Maximum 2 per agent |
| Worker CPU including child processes | 50% of one core, not 50% of the whole machine |
| Total worker memory including child processes | 512 MiB |
| File content inspection size | 100 MiB |
| Archive extraction per top-level file | 500 MiB total, 10,000 entries, depth 5 |
| Per-file inspection timeout | 60 seconds; partial results recorded |
| File stability delay | 2 seconds, followed by content version verification |
| Reconciliation | 24 hours with jitter |
| Advisory update | 1 hour with jitter and rate limit compliance |
| Stale advisory data warning | 24 hours since last success per source |
| Agent heartbeat | 60 seconds; stale after 5 minutes without contact |
| Quarantine quota | 5 GiB per agent |
| Offline result queue quota | 512 MiB per agent |
| Scan details | 90 days |
| Operational logs | 14 days |
| Audit | 365 days |
| Quota warning thresholds | 80% and 95% |
| Disk headroom | Larger of 1 GiB and 10% of the relevant filesystem capacity |
| Retry of transient failures | Maximum 5 attempts; backoff 5 seconds to 5 minutes with jitter |

Extraction limits are cumulative including nested archives. Path traversal entries, dangerous symlinks, and encrypted archives are not extracted insecurely. Stop at the limit with partial/unsupported status.

Quarantine files and open findings have no default automatic deletion. A full quota or insufficient headroom can cause quarantine to fail; the source is not considered secured. The UI and local logs show those incidents. A full offline queue must not silently discard results: the agent coalesces events into a reconciliation need, retains an unsent action journal, and flags degradation. If the journal cannot be persisted, destructive actions are not started.

Scan detail retention does not delete evidence still referenced by open findings or quarantine. Memory and CPU limits are applied to the worker group; the agent communication service is not killed without reporting it. A rescan exceeding resources remains visible as failed/partial.

## Product licensing

One license binds one central installation with the installation key identity, agent count, and feature entitlements. Trial: 30 days and 3 agents. Subscription and perpetual have agent limits issued by the vendor. Developer internal installations use an internal license issued by the vendor tool; there is no hidden bypass in customer builds.

The license contains license_id, customer_id, installation_public_key_hash, plan, max_agents, features, issued_at, valid_from, optional expires_at, updates_until, key_id, and signature. Trial and subscription must have expires_at. A perpetual license may have no expires_at, with a separate update/support period.

Ed25519 verifies a versioned payload with canonical encoding. The issuer private key exists only in a separate issuer environment; customers receive the public key and license file. Online transport remains encrypted. The license is not a place to store customer secrets.

Online activation exchanges a one-time code and proof of installation key ownership for a signed file. Offline activation uses request export and issuer result file import. The online check is done once a day when available; a connection outage alone does not deactivate a still-valid license.

The MVP provides an issuer CLI to issue, renew, revoke, and transfer licenses; a separate minimal activation service serves code exchange and status/revocation. It does not include payments. Issuer key backup, key_id rotation, and an issuance trail must be available before sales.

Status: unlicensed, active, expired, revoked, invalid. Expiry reminders: 30, 7, and 1 days. A new installation without a valid license cannot yet enroll agents. After a valid license expires or is revoked, local scanning on previously authorized targets/agents, quarantine, restore, and data access remain available; new agent enrollment and paid updates are restricted. Existing schedules continue to run. Quota reduction does not shut down old agents, but shows over-limit and blocks additions.

A perpetual license whose update period has ended retains the features already purchased. Update package entitlement is determined by entitlements and the package release date; reinstalling older packages that are still entitled must be possible.

The central server sends verifiable entitlement proof to agents for enrollment and update status. The agent uses the last valid status when disconnected. Corrupted/tampered license data does not raise rights and produces a warning; it does not delete quarantine data. All status changes are audited.

Offline licenses cannot guarantee instant revocation, prevention of cloning by root, or perfect clock manipulation detection. Record the maximum time ever seen and clock anomalies, but do not claim absolute protection. Official migration transfers identity/entitlements with an audit trail; IP changes do not invalidate the license.

## Installation and operations

Initial distribution is .deb packages for the central server and agent with systemd units. The central server contains the API, static dashboard, scheduler, central worker, and PostgreSQL connection. The agent provides a controller, isolated workers, and a quarantine helper with limited capabilities. Docker Compose can be added after the native installer is stable.

The installer checks OS/architecture, disk, ports, permissions, and dependencies; it does not take over existing PostgreSQL or application data. TLS can use operator certificates or an internal CA. There is no production skip-verification mode. The admin bootstrap UI is only available through a local one-time token with expiry.

Application upgrades are performed by the admin after preflight, signed artifact verification, backup, job drain, migration, and health check. Failures use compatible rollback or database restore in maintenance; binary-only rollback is not considered sufficient after an incompatible migration. Uninstall keeps data by default; purge requires explicit action.

Backup covers the database, configuration, required keys/identity, metadata, and quarantine contents on each agent. A central backup alone does not restore agent quarantine files. Backups are encrypted, the destination is chosen by the admin, and they are verified through restore. Default schedule once a destination is configured: daily, 7 successful snapshots; keep old snapshots if a new backup fails. No claim of active backup before the destination passes the test.

## Release criteria

All P0 acceptance criteria in the backlog must pass. Real testing on Ubuntu 26.04 amd64 is mandatory, including clean install, upgrade, restore, connection failures, limited resources, and offline licenses. No throughput or detection accuracy claims before the corpus and benchmark are recorded.

The test dataset must separate tuning from evaluation, contain clean projects as well as synthetic/malicious samples handled in isolation. Auto-quarantine rules require positive and negative evidence, with no false quarantine on the designated release clean corpus; this does not guarantee zero false positives in the real world.

## Technical references

- [Ubuntu 26.04 release notes](https://documentation.ubuntu.com/release-notes/26.04/).
- [Go Ed25519](https://pkg.go.dev/crypto/ed25519) for signing and verification.
- [OSV query API](https://github.com/google/osv.dev/blob/master/docs/api/post-v1-query.md) for package identity and versions.
- [Debian security FAQ](https://www.debian.org/security/faq.en.html) for context on backporting security fixes.
- [Tree-sitter parsers](https://tree-sitter.github.io/tree-sitter/using-parsers/index.html) for parser integration in the next analysis stage.
