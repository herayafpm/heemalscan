# HeemalScan Technical Architecture

> [Bahasa Indonesia](../ARCHITECTURE.md) | **English**

The MVP architecture uses a modular Go backend, a separate worker process, PostgreSQL, and a TypeScript/React/Vite dashboard. Linux agents contact the central server through outbound connections. Product behavior follows the [MVP specification](MVP-SPEC.md).

## Components and deployment

| Component | Responsibility | Access boundary |
| --- | --- | --- |
| Central API | Login, RBAC, configuration, results, licensing, audit | Does not read the agent filesystem directly |
| Scheduler | Schedules, queue, lease, retry, inventory reconciliation | Does not run a target shell |
| Central worker | Advisory ingest, inventory matching, dashboard upload scanning | Isolated process with resource limits |
| Agent controller | Watcher, persistent queue, communication, policy cache | Target allowlist; does not load free-form rule executables |
| Agent worker | Content, archive, metadata inspection | Restricted input, no network access by default |
| Quarantine helper | Moves/restores validated files | Narrow operations via local IPC; does not run a shell |
| PostgreSQL | Central data source and durable queue | Not exposed to the internet by default |
| License issuer | Signing, renewal, transfer, revocation | Separate vendor environment; private key does not enter customer builds |

Standalone runs the central components and the agent on a single host. Centralized mode separates the agent to another VPS. Source code is still scanned on the target host; synchronized evidence is only the minimum data allowed by policy.

The dashboard is built into static assets and served by the API; Node.js is only needed at the frontend build stage. The engine is a Go library used by the central worker and agent, but it still runs in a process separate from the API/controller. Native parser integrations can add build dependencies; artifacts must be tested on the target Ubuntu, not assumed to always be pure static binaries.

## Repository structure

The repository layout at the current MVP stage:

```text
cmd/
  server/          Central API, scheduler, and dashboard host
  worker/          Central worker executable
  agent/           Linux agent controller and worker modes
  quarantine/      Restricted quarantine helper
  advisory/        Advisory dataset tooling
  backup/          Backup and restore helper
  upgrade/         Upgrade and rollback helper
  license-issuer/  Publisher-side license CLI
  license-service/ Online license activation service
  update-package/  Signed update package tooling
internal/          Domain packages (auth, agents, targets, jobs, detect, filepipe, uploads, ...)
web/               React and TypeScript dashboard
migrations/        PostgreSQL migrations
packaging/         Ubuntu packages and systemd units
tests/             Integration, security, packaging, corpus, and benchmark suites
docs/              Documentation (Indonesian in docs/, English in docs/en/)
api/               OpenAPI contract
config/            Default configuration baseline
scripts/           Build, migration, API type, and test helpers
```

## Central data model

Use opaque IDs, foreign keys, UTC timestamps, and schema versions. Structured evidence payloads may use JSONB; identity, status, and relation columns remain explicit. Passwords, tokens, and credentials are not stored as plaintext.

| Entity | Important contents |
| --- | --- |
| installations | ID, installation public key, configuration, version |
| users, roles, target_grants | Identity, password hash, encrypted MFA, capability, target scope |
| agents, agent_certificates | Agent identity, fingerprint, capabilities, version, heartbeat, revocation |
| targets, policies, exclusions | Canonical root, type, observation/protection mode, action rules, version |
| jobs, job_attempts | Trigger, target, lease, deadline, retry, status, error, coverage |
| file_observations | Relative path, identity, hash, size, time, scan/rule version |
| findings, finding_occurrences | Stable fingerprint, category, severity, confidence, redacted evidence, location |
| quarantine_items, quarantine_actions | Hash, origin metadata, agent object ID, status, operation journal, actor |
| whitelist_entries | Hash, target, scope, reason, expiry, creator, revocation |
| component_snapshots, components | Ecosystem, package, version, evidence source, direct/transitive, completeness |
| advisory_sources, advisory_revisions | Source, alias, affected/fixed, checksum, checkpoint, freshness |
| vulnerability_matches | Component, advisory revision, evidence, applicability, status |
| remediation_plans | Finding, owner, reason, deadline, mitigation, risk acceptance expiry, verification |
| rule_sets, rule_versions | Digest, signature, provenance, compatibility, promotion status |
| licenses, license_events | Signed payload, status, entitlement, changes |
| audit_events, notifications | Actor, action, object, result, correlation ID; notification dedup |

Stable findings have many occurrences. Deleting job details after retention must not delete occurrences/evidence still needed by open findings or quarantine. Dedup must not merge findings across different targets.

## Agent local storage

Use SQLite via a Go driver evaluated during implementation for the queue, action journal, policy cache, and synchronization checkpoint. Use transactions for job status and actions. Quarantine files are stored separately in a private location; blobs are not put into the central database by default.

Planned target directories: /var/lib/heemalscan for state, /etc/heemalscan for configuration, and /var/log/heemalscan or journald for managed logs. The quarantine root must be outside the target and can be created per filesystem to minimize cross-filesystem moves. The actual paths are chosen by the installer and stored in validated configuration.

## Initial API contract

The [OpenAPI](../../api/openapi.json) contract documents request/response schemas, enums, pagination, errors, and authorization. Central status and health check serve the local dashboard. HTTPS and PostgreSQL configuration enables [authentication](AUTHENTICATION.md) and reading targets according to permissions. The [migration and API contract guide](DATABASE-API.md) explains how to check the client types and database schema.

| Endpoint | Important contract |
| --- | --- |
| POST /api/v1/auth/login | Rate limit; temporary result before MFA, session cookie after completion |
| POST /api/v1/auth/mfa/verify | Verifies the login challenge and single-use recovery code |
| POST /api/v1/agent-enrollment-tokens | Admin; single-use token, expiry, installation and usage limits |
| POST /api/v1/agent-enrollments | Verified TLS, token and CSR; private key stays on the agent |
| POST /agent/v1/heartbeat | mTLS; version, health, capacity, policy version, sequence |
| POST /agent/v1/jobs/claim | mTLS; lease only for the agent owning the target |
| POST /agent/v1/jobs/{id}/progress | mTLS; lease token and attempt |
| POST /agent/v1/events:batch | mTLS; unique event ID, sequence, durable acknowledgement |
| GET /agent/v1/policy | mTLS; policy version and verifiable entitlements |
| POST /agent/v1/certificates/renew | Proof of possession; only identities not yet revoked |
| POST /api/v1/targets | Admin; root/capability validated by the agent before activation |
| POST /api/v1/scans | Scoped operator; target ID, profile, idempotency key |
| POST /api/v1/uploads | Scoped role; streaming, size limit, private staging |
| POST /api/v1/jobs/{id}/cancel | Cancellation request, not a claim of immediate completion |
| GET /api/v1/findings | Filter, pagination, target scope, coverage status |
| POST /api/v1/quarantine/{id}/actions | Special capability; restore/delete/restore_with_whitelist, reason, object version |
| POST /api/v1/whitelist | Special capability; SHA-256, target, reason, expiry |
| POST /api/v1/remediation-plans | Owner, deadline, manual action, evidence |
| POST /api/v1/licenses/import | Admin; signature/binding validation before promotion |
| POST /api/v1/licenses/activate | Admin; online activation without exposing the code in logs |
| POST /api/v1/update-packages/import | Admin; signed offline package and entitlement validation |

Important mutations use Idempotency-Key and version guard. Retrying the same request returns the same result; the same key with different content is rejected. The central server stores the result before acknowledgement. The agent deletes local events only after durable acknowledgement; retries and duplicate deliveries do not duplicate findings or quarantine.

## Jobs and offline operation

The initial queue uses PostgreSQL with transactional claim and lease; Redis is not yet needed. Workers heartbeat the lease. An expired lease makes a job eligible for reconciliation/retry with a new attempt. File operations use stable action IDs so retries do not restore or delete twice. Upload scans are prioritized among worker slots without starving routine work forever.

Agents have a local queue for filesystem events and the latest policy schedule. When the central server is disconnected, scanning and quarantine run locally as long as the journal can be persisted. Restore/delete requiring central instructions wait for a connection. The agent does not execute central commands that expired after reconnect without re-evaluation.

Burst/overflow coalesces events into directory markers that need reconciliation; do not assume all paths remain monitored. When the spool quota is full, use journal space reserved within that quota for incidents and critical operations. If that space is also exhausted, mark degraded, stop actions that cannot be recorded, and perform reconciliation after recovery.

## Security boundaries

The UI uses HttpOnly, Secure cookies, SameSite policy, CSRF protection for mutations, session expiry, and session revocation. Passwords are hashed with an adaptive password algorithm evaluated at the foundation stage; TOTP MFA and recovery codes are part of the MVP. The API enforces RBAC and target scope on the server, not just hiding buttons.

Agents use mTLS with the installation CA and a unique identity. A separate agent listener serves enrollment and agent-related endpoints. Enrollment verifies the central server certificate before sending the token. Rotation preserves the agent identity and replaces the local key. The backend checks fingerprint, expiry, and revocation on every mTLS request. Re-enrollment uses an admin token and a new identity. See the [enrollment guide](AGENT-ENROLLMENT.md) for configuration and recovery.

Controller, worker, and helper are separated by UID/group and authenticated IPC. Read access to targets is granted through groups/ACLs chosen by the admin. Root is not needed for the entire agent process. If the helper requires high privilege, its interface only accepts operations on registered targets with evidence/version guard; the helper must not trust arbitrary paths from the worker.

File handling uses paths relative to the opened root and race-safe file identity checks. Reject escaping the root, cross-boundary symlinks, devices, and special files. Archive extraction is performed in restricted staging. Noexec on the filesystem alone is not a sufficient boundary against interpreters; the worker does not execute target files and is restricted through sandbox/service hardening.

Rule updates are validated data, not Go plugins or shell scripts that are downloaded. Rules/software signing keys are separated from license keys. Packages carry version, digest, key_id, minimum compatibility, and provenance. Operational rollback uses a version that was previously valid and recorded; new packages from unauthorized sources are rejected.

Advisory ingest uses a source allowlist and size/time limits; URLs in advisories are references, not instructions to be fetched or executed freely. Installer/update does not execute commands from advisory content.

Default evidence contains relative paths, hashes, rule/advisory IDs, and a minimal redacted snippet. Content preview is escaped. Downloading quarantine files requires separate permission, attachment, audit, and is not open to viewers. Full secrets must not enter logs, notifications, or telemetry. Telemetry to the vendor is disabled by default.

## Licensing and trust boundaries

The issuer signs a canonical payload; the customer API verifies signature, install binding, validity period, features, and quota. Authorization must not rely solely on flags in the frontend. Agent entitlements are proven by the issuer license and a central assignment bound to the installation; the central server must not change max_agents/features without the issuer signature.

Issuer tools and the activation service are separate from customer installations. Private keys are retrieved from the issuer's secret storage and are not printed, committed, or included in the installer. The public key allowlist supports key_id/rotation with a verified trust update chain.

An offline agent can continue previously authorized work. Certificate revocation is a restriction of central access, not an ability to guarantee stopping processes on an offline host. Offline licenses/root-controlled hosts do not guarantee absolute anti-cloning. Commercial protection must not delete data or prevent quarantine restore.

## Operations and observability

The Health API separates liveness and readiness. Readiness checks the database and queue capability; advisory source and agent health are displayed separately so an outage of one source does not bring down the dashboard. Metrics: backlog, scan/quarantine latency, CPU/RAM, detector errors, coverage, quarantine failures, advisory/inventory freshness, disk, and age of the oldest event.

Audit is append-only from application access with separate database permissions; database admins can still modify storage, so the MVP does not claim audit is tamper-proof. Logs always carry correlation/job/action IDs and masking. Policy changes include actor, safe old/new values, time, and agent acknowledgement.

Backup requires database snapshot consistency and a quarantine manifest. Agents store blobs according to the manifest; checksums are verified on restore. Identity/CA keys and license metadata have restore procedures and rotation if the backup is exposed. Initial RPO target: 24 hours after daily backup is active; this target needs to be tested, not a service guarantee. RTO is set from benchmark restore results.

## Decisions evaluated during implementation

Selection of the SQLite driver, watcher library, grammar parser, password hashing, and advisory adapters is recorded in the decision log after checking maintenance, license, Ubuntu compatibility, and testing. It does not require product scope changes as long as contracts/security remain satisfied. Commercial pricing, branding, email/webhook channels, ARM64, and SLA can be decided after the MVP is running.
