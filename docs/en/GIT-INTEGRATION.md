# Git repository and commit history integration design

> [Bahasa Indonesia](../GIT-INTEGRATION.md) | **English**

Status: **design (RFC), not implemented**. The current build has no Git endpoints, migrations, UI, or feature claims. This document defines the security boundaries and implementation stages before code is written, as required by the follow-up backlog.

## Goals

- Connect HTTPS or SSH Git repositories with optional authentication (token/SSH deploy key) and store credentials encrypted.
- Select a branch, tag, or commit and scan the file tree at that commit.
- Scan commit history incrementally to find malware/backdoors, secrets, and dependency manifests that were committed and later removed.
- Keep clone and Git object handling isolated: repository code is never executed, cannot read other credentials, and cannot escape its working directory.
- Record audit-able coverage, commit SHA, path, blob SHA-256, and partial status.

## Non-goals for the first stage

- Automatic remediation, force-push, or writing to the remote repository.
- Running builds, hooks, submodules, Git LFS, or project scripts.
- Real-time pull request scanning through webhooks; this can be a later stage.
- Claiming unlimited full-history scanning; history depth is bounded and partial coverage is always visible.

## Threat model and controls

| Threat | Required control |
| --- | --- |
| Malicious URL/SSRF to cloud metadata or internal network | Allow only `https://` and `ssh://`; reject `file://`, local paths, `ext::`, and URLs with embedded credentials. Block loopback/link-local/metadata addresses by default; private hosts only through an explicit admin allowlist per agent. Re-check DNS resolution before clone (rebinding mitigation). |
| Credential leak through API, logs, audit, or URL | Store tokens/private keys encrypted with AES-256-GCM in the central server using a master key `/etc/heemalscan-server/git-credentials.key` (0600, `root:heemalscan-server`). The API returns only metadata (`kind`, `username`, `last4`, `fingerprint`). Audit and logs never contain `Authorization` headers, URLs with credentials, or key material. |
| Code execution from a repository | Clone and object reads run in a separate agent/helper without executing hooks, LFS filters, submodules, or builds. `core.hooksPath=/dev/null`, `protocol.file.allow=never`, `submodule.recurse=false`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`. |
| Filesystem escape (symlinks, traversal, odd names) | Clone into a private `0700` directory owned by a dedicated `heemalscan-git` user under a root-owned parent; no `setuid`; files are read as regular files without following symlinks outside the root. Submodules and symlinks are not checked out; Git objects are read through `git cat-file`/`git ls-tree` with relative path validation. |
| Agent Git credential reused for another repository | One clone process per job with temporary configuration and a temporary `0600` `GIT_ASKPASS`/SSH key removed after the job. SSH uses pinned `known_hosts` or configured host-key verification; `StrictHostKeyChecking=yes`. No credential in the global agent environment. |
| Huge repository or unbounded history | Clone (size, depth, commit count), blob size (same as file inspection limits), total bytes per job, timeout, and low priority limits. Jobs can be canceled; partial coverage is recorded, never reported as clean. |
| Ref/commit race while scanning | Resolve the ref to a commit SHA at the start, pin that SHA, and store it in results. If objects disappear or the SHA changes, the job fails with a clear status. |
| Cache mixing different commits | Content-addressed cache uses blob SHA-256 + engine/rule versions; findings store commit SHA, path, and blob OID as extra evidence. |

## Data model and API

Proposed tables (next migration, not created yet):

- `git_credentials`: `id`, `name`, `kind` (`token`/`ssh_key`), `username`, `secret_ciphertext`, `secret_nonce`, `key_id`, `created_by`, `created_at`, `rotated_at`, `revoked_at`.
- `git_repositories`: `id`, `agent_id`, `name`, `url`, `normalized_url`, `credential_id`, `default_branch`, `allowed_host`, `created_by`, `created_at`, `updated_at`, `disabled_at`.
- `git_repository_scans`: `id`, `repository_id`, `job_id`, `requested_ref`, `resolved_commit`, `from_commit`, `status`, `coverage`, `started_at`, `finished_at`.
- `git_commit_findings` (or an extension to `finding_occurrences`): `scan_id`, `commit_sha`, `path`, `blob_oid`, `blob_sha256`, `finding_id`, `occurred_at`.

Planned initial endpoints (session auth + CSRF; admin capability for mutations; operators may trigger scans when permitted):

- `POST/GET/DELETE /api/v1/git/credentials` and `POST /api/v1/git/credentials/{id}/rotate` — secrets are never returned.
- `POST/GET/PATCH/DELETE /api/v1/git/repositories`, `POST /api/v1/git/repositories/{id}/test` — test connectivity without a full clone.
- `POST /api/v1/git/repositories/{id}/scans` with `ref`, `depth`, `include_history`, and `GET /api/v1/git/repositories/{id}/scans/{scan_id}` for status/coverage.
- `GET /api/v1/git/repositories/{id}/commits/{sha}/findings` for the finding timeline.

The UI adds a **Git Repositories** page with connection status, latest commit, coverage, scan trigger, and findings per commit. All text is bilingual and uses no CDN.

## Clone and scan flow

1. The central server validates the URL, agent host allowlist, and credential ownership; the job is delivered to the agent over the existing mTLS channel.
2. The agent runs the clone helper as `heemalscan-git` in a temporary `mktemp -d` directory with a sanitized environment, writes credentials to a temporary `0600` file, and deletes it immediately after `git fetch`.
3. The agent resolves the ref to a SHA, verifies objects, then:
   - **current tree**: hands the blob list to the existing worker pipeline (without checkout) or to a read-only `clone` directory containing only regular files;
   - **history**: `git rev-list --topo-order --reverse --max-count N`, then reads each unique blob with `git cat-file --batch` into a temporary spool; identical blobs are scanned once and results are mapped to every `(commit, path)`.
4. Findings, redacted evidence, coverage, and statistics are written to the agent queue and sent to the central server using the existing idempotent protocol.
5. Clone directories and temporary credentials are removed in a `finally` block; cleanup failures are recorded as operational warnings.

## Implementation stages

1. **Stage 1 — secure foundation**: credential migration + master-key encryption, URL/allowlist validation, credential/repository API without clone, audit, and security unit tests.
2. **Stage 2 — isolated clone**: agent clone helper with resource limits and object reads; current-tree scan through the worker pipeline; VM tests against local HTTPS/SSH Git servers and a synthetic malicious repository.
3. **Stage 3 — commit history**: commit/unique-blob iteration, depth limits, content-addressed cache, per-commit findings, partial status, and timeline UI.
4. **Stage 4 — operations**: credential rotation, scan history retention, clone failure metrics/notifications, optional PR webhook support, and operator documentation.

## Acceptance criteria before the feature is considered complete

- Unit tests: credential encryption/rotation, no secrets in API/log/audit, URL and allowlist validation, rejection of `file://`/`ext::`/symlinks/submodules.
- VM integration tests: HTTPS and SSH clones from a local Git server, scanning a selected commit and multi-commit history, identical blobs scanned only once, size/commit limits producing visible partial status.
- Security tests: a malicious repository with hooks, `file://` submodules, symlinks escaping the root, traversal filenames, and a large history does not execute code or escape the sandbox.
- Validation recorded in [VALIDATION.md](VALIDATION.md) and [Bahasa Indonesia](../VALIDATION.md) before the feature is advertised in the README or a release.
