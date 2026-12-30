# Git repository and commit history integration design

> [Bahasa Indonesia](../GIT-INTEGRATION.md) | **English**

Status: **stages 1-4 implemented**. Migrations `0022_git_repositories.sql`, `0023_git_scans.sql`, and `0024_git_operations.sql`; AES-256-GCM encrypted credentials (subkey derived from `HEEMALSCAN_AUTH_KEY`), HTTPS/SSH URL validation, per-agent host allowlists, credential/repository/allowlist APIs, scan queue, isolated agent clone, current-tree and up-to-100-commit history scanning through the worker pipeline, per-commit findings, summary metrics, `git` failure notifications, scan history retention, HMAC-signed PR webhooks, audit, and the `/git` page are available.

![Git Repositories page in the dashboard](../images/git.png)

## Goals

- Connect HTTPS or SSH Git repositories with optional authentication (token/SSH deploy key) and store credentials encrypted.
- Select a branch, tag, or commit and scan the file tree at that commit.
- Scan commit history incrementally to find malware/backdoors, secrets, and dependency manifests that were committed and later removed.
- Keep clone and Git object handling isolated: repository code is never executed, cannot read other credentials, and cannot escape its working directory.
- Record audit-able coverage, commit SHA, path, blob SHA-256, and partial status.

## Non-goals for the first stage

- Automatic remediation, force-push, or writing to the remote repository.
- Running builds, hooks, submodules, Git LFS, or project scripts.
- Full real-time pull request analysis or automatic PR comments; incoming webhooks only enqueue signed scans for the pushed/PR ref.
- Claiming unlimited full-history scanning; history depth is bounded and partial coverage is always visible.

## Threat model and controls

| Threat | Required control |
| --- | --- |
| Malicious URL/SSRF to cloud metadata or internal network | Allow only `https://` and `ssh://`; reject `file://`, local paths, `ext::`, and URLs with embedded credentials. Block loopback/link-local/metadata addresses by default; private hosts only through an explicit admin allowlist per agent. Re-check DNS resolution before clone (rebinding mitigation). |
| Credential leak through API, logs, audit, or URL | Store tokens/private keys encrypted with AES-256-GCM in the central server using a subkey derived with HMAC-SHA256 from `HEEMALSCAN_AUTH_KEY` (domain `heemalscan/git-credentials/v1`); plaintext exists only during the operation. The API returns only metadata (`kind`, `username`, `last4`, `fingerprint`). Audit and logs never contain `Authorization` headers, URLs with credentials, or key material. |
| Code execution from a repository | Clone and object reads run in a separate agent/helper without executing hooks, LFS filters, submodules, or builds. `core.hooksPath=/dev/null`, `protocol.file.allow=never`, `submodule.recurse=false`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`. |
| Filesystem escape (symlinks, traversal, odd names) | Clone into a private `0700` temporary directory owned by the agent account under its `TMPDIR`/state directory; no `setuid`; the worker reads files through the root file descriptor and relative paths without following symlinks outside the root. Symlinks and submodules are skipped; Git objects are read through `git cat-file`/`git ls-tree` with relative path validation. |
| Agent Git credential reused for another repository | One clone process per job with temporary configuration and a temporary `0600` `GIT_ASKPASS`/SSH key removed after the job. SSH uses pinned `known_hosts` or configured host-key verification; `StrictHostKeyChecking=yes`. No credential in the global agent environment. |
| Huge repository or unbounded history | Clone (size, depth, commit count), blob size (same as file inspection limits), total bytes per job, timeout, and low priority limits. Jobs can be canceled; partial coverage is recorded, never reported as clean. |
| Ref/commit race while scanning | Resolve the ref to a commit SHA at the start, pin that SHA, and store it in results. If objects disappear or the SHA changes, the job fails with a clear status. |
| Cache mixing different commits | Content-addressed cache uses blob SHA-256 + engine/rule versions; findings store commit SHA, path, and blob OID as extra evidence. |

## Data model and API

Tables available:

- `git_credentials`: credential metadata (`kind`, `username`, `last4`, `fingerprint`, rotation/revocation state) and AES-256-GCM ciphertext; the nonce is stored with the ciphertext.
- `git_repositories`: `agent_id`, `name`, `url`, `normalized_url`, `credential_id`, `default_branch`, disabled state, PR webhook state (`webhook_enabled`, encrypted webhook key), audit.
- `git_agent_allowed_hosts`: per-agent local/private host allowlist.
- `git_repository_scans`: scan queue and status (`queued`/`running`/`completed`/`partial`/`failed`/`canceled`), lease token hash, `ref`, `include_history`, `resolved_commit`, `coverage`, `files_processed`, `findings_count`, start/finish timestamps.
- `git_scan_findings`: per-scan findings with `commit_sha`, `path`, `blob_sha256`, `rule_id`, `rule_version`, `category`, `severity`, `confidence`, `line`, and `ordinal` for timeline order.

Stage 1 endpoints now available (session auth, CSRF for mutations, admin for all Git operations; each mutation action is limited to 20 requests per 5 minutes per IP):

- `POST/GET /api/v1/git/credentials`, `POST /api/v1/git/credentials/{id}/rotate`, `POST /api/v1/git/credentials/{id}/revoke` — secrets are never returned.
- `POST/GET /api/v1/git/repositories`, `GET /api/v1/git/repositories/{id}`, `POST /api/v1/git/repositories/{id}/disable`.
- `GET/PUT /api/v1/git/agents/{agentId}/allowlist` — per-agent local/private host allowlist.

Stages 2-4 endpoints added:

- `POST /api/v1/git/repositories/{id}/scans` (optional `ref` as branch, tag, or commit SHA; optional `include_history` to scan up to 100 commits) and `GET /api/v1/git/repositories/{id}/scans`, `GET .../scans/{scanId}`.
- Agent mTLS: `POST /agent/v1/git/scans/claim` (claim lease + repository metadata + decrypted credential) and `POST /agent/v1/git/scans/{id}/result` (status, commit, coverage, stats, findings).
- `GET /api/v1/git/summary` - scan counts by status, total findings, and failed/partial scans in the last 24 hours.
- `POST/DELETE /api/v1/git/repositories/{id}/webhook` - enable/rotate or disable the PR webhook; the HMAC secret is returned only once.
- `POST /api/v1/git/webhooks/{id}` - receive GitHub `push` or `pull_request` events (or a `{"ref":"..."}` payload) with header `X-HeemalScan-Signature` or `X-Hub-Signature-256` containing `sha256=<HMAC-SHA256(body, secret)>`; active scans for the same ref are coalesced.

The **Git Repositories** page (`/git`) now has a current-tree/commit-history option, branch/tag/commit ref input, latest scan status, per-commit finding timeline, summary metrics, and PR webhook management with bilingual text and no CDN.

## Clone and scan flow

1. An admin creates a scan through `POST /api/v1/git/repositories/{id}/scans`; the server re-checks the host allowlist and inserts a queue row.
2. The agent claims a lease through `/agent/v1/git/scans/claim` (mTLS) containing the URL, ref, and decrypted credential. The lease uses a random token hashed in the database, a 10-minute deadline, and a 15-minute lease.
3. The agent clones into a private temporary directory under `TMPDIR` (agent state) with a clean environment, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`, `GIT_LFS_SKIP_SMUDGE=1`, `core.hooksPath=/dev/null`, `protocol.file.allow=never`, `protocol.ext.allow=never`, `submodule.recurse=false`, `core.symlinks=false`, and LFS filters disabled. Tokens use a temporary `0700` `GIT_ASKPASS` script; SSH keys are temporary `0600` files with configured `known_hosts`; both credential directories are removed after clone. It uses `--depth=1` for the current tree and `--depth=101` for history; a commit SHA ref is fetched with `git fetch --depth` and checked out detached.
4. The agent resolves `HEAD` to a commit SHA and changes clone tree permissions to `0755` directories/`0644` files so the worker reads through the root file descriptor without executing code. For the current tree, regular files are scanned via `targetwatch.Walk` (excluding `.git`) and `workerbox.InspectFile` with the agent rules and signature catalog. For history, `git rev-list --reverse --max-count=101 HEAD` is capped at 100 commits; each tree is read with `git ls-tree -r -l -z`, regular blobs are extracted with `git cat-file blob` into a temporary directory, inspected once per blob SHA+extension pair (content-addressed cache), and findings are reported for every commit containing that blob. Symlinks (`120000`) and submodules (`160000`) are skipped without execution; limits of 20,000 entries, 5,000 unique blobs, 5,000 findings, the worker file-size limit, and a 10-minute timeout yield visible `partial`/`failed` status.
5. Results (status, coverage, file count, findings with commit/path/blob SHA-256/rule/severity/line) are sent to `/agent/v1/git/scans/{id}/result`; the server verifies token/attempt and stores findings atomically together with timeline order. Repository code is never executed and the temporary directory is removed after the scan.

## Implementation stages

1. **Stage 1 — secure foundation (complete)**: migration `0022_git_repositories.sql`, credential encryption, URL/allowlist validation, credential/repository API without clone, `/git` UI, audit, unit tests, and PostgreSQL integration tests.
2. **Stage 2 - isolated clone and current-tree scan (complete)**: the agent claims leases over mTLS, clones with `--depth=1 --single-branch --no-tags --recurse-submodules=no` and hardened Git config, disables symlinks/LFS filters, uses temporary `GIT_ASKPASS` for tokens or a temporary SSH key with `StrictHostKeyChecking=yes` and `known_hosts` from `HEEMALSCAN_GIT_KNOWN_HOSTS`, then scans regular files through the worker pipeline (20,000-file, 5,000-finding, 10-minute limits) and reports findings. Local HTTPS and SSH tests use in-process Git servers and a synthetic malicious repository (hooks, `file://` submodule, escaping symlink, `.git`), plus commit-ref cloning; full packaged-VM validation has not been run for this scenario.
3. **Stage 3 - commit history (complete)**: commit iteration up to 100 commits, unique blobs with a content-addressed SHA-256+extension cache, per-commit findings with timeline `ordinal`, entry/size/blob/finding limits, partial status, and per-commit timeline UI.
4. **Stage 4 - operations (complete)**: credential rotation (stage 1), terminal scan history retention following `storage.scan_detail_retention_days`, summary metrics at `GET /api/v1/git/summary`, notifications on the `git` event for failed/partial scans, HMAC-signed incoming PR webhooks with active-scan deduplication, and operator documentation. Full real-time PR analysis remains a non-goal.

## Acceptance criteria before the feature is considered complete

- Unit tests: credential encryption/rotation, no secrets in API/log/audit, URL and allowlist validation, rejection of `file://`/`ext::`/symlinks/submodules.
- VM integration tests: HTTPS and SSH clones from a local Git server, scanning a selected commit and multi-commit history, identical blobs scanned only once, size/commit limits producing visible partial status.
- Security tests: a malicious repository with hooks, `file://` submodules, symlinks escaping the root, traversal filenames, and a large history does not execute code or escape the sandbox.
- Stage 1-4 validation is recorded in [VALIDATION.md](VALIDATION.md). Local tests cover HTTPS/SSH clones from in-process Git servers, commit SHA cloning, a synthetic malicious repository, history/tree parser limits, scan queue/leases, HMAC webhook/dedup, agent mTLS endpoints, retention, and `git` notifications. The full worker history test (`TestGitHistoryScanWithWorker`) runs in the Linux security suite with a worker/cgroup; full packaged-VM validation for these Git scenarios has not yet been run.
