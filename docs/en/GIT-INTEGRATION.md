# Git repository and commit history integration design

> [Bahasa Indonesia](../GIT-INTEGRATION.md) | **English**

Status: **stages 1-5 and follow-up operations implemented**. Migrations `0022_git_repositories.sql` through `0033_additional_ecosystems.sql`; AES-256-GCM encrypted credentials, HTTPS/SSH URL validation, host allowlists, credential/repository/allowlist APIs, scan queue, isolated clone, current-tree/history up to 100 commits/PR diff scans including deleted files, lockfile inventory and OSV advisory matching (Packagist, PyPI, npm, Go, NuGet, crates.io, Maven, RubyGems, SwiftURL, Pub, Hex, Ubuntu), shared central blob cache, stable Git findings/triage/remediation plans, notifications, retention, repository editing/connection test/scheduler, SSH known_hosts, GitHub/GitLab/Bitbucket/generic webhooks with replay/log/retry, multi-provider PR reporting (GitHub/GitLab/Bitbucket Cloud/Bitbucket Server self-hosted) with inline comments and cross-scan deduplication, per-repository operator grants, occurrence history, inline comments only on diff hunk lines, anchored Bitbucket Server inline comments, GitHub Checks API annotations, stale inline comment cleanup, blob cache metrics in the summary, and PR report failure notifications are available; automated upgrade guidance for vulnerability findings is included in summary comments, inline comments, and check-run annotations; when the vulnerable lockfile line is present in the PR hunk, the GitHub inline comment includes an applicable suggested-change block.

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
- Writing to the remote beyond GitHub commit status and PR summary comments for repositories using token credentials; force-push and automatic code changes remain out of scope.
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
| Cache mixing different commits | Local and central content-addressed caches use Git blob OID + extension + rules hash + signature version/count + build version; findings store commit SHA, path, and blob SHA-256 as extra evidence. Central cache batches are bounded and entries expire after 30 days. |

## Data model and API

Tables available:

- `git_credentials`: credential metadata (`kind`, `username`, `last4`, `fingerprint`, rotation/revocation state) and AES-256-GCM ciphertext; the nonce is stored with the ciphertext.
- `git_repositories`: `agent_id`, `name`, `url`, `normalized_url`, `credential_id`, `default_branch`, disabled state, PR webhook state (`webhook_enabled`, encrypted webhook key), auto-scan interval (`scan_interval_minutes`), history limit (`history_commit_limit`), retention override (`scan_retention_days`), audit.
- `git_agent_allowed_hosts`: per-agent local/private host allowlist.
- `git_agent_known_hosts`: per-agent SSH `known_hosts` lines delivered in the mTLS lease (falls back to `HEEMALSCAN_GIT_KNOWN_HOSTS` when empty).
- `git_webhook_deliveries`: per-repository webhook delivery IDs for replay protection plus `event`, `ref`, `outcome`, and `scan_id` for delivery history/retry; pruned by retention.
- `git_repository_scans`: scan queue and status (`queued`/`running`/`completed`/`partial`/`failed`/`canceled`), lease token hash, `ref`, PR metadata (`base_ref`, `base_sha`, `head_sha`, `pull_request_number`), `include_history`, `resolved_commit`, `coverage`, `files_processed`, `findings_count`, start/finish timestamps.
- `git_scan_findings`: per-scan findings with `commit_sha`, `path`, `blob_sha256`, `rule_id`, `rule_version`, `category`, `severity`, `confidence`, `line`, and `ordinal` for timeline order.
- `git_repository_findings` and `git_finding_occurrences`: stable deduplicated Git findings (fingerprint `sha256("gitfinding|repo|path|rule|category")`) with triage status `new`/`reviewed`/`ignored`, JSON details (advisory/package/version/fixed version), and occurrences per scan/commit/path.
- `git_remediation_plans`: remediation status/owner/reason/deadline/risk acceptance/verification per Git finding.
- `git_scan_components`, `git_scan_vulnerabilities`: per-scan lockfile inventory and matching against active advisories (`affected`/`unknown`) with aliases, summary, severity, confidence, and fixed version.
- `git_pr_reports` and `git_pr_inline_comments`: GitHub/GitLab/Bitbucket/Bitbucket Server PR status/comment reporting queue (attempts, last error, comment ID) plus inline comment IDs deduplicated per repository+finding across scans.
- `git_repository_grants`: per-repository operator grants (`read`/`triage`), managed by admins through `/api/v1/git/repositories/{id}/grants`.
- `git_repositories.pr_provider`: `auto`/`github`/`gitlab`/`bitbucket_cloud`/`bitbucket_server` selecting the PR API provider.
- `notifications.git_finding_id` and `git_remediation_plans.verification_requested_at`: Git remediation notifications and automatic verification marker (verified when a complete scan no longer finds the finding; reopened when it reappears).
- Shared central `git_blob_cache` and agent SQLite `git_blob_cache`: blob inspection results keyed by Git OID + extension + rules hash + signature version/count + build version; the agent consults its local cache and uses batched central lookup/store.

Stage 1 endpoints now available (session auth, CSRF for mutations, admin for all Git operations; each mutation action is limited to 20 requests per 5 minutes per IP):

- `POST/GET /api/v1/git/credentials`, `POST /api/v1/git/credentials/{id}/rotate`, `POST /api/v1/git/credentials/{id}/revoke` — secrets are never returned.
- `POST/GET /api/v1/git/repositories`, `GET/PUT /api/v1/git/repositories/{id}`, `POST /api/v1/git/repositories/{id}/disable`, `POST /api/v1/git/repositories/{id}/test` (connection-test scan).
- `GET/PUT /api/v1/git/agents/{agentId}/allowlist` — per-agent local/private host allowlist.

Stages 2-4 endpoints added:

- `POST /api/v1/git/repositories/{id}/scans` (optional `ref` as branch, tag, or commit SHA; optional `include_history` to scan up to 100 commits), `GET /api/v1/git/repositories/{id}/scans?limit=&offset=&status=&include_history=`, `GET .../scans/{scanId}?limit=&offset=&severity=&category=&commit_sha=`.
- `POST .../scans/{scanId}/cancel` cancels a `queued`/`running` scan; `POST .../scans/{scanId}/retry` queues a new scan for a terminal scan with the same ref and mode.
- Agent mTLS: `POST /agent/v1/git/scans/claim` (lease + repository metadata + decrypted credential + known_hosts + PR/diff metadata), `POST /agent/v1/git/scans/{id}/result` (status, commit, coverage, stats, findings, inventory components), plus `POST /agent/v1/git/blobs/lookup` and `POST /agent/v1/git/blobs/store` for the central blob cache.
- `GET /api/v1/git/summary` - scan counts by status, total findings, and failed/partial scans in the last 24 hours.
- `GET/PUT /api/v1/git/agents/{agentId}/known-hosts` - per-agent SSH known_hosts delivered in the lease; when empty the agent uses `HEEMALSCAN_GIT_KNOWN_HOSTS`.
- `POST/DELETE /api/v1/git/repositories/{id}/webhook` - enable/rotate or disable the webhook; the secret is returned only once.
- `POST /api/v1/git/webhooks/{id}` - GitHub (`X-Hub-Signature-256`/`X-HeemalScan-Signature` + `X-GitHub-Delivery`), GitLab (`X-Gitlab-Token` + `X-Gitlab-Event-UUID`), Bitbucket (`X-Hub-Signature` + `X-Request-UUID`), or generic (`X-HeemalScan-Signature` + `X-HeemalScan-Delivery`, optional `X-HeemalScan-Timestamp` validated within ±5 minutes; PR token credentials also post GitHub/GitLab/Bitbucket status and comments, with GitHub inline comments). A repeated delivery ID returns `replay: true`; active scans for the same ref coalesce (`duplicate: true`). PR/MR/pullrequest webhooks store the PR number, base ref/SHA, and head SHA; PR scans analyze the base-head diff.
- `GET /api/v1/git/repositories/{id}/webhooks?limit=` and `POST /api/v1/git/repositories/{id}/webhooks/{deliveryId}/retry` - delivery history and scan re-queue.
- `GET /api/v1/git/findings?limit=&offset=&status=&severity=&repository_id=` (including `owners`; operators only see granted repositories), `GET /api/v1/git/findings/{id}/occurrences?limit=&offset=`, `POST /api/v1/git/findings/{id}/status`, and `PUT /api/v1/git/findings/{id}/plan` - Git finding triage, occurrences, and remediation plans.
- `GET/PUT /api/v1/git/repositories/{id}/grants` - list and update operator grants; both require admin.
- `GET /api/v1/git/repositories/{id}/pr-reports?limit=` and `POST .../pr-reports/{scanId}/retry` - PR report log and manual retry; `GET /api/v1/git/notifications` and `POST /api/v1/git/notifications/{id}/read` - Git plan notifications.

The **Git Repositories** page (`/git`) has a full repository edit form, connection-test button, webhook log/retry, current-tree/commit-history option, branch/tag/commit ref input, scan status filter and pagination, cancel/retry, severity filtering, per-commit finding timeline, PR/diff details, lockfile component/vulnerability details, summary metrics, webhook management, and per-agent SSH known_hosts editing with bilingual text and no CDN. The **Findings** page (`/temuan`) shows Git repository findings with triage, occurrence history, and links to remediation plans; **Remediation** (`/perbaikan`) lists and edits Git finding remediation plans for admins.

## Clone and scan flow

1. An admin creates a scan through `POST /api/v1/git/repositories/{id}/scans`; the server re-checks the host allowlist and inserts a queue row.
2. The agent claims a lease through `/agent/v1/git/scans/claim` (mTLS) containing the URL, ref, and decrypted credential. The lease uses a random token hashed in the database, a 10-minute deadline, and a 15-minute lease.
3. The agent clones into a private temporary directory under `TMPDIR` (agent state) with a clean environment, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`, `GIT_LFS_SKIP_SMUDGE=1`, `core.hooksPath=/dev/null`, `protocol.file.allow=never`, `protocol.ext.allow=never`, `submodule.recurse=false`, `core.symlinks=false`, and LFS filters disabled. Tokens use a temporary `0700` `GIT_ASKPASS` script; SSH keys are temporary `0600` files with `known_hosts` from the lease (or env `HEEMALSCAN_GIT_KNOWN_HOSTS`); both credential directories are removed after clone. It uses `--depth=1` for the current tree and `--depth=101` for history; a commit SHA ref is fetched with `git fetch --depth` and checked out detached.
4. The agent resolves `HEAD` to a commit SHA and changes clone tree permissions to `0755` directories/`0644` files so the worker reads through the root file descriptor without executing code. For a PR, the agent fetches the base commit (`git fetch --depth=1 origin <baseSHA>`) and only scans paths changed by `git diff --name-only -z --diff-filter=ACMR base head`. For the current tree, regular files are scanned via `targetwatch.Walk` (excluding `.git`) and `workerbox.InspectFile` with the agent rules and signature catalog. For history, `git rev-list --reverse --max-count=101 HEAD` is capped at 100 commits; each tree is read with `git ls-tree -r -l -z`, regular blobs are extracted with `git cat-file blob` into a temporary directory, results are looked up in the central cache (batched `lookup`) then the agent SQLite cache keyed by blob OID+extension+rules+signatures+build version, new results are uploaded to the central cache (batched `store`), and findings are reported for every commit containing that blob. The agent also collects lockfile inventory (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `Pipfile.lock`, `poetry.lock`, `pdm.lock`, `uv.lock`, `go.mod`, `requirements.txt`, `composer.lock`, etc.) from the checkout tree and reports its components; the central blob cache is used for current-tree, history, and PR diff scans. Symlinks (`120000`) and submodules (`160000`) are skipped without execution; limits of 20,000 entries, 5,000 unique blobs, 5,000 findings, the worker file-size limit, and a 10-minute timeout yield visible `partial`/`failed` status.
5. Results (status, coverage, file count, findings with commit/path/blob SHA-256/rule/severity/line, inventory components) are sent to `/agent/v1/git/scans/{id}/result`; the server verifies token/attempt, matches lockfile components against active advisory datasets, and stores stable findings/occurrences, components, scan vulnerabilities, and timeline order atomically. For PR scans of GitHub repositories with token credentials, the server queues a report and a background worker creates a commit status (`heemalscan/git-scan`) and PR summary comment (comment updated on retry). Repository code is never executed and the temporary directory is removed after the scan.

## Implementation stages

1. **Stage 1 — secure foundation (complete)**: migration `0022_git_repositories.sql`, credential encryption, URL/allowlist validation, credential/repository API without clone, `/git` UI, audit, unit tests, and PostgreSQL integration tests.
2. **Stage 2 - isolated clone and current-tree scan (complete)**: the agent claims leases over mTLS, clones with `--depth=1 --single-branch --no-tags --recurse-submodules=no` and hardened Git config, disables symlinks/LFS filters, uses temporary `GIT_ASKPASS` for tokens or a temporary SSH key with `StrictHostKeyChecking=yes` and `known_hosts` from the lease/env, then scans regular files through the worker pipeline (20,000-file, 5,000-finding, 10-minute limits) and reports findings. Local HTTPS and SSH tests use in-process Git servers and a synthetic malicious repository (hooks, `file://` submodule, escaping symlink, `.git`), plus commit-ref cloning and full packaged-VM validation.
3. **Stage 3 - commit history (complete)**: commit iteration up to 100 commits, unique blobs with a persistent content-addressed cache in agent SQLite, per-commit findings with timeline `ordinal`, entry/size/blob/finding limits, partial status, and per-commit timeline UI.
4. **Stage 4 - operations (complete)**: credential rotation (stage 1), terminal scan history and webhook delivery retention following `storage.scan_detail_retention_days` with per-repository override, summary metrics at `GET /api/v1/git/summary`, stable Git finding notifications (event `finding.detected`) and failed/partial scan notifications (event `git`), scan/finding cancel/retry/pagination/filtering, per-agent SSH known_hosts via UI, GitHub/GitLab/Bitbucket/generic HMAC/token webhooks with replay protection, and operator documentation.
5. **Stage 5 - advanced integration (complete)**: repository editing and connection test, periodic scan scheduler, webhook delivery log/retry, stable Git findings and remediation plans in `/perbaikan`, PR base-head diff analysis with GitHub/GitLab/Bitbucket status/comments, GitHub inline comments, PR report log/retry, Git plan notifications + automatic verification/reopen, broader lockfile inventory with active advisory matching, Git finding filters/pagination, shared central blob cache across agents for current-tree and history scans, per-repo/self-hosted PR providers, GitLab/Bitbucket inline comments + cross-scan deduplication, PR failure notifications, operator grants, and occurrence history.

## Acceptance criteria before the feature is considered complete

- Unit tests: credential encryption/rotation, no secrets in API/log/audit, URL and allowlist validation, rejection of `file://`/`ext::`/symlinks/submodules.
- VM integration tests: HTTPS and SSH clones from a local Git server, scanning a selected commit and multi-commit history, identical blobs scanned only once, size/commit limits producing visible partial status.
- Security tests: a malicious repository with hooks, `file://` submodules, symlinks escaping the root, traversal filenames, and a large history does not execute code or escape the sandbox.
- Stage 1-4 validation is recorded in [VALIDATION.md](VALIDATION.md); stage 5 local integration tests cover edit repo/test connection, scheduled scans, webhook delivery log/retry, Git finding triage/plan, PR metadata/diff parsing, GitHub status/comment reporting against a local HTTP fixture, advisory matching for Git components, central blob cache lookup/store, and backup-restore checks for Git rows. Live provider checks use signed webhook requests; GitHub PR check/comment delivery is exercised against a mock API in tests, not a live GitHub account. Local tests cover HTTPS/SSH clones from in-process Git servers, commit SHA cloning, a synthetic malicious repository, history/tree parser limits, blob cache, scan queue/leases, known_hosts leases, HMAC/token webhook dedup/replay, agent mTLS endpoints, retention, and `finding`/`git` notifications. The full worker history test (`TestGitHistoryScanWithWorker`) runs in the Linux security suite with a worker/cgroup, and the Git scenario is exercised on a full package VM with `HEEMALSCAN_TEST_GIT=1`.

## Stage 6 - deeper PR and additional advisories

- PR diff scans use `git diff --name-only -z --no-renames --diff-filter=ACMR` for added/modified files and `--diff-filter=D` for deleted files; deleted blobs are read from the base commit and inspected through the worker.
- Dependency lockfile vulnerabilities receive inline PR comments at lockfile line 1.
- New OSV advisory sources: `osv-nuget`, `osv-crates`, `osv-maven`, `osv-rubygems`; lockfile/manifest parsers for `Cargo.lock`, `packages.lock.json`, `pom.xml`, `gradle.lockfile`, `Gemfile.lock`; NuGet, Maven, and RubyGems version comparators; SQL functions `inventory_package_key`/`advisory_lookup_keys` updated in migrations `0031_advisory_ecosystems.sql` and `0032_rubygems_advisories.sql`.
- PR inline comments now fetch the provider diff (GitHub, GitLab changes, Bitbucket Cloud, Bitbucket Server) and only attempt lines present in a hunk; deleted-file findings use the old side (`LEFT`/`old_line`/`from`). Bitbucket Server uses `anchor` and `version` when creating and updating comments.
- The detector adds bounded identifier data-flow analysis (request/CLI input assignments and aliases reaching dangerous sinks across lines, with string-literal/inline-comment stripping and numeric cast/sanitizer handling) in rule baseline `1.3.0`; a lightweight structural parser for PHP/JavaScript/TypeScript/Python tracks local functions, parameters/returns, destructuring, and chained assignments. This is not yet a full AST parser for all languages.

## Stage 7 - PR operations, additional ecosystems, and real-world validation

- Additional OSV advisory sources: `osv-swifturl`, `osv-pub`, `osv-hex`; parsers for `Package.resolved` (SwiftURL, normalized URL), `pubspec.lock` (Pub), `mix.lock` (Hex); SemVer comparators; migration `0033_additional_ecosystems.sql`.
- GitHub PR reports create/update a Checks API check run with finding annotations on new-side hunk lines (best effort) alongside the commit status, storing `check_run_id` in `git_pr_reports`.
- Stale inline comments on the same PR are tracked via `pull_request_number` in the `git_pr_inline_comments` key; after a `completed`/`complete` scan, comments for findings no longer present are deleted from the provider (GitHub/GitLab/Bitbucket Cloud/Bitbucket Server) and their rows removed.
- `GET /api/v1/git/summary` reports `cache_entries`, `cache_bytes`, and `cache_stale_entries` for central blob cache retention observability (the 30-day prune remains active).
- Scale tests: 1,000-finding pagination and 60 concurrent scan leases on PostgreSQL, 500 blob cache entries, and a 100-commit history worker test (Linux security suite).

## Stage 8 - upgrade guidance and structural parser

- PR reports include automated upgrade guidance for lockfile vulnerability findings in summary comments, inline comments, and GitHub check-run annotation messages, tailored per ecosystem (npm, PyPI, Packagist, Go, NuGet, crates.io, Maven, RubyGems, SwiftURL, Pub, Hex). This is command/version guidance, not an automatic file patch.
- Stale inline comment cleanup is tested for all four providers (GitHub, GitLab, Bitbucket Cloud, Bitbucket Server), including removal of database rows.
- The lightweight structural parser for PHP/JavaScript/TypeScript analyzes local functions (parameter-to-sink, parameter-to-return), destructuring, chained assignments, literals/comments, and sanitizers; Python keeps line-oriented data-flow analysis.

## Stage 9 - suggested change, structural Python, and additional lockfiles

- GitHub vulnerability inline comments use a `suggestion` block with the fixed lockfile line when the vulnerable package line is present in the new diff hunk; otherwise they keep upgrade guidance. GitLab/Bitbucket keep text guidance.
- The Python structural parser handles `def`/parameters/return, indented blocks, destructuring, literals/comments, and `int/float/bool/str` sanitizers; `subprocess.*` sinks are only flagged with `shell=True`.
- Inventory adds `gradle/libs.versions.toml` (Gradle version catalog) and Yarn Berry support (`__metadata`, workspace `-use.local` skipped).
- Robustness/fuzz-seed tests for the flow lexer/parser were added so odd inputs do not panic.
