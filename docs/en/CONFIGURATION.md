# HeemalScan Configuration and Audit

> [Bahasa Indonesia](../CONFIGURATION.md) | **English**

Open `/pengaturan` on the HTTPS dashboard after signing in as administrator. The page displays effective values and inherited values. Choose the global, agent, or target scope. Agent and target scopes use the UUID of a registered asset. Select a setting to save an override or return to the inherited value.

## Scope and revisions

The application order from lowest priority is built-in defaults, global, agent, then target. A target without an agent inherits from global. The server uses the [default example](../../config/defaults.example.json) as the built-in baseline. Changes through the dashboard are stored as PostgreSQL revisions.

The editable settings include CPU and memory budgets, scan size and limits, path exclusions, quota, heartbeat, advisory updates, retention, and backup schedule design. Each has its own scope and limits. Security settings and license claims are not subject to admin overrides. Exclusion paths use clean relative paths. The temporary backup destination uses an absolute local directory.

Each save replaces the override map for that scope. Click **Use inherited value** to remove the override on a single setting. A change identical to the stored override preserves the revision. Changes that make the effective combination invalid are rejected, including a global combination with an already-stored agent override.

The approval version covers the built-in configuration and revisions at all levels that apply to that scope. If there has been a change since the page was opened, saving gets a 409 conflict. Reload the settings and review the new values before trying again.

## Backup and audit

The backup destination is filled with an absolute local directory; the schedule and retention can be saved together. The destination status remains awaiting verification until successful snapshot evidence is recorded from the package backup helper. After an admin runs `heemalscan-server-admin backup setup` on the host, snapshot evidence is recorded on the central server and `backup.enabled` can be enabled through **Settings**. The helper reads the destination, interval, retention, and enabled status from the central configuration; the age encryption recipient still comes from the private `backup.env`. The timer uses the interval applied at `backup setup`; run `backup setup` again after changing the interval. Operator documentation is in the [Backup and restore guide](BACKUP-RESTORE.md).

## Runtime application status

Each setting catalog includes `runtime` with value `applied`, `partial`, or `pending`. The dashboard displays this status on setting options and details.

- `applied`: the value is used by the runtime, namely the dashboard time zone, CPU/memory/disk/timeout/archive limits, stability and reconciliation, path exclusions, quarantine mode and quota, inactive agent threshold, advisory schedule, audit cleanup based on `storage.audit_retention_days`, clean scan detail, terminal Git repository scan history, and Git webhook delivery IDs based on `storage.scan_detail_retention_days` (observations that carry findings are retained as evidence), terminal notification delivery history based on `storage.operational_log_retention_days` (`pending` queues are retained), upload staging quota warnings based on `storage.quota_warning_percentages`, agent heartbeat interval from heartbeat ack, agent offline queue quota from `agent.offline_spool_quota_mib` via heartbeat ack (data already exceeding the new limit is retained until space decreases), job retries `agent.retry_initial_seconds`, `agent.retry_max_seconds`, and `agent.retry_max_attempts`, backup settings `backup.destination`, `backup.enabled`, `backup.interval_hours_after_setup`, and `backup.retain_successful_snapshots` through the package backup helper and destination verification, as well as concurrency `scan.full_scan_concurrency_per_agent` and `scan.file_worker_concurrency_per_agent`. Full concurrency allows multiple scan leases to run simultaneously per agent; file worker concurrency limits simultaneous worker invocations across active scans, while file traversal within a single target remains sequential. Retention cleanup runs periodically every hour. Retry backoff follows the effective value at failure or lease expiration, while the attempt limit is copied to a new job when created.
- `partial`: no catalog setting currently has this status.
- `pending`: no catalog setting currently has this status.

The `ui.timezone` value applies on the next dashboard page load; pages already open follow the time zone at load time.

Each configuration change records the admin ID, time, scope, revision number, correlation ID, and a safe-to-view diff of effective values. Backup destinations as well as exclusion paths are marked as masked. Revisions and audit are stored in one transaction. Audit pages and API provide read access to configuration records.

## API

| Method and route | Result |
| --- | --- |
| GET /api/v1/configuration/schema | Setting catalog, limits, scope, and values set by the product |
| GET /api/v1/configuration/{scope} | Revisions, version, overrides, inherited values, and effective values |
| PUT /api/v1/configuration/{scope} | Replace overrides with a body containing expected_version and overrides |
| GET /api/v1/audit-events | Configuration change history with pagination |

Include the `id` parameter for agent or target scope. Use `overrides: {}` to return the entire scope to inheritance. PUT requires an admin session, the same HTTPS origin, and the `X-CSRF-Token` header. See [OpenAPI](../../api/openapi.json) for type details.

Run `npm run db:migrate` before starting the server with PostgreSQL. The PostgreSQL tests via `bash scripts/test-auth.sh` also run configuration and audit scenarios.
