# Job Queue and Agent Synchronization

> [Bahasa Indonesia](../JOB-QUEUE.md) | **English**

The central queue stores jobs in PostgreSQL. The agent stores active leases, unacknowledged results, and local schedules in `queue.sqlite` in the agent identity directory. The `/pekerjaan` page shows central jobs as well as local schedule results that the central server has accepted according to per-target permissions.

Apply migration `0005_job_queue.sql` with `npm run db:migrate` before running the central server with PostgreSQL. Use the [enrollment guide](AGENT-ENROLLMENT.md) to run the agent listener and enroll Linux agents.

## Central jobs

The dashboard can queue quick or full profiles for active targets assigned to an agent. Admins have global scope. Operators require scan permission on the target. History reads follow read permission. Use [target registration](TARGET-SANDBOX.md#register-and-approve) to enable directories and provide worker options for `run` and `sync`.

`POST /api/v1/scans` and `POST /api/v1/jobs/{id}/cancel` require a session, CSRF, and `Idempotency-Key`. Repeat an uncertain operation with the same key for 24 hours. The same key with a different request yields 409. The central server stores the mutation and replay response in one transaction.

The agent pulls one job at a time from its scope. A lease is valid for 90 seconds and can be extended through progress up to a 24-hour job deadline. An expired lease is closed and can be reclaimed with a new attempt number. Temporary retries start with a 5-second delay and back off up to 5 minutes, with a maximum of five attempts at this stage.

A cancellation is recorded as a request while the job is still queued or running. The central server confirms jobs that have not been claimed during reconciliation. For active jobs, the agent receives the request when sending progress. The central server accepts the cancellation confirmation from the agent or closes the lease after its validity period ends. Valid and already-completed results are still recorded according to the reported status.

```sh
heemalscan-agent sync --state-dir "$STATE_DIR" \
  --worker-bin "$WORKER_BIN" --worker-cgroup "$WORKER_POOL" \
  --worker-uid "$WORKER_UID" --worker-gid "$WORKER_GID"
heemalscan-agent run --state-dir "$STATE_DIR" \
  --worker-bin "$WORKER_BIN" --worker-cgroup "$WORKER_POOL" \
  --worker-uid "$WORKER_UID" --worker-gid "$WORKER_GID"
```

`sync` runs one queue cycle. `run` checks for jobs roughly every five seconds, starts autoscan, and keeps sending heartbeats while a scan is in progress. The agent periodically updates the active scan lease and records the file count in terminal results. An agent without worker options reports `scanner_unavailable`.

## Local schedule and offline results

Use an active target assigned to the agent and approved on the same host. Setting up a schedule verifies the target with the central server. The worker can process schedules when the central server is reachable or when the running agent still has a verified policy within its validity period. If a policy is not yet available, the slot keeps waiting for synchronization.

Each schedule execution gets up to 60 seconds and stores partial coverage if it reaches that limit. Use a manual scan from the dashboard for jobs that require a longer lease.

```sh
heemalscan-agent schedule --state-dir /var/lib/heemalscan/agent \
  --target UUID-TARGET --profile quick --every-minutes 60
```

Use `--every-minutes 0` to remove the schedule on the same target and profile combination. Run one process per identity directory. If multiple intervals are missed, the agent records the latest due slot so a restart does not trigger a pileup. Slots and results are stored in the same transaction.

Each result uses a SQLite ID and sequence. The central server acknowledges the ID after the PostgreSQL transaction commits. An identical resend receives the same confirmation. The central server rejects reuse of an ID or sequence with a different payload and can accept events that arrive out of order. Expired lease results are confirmed as stale and do not change the active attempt.

The agent deletes only validly acknowledged events and keeps the rest for retry. If SQLite space reaches the initial 512 MiB limit, the cycle reports a write failure without discarding old results. Move or restore `queue.sqlite` together with the agent identity so sequences and pending results remain available.

Linux and PostgreSQL tests can be run with `bash scripts/test-auth.sh '^TestAgentIdentityOverHTTPSWithPostgres$'`. The HTTP contract is available in [OpenAPI](../../api/openapi.json).
