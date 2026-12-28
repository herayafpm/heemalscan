package server

import (
	"context"
	"database/sql"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentclient"
	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/config"
	"github.com/herayafpm/heemalscan/internal/jobs"
	"github.com/jackc/pgx/v5/pgxpool"
)

func exerciseJobs(t *testing.T, ctx context.Context, db *pgxpool.Pool, drop *atomic.Bool, work string, state agentclient.State,
	admin, viewer, agentA, agentB apiFixture, session auth.Session, targetA, targetB string) {
	t.Helper()
	makeJob := func(target, profile, key string, status int) apiResult {
		return admin.callKey("POST", "/api/v1/scans", map[string]string{"target_id": target, "profile": profile}, session.CSRFToken, key, status)
	}
	read := func(id string) agentlink.Job {
		page := valueOf[agentlink.JobPage](t, admin.call("GET", "/api/v1/jobs", nil, "", 200))
		for _, item := range page.Items {
			if item.ID == id {
				return item
			}
		}
		t.Fatalf("job %s missing from history", id)
		return agentlink.Job{}
	}
	claim := func(client apiFixture, status int) apiResult {
		return client.call("POST", "/agent/v1/jobs/claim", agentlink.Claim{AvailableSlots: 1}, "", status)
	}
	result := func(lease agentlink.Lease, id string, seq int64) agentlink.Event {
		return agentlink.Event{ID: id, Sequence: seq, Kind: "job_result", OccurredAt: time.Now().UTC(),
			TargetID: lease.TargetID, Payload: agentlink.Outcome{JobID: lease.JobID, Attempt: lease.Attempt,
				Token: lease.Token, Status: "failed", ErrorCode: "scanner_unavailable"}}
	}
	send := func(client apiFixture, status int, events ...agentlink.Event) apiResult {
		return client.call("POST", "/agent/v1/events:batch", agentlink.EventBatch{SchemaVersion: 1, Events: events}, "", status)
	}
	admin.call("GET", "/health/ready", nil, "", 200)
	first := valueOf[agentlink.Job](t, makeJob(targetA, "quick", "job-fixture-0000001", 202))
	duplicate := valueOf[agentlink.Job](t, makeJob(targetA, "quick", "job-fixture-0000001", 202))
	if first.ID != duplicate.ID || first.Status != "queued" {
		t.Fatal("manual scan replay created a new job")
	}
	makeJob(targetA, "full", "job-fixture-0000001", 409)
	view := valueOf[agentlink.JobPage](t, viewer.call("GET", "/api/v1/jobs", nil, "", 200))
	if len(view.Items) != 0 {
		t.Fatal("viewer saw work outside assigned target scope")
	}
	claim(agentB, 204)
	lease := valueOf[agentlink.Lease](t, claim(agentA, 200))
	if lease.JobID != first.ID || lease.Attempt != 1 {
		t.Fatal("wrong job or attempt claimed")
	}
	claim(agentA, 204)
	progress := agentlink.Progress{Attempt: lease.Attempt, Token: lease.Token, Status: "running"}
	path := "/agent/v1/jobs/" + first.ID + "/progress"
	agentB.call("POST", path, progress, "", 404)
	canceled := valueOf[agentlink.Job](t, admin.callKey("POST", "/api/v1/jobs/"+first.ID+"/cancel", nil, session.CSRFToken, "cancel-fixture-0001", 202))
	if !canceled.CancelRequested || canceled.Status != "running" {
		t.Fatal("cancel was confirmed before the agent responded")
	}
	ack := valueOf[agentlink.ProgressAck](t, agentA.call("POST", path, progress, "", 200))
	if !ack.CancelRequested || ack.ExpiresAt == nil {
		t.Fatal("agent did not receive cancel request or renewed lease")
	}

	store, err := agentclient.OpenStore(filepath.Join(work, "queue-state"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	spool, err := store.OpenSpool(ctx, state.AgentID)
	if err != nil {
		t.Fatal(err)
	}
	if err := spool.SaveLease(ctx, lease); err != nil {
		t.Fatal(err)
	}
	drop.Store(true)
	if _, err := agentclient.RunJobs(ctx, spool, state); !httpStatus(err, 503) {
		t.Fatalf("lost response was not injected: %v", err)
	}
	if got := read(first.ID); got.Status != "canceled" {
		t.Fatal("center did not persist the result before simulated loss")
	}
	if err := spool.Close(); err != nil {
		t.Fatal(err)
	}
	spool, err = store.OpenSpool(ctx, state.AgentID)
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	batch, err := spool.Batch(ctx)
	if err != nil || len(batch.Events) != 1 || batch.Events[0].Payload.Status != "canceled" {
		t.Fatal("pending result did not survive SQLite reopen")
	}
	if err := spool.Ack(ctx, batch, agentlink.EventAck{EventIDs: []string{agentlink.NewID()}}); err == nil {
		t.Fatal("unexpected acknowledgement accepted")
	}
	if _, err := agentclient.RunJobs(ctx, spool, state); err != nil {
		t.Fatal(err)
	}
	if batch, err := spool.Batch(ctx); err != nil || len(batch.Events) != 0 {
		t.Fatal("durable acknowledgement did not clear the outbox")
	}

	second := valueOf[agentlink.Job](t, makeJob(targetA, "full", "job-fixture-0000002", 202))
	attemptOne := valueOf[agentlink.Lease](t, claim(agentA, 200))
	if _, err := db.Exec(ctx, `UPDATE heemalscan.job_attempts SET started_at=clock_timestamp()-interval '3 minutes',
		lease_expires_at=clock_timestamp()-interval '1 minute' WHERE job_id=$1`, second.ID); err != nil {
		t.Fatal(err)
	}
	if err := jobs.New(db).Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if got := read(second.ID); got.Status != "queued" {
		t.Fatal("expired lease did not make job retryable")
	}
	claim(agentA, 204)
	if _, err := db.Exec(ctx, `UPDATE heemalscan.jobs SET available_at=clock_timestamp()-interval '1 second' WHERE id=$1`, second.ID); err != nil {
		t.Fatal(err)
	}
	attemptTwo := valueOf[agentlink.Lease](t, claim(agentA, 200))
	if attemptTwo.JobID != second.ID || attemptTwo.Attempt != 2 {
		t.Fatal("retry did not create a fresh lease")
	}
	stale := result(attemptOne, agentlink.NewID(), 90001)
	old := valueOf[agentlink.EventAck](t, send(agentA, 200, stale))
	if len(old.StaleEventIDs) != 1 || old.StaleEventIDs[0] != stale.ID || read(second.ID).Status != "running" {
		t.Fatal("late result changed the new job attempt")
	}
	stale.Payload.Status = "completed"
	stale.Payload.ErrorCode = ""
	send(agentA, 409, stale)
	if err := spool.SaveLease(ctx, attemptTwo); err != nil {
		t.Fatal(err)
	}
	if _, err := agentclient.RunJobs(ctx, spool, state); err != nil {
		t.Fatal(err)
	}
	if got := read(second.ID); got.Status != "failed" || got.ErrorCode != "scanner_unavailable" {
		t.Fatal("scan success was reported without a scanner")
	}

	if err := spool.Schedule(ctx, targetA, "quick", 1, time.Now().Add(-2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	offline := state
	offline.Server = "https://127.0.0.1:1"
	if _, err := agentclient.RunJobs(ctx, spool, offline); err == nil {
		t.Fatal("offline fixture unexpectedly contacted center")
	}
	scheduled, err := spool.Batch(ctx)
	if err != nil || len(scheduled.Events) != 1 || scheduled.Events[0].Kind != "scheduled_result" {
		t.Fatal("offline scheduled slot was not retained")
	}
	if err := spool.ScheduleDue(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	same, err := spool.Batch(ctx)
	if err != nil || len(same.Events) != 1 || same.Events[0].ID != scheduled.Events[0].ID {
		t.Fatal("duplicate local scheduled slot")
	}
	if err := spool.Schedule(ctx, targetA, "full", 1, time.Now()); err != nil {
		t.Fatal(err)
	}
	otherConnection, err := sql.Open("sqlite", filepath.Join(work, "queue-state", "queue.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer otherConnection.Close()
	if _, err := otherConnection.ExecContext(ctx, `CREATE TRIGGER reject_outbox_fixture BEFORE INSERT ON outbox
		BEGIN SELECT RAISE(ABORT,'fixture write failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := agentclient.RunJobs(ctx, spool, state); err == nil {
		t.Fatal("failed schedule write was not reported")
	}
	if pending, err := spool.Batch(ctx); err != nil || len(pending.Events) != 0 {
		t.Fatal("failed schedule write blocked acknowledgement of an older event")
	}
	if _, err := otherConnection.ExecContext(ctx, "DROP TRIGGER reject_outbox_fixture"); err != nil {
		t.Fatal(err)
	}
	if _, err := agentclient.RunJobs(ctx, spool, state); err != nil {
		t.Fatal(err)
	}

	slot := time.Now().Add(-time.Minute).UTC()
	local := func(seq int64) agentlink.Event {
		return agentlink.Event{ID: agentlink.NewID(), Sequence: seq, Kind: "scheduled_result", OccurredAt: time.Now().UTC(),
			TargetID: targetB, Payload: agentlink.Outcome{ScheduleID: agentlink.NewID(), ScheduledAt: &slot, Profile: "quick",
				Status: "failed", ErrorCode: "scanner_unavailable"}}
	}
	high, low := local(20), local(19)
	send(agentB, 200, high)
	send(agentB, 200, low)
	send(agentB, 200, low, high)
	var count int
	if err := db.QueryRow(ctx, "SELECT count(*) FROM heemalscan.agent_scheduled_results").Scan(&count); err != nil || count != 4 {
		t.Fatalf("scheduled results were lost, duplicated, or not acknowledged: count %d, err %v", count, err)
	}
	page := valueOf[agentlink.JobPage](t, admin.call(http.MethodGet, "/api/v1/jobs?limit=1", nil, "", 200))
	if len(page.Items) != 1 || page.NextCursor == "" {
		t.Fatal("job history cursor missing")
	}
	next := valueOf[agentlink.JobPage](t, admin.call(http.MethodGet, "/api/v1/jobs?limit=1&cursor="+page.NextCursor, nil, "", 200))
	if len(next.Items) != 1 || next.Items[0].ID == page.Items[0].ID {
		t.Fatal("job cursor repeated the first row")
	}

	retryConfigPath := "/api/v1/configuration/agent?id=" + state.AgentID
	retryBase := valueOf[config.Revision](t, admin.call(http.MethodGet, retryConfigPath, nil, "", 200))
	retrySettings := valueOf[config.Revision](t, admin.call(http.MethodPut, retryConfigPath, map[string]any{
		"expected_version": retryBase.Version,
		"overrides": map[string]any{
			"agent.retry_max_attempts":               2,
			"agent.retry_initial_seconds":            7,
			"agent.retry_max_seconds":                20,
			"agent.heartbeat_seconds":                90,
			"agent.offline_spool_quota_mib":          128,
			"scan.full_scan_concurrency_per_agent":   2,
			"scan.file_worker_concurrency_per_agent": 3,
		},
	}, session.CSRFToken, 200))
	heartbeatSequence := state.Sequence + 2
	beatAck := valueOf[agentlink.HeartbeatAck](t, agentA.call("POST", "/agent/v1/heartbeat", agentlink.Heartbeat{
		Sequence: &heartbeatSequence, Version: "test", Health: "online",
	}, "", 200))
	if beatAck.HeartbeatSeconds != 90 || beatAck.SpoolQuotaMiB != 128 ||
		beatAck.FullScanConcurrency != 2 || beatAck.FileWorkerConcurrency != 3 {
		t.Fatalf("heartbeat ack policy = %d seconds, %d MiB, %d full, %d files", beatAck.HeartbeatSeconds,
			beatAck.SpoolQuotaMiB, beatAck.FullScanConcurrency, beatAck.FileWorkerConcurrency)
	}
	retryJob := valueOf[agentlink.Job](t, makeJob(targetA, "quick", "retry-fixture-0001", 202))
	var maxAttempts int
	if err := db.QueryRow(ctx, "SELECT max_attempts FROM heemalscan.jobs WHERE id=$1", retryJob.ID).Scan(&maxAttempts); err != nil || maxAttempts != 2 {
		t.Fatalf("configured job max_attempts = %d, error %v", maxAttempts, err)
	}
	firstRetry := valueOf[agentlink.Lease](t, claim(agentA, 200))
	if firstRetry.JobID != retryJob.ID || firstRetry.Attempt != 1 {
		t.Fatal("configured retry job was not claimed on first attempt")
	}
	firstFailure := result(firstRetry, agentlink.NewID(), 90002)
	firstFailure.Payload.ErrorCode = "temporary_unavailable"
	send(agentA, 200, firstFailure)
	var retryState, retryCode string
	var retryMin, retryMax bool
	if err := db.QueryRow(ctx, `SELECT status, COALESCE(error_code,''),
		available_at > clock_timestamp() + interval '3 seconds',
		available_at < clock_timestamp() + interval '10 seconds'
		FROM heemalscan.jobs WHERE id=$1`, retryJob.ID).Scan(&retryState, &retryCode, &retryMin, &retryMax); err != nil ||
		retryState != "queued" || retryCode != "" || !retryMin || !retryMax {
		t.Fatalf("configured retry backoff = %s %q %t %t, error %v", retryState, retryCode, retryMin, retryMax, err)
	}
	if _, err := db.Exec(ctx, `UPDATE heemalscan.jobs SET available_at=clock_timestamp()-interval '1 second' WHERE id=$1`, retryJob.ID); err != nil {
		t.Fatal(err)
	}
	secondRetry := valueOf[agentlink.Lease](t, claim(agentA, 200))
	if secondRetry.JobID != retryJob.ID || secondRetry.Attempt != 2 {
		t.Fatal("configured retry job did not advance to second attempt")
	}
	secondFailure := result(secondRetry, agentlink.NewID(), 90003)
	secondFailure.Payload.ErrorCode = "temporary_unavailable"
	send(agentA, 200, secondFailure)
	if err := db.QueryRow(ctx, "SELECT status, COALESCE(error_code,'') FROM heemalscan.jobs WHERE id=$1", retryJob.ID).
		Scan(&retryState, &retryCode); err != nil || retryState != "failed" || retryCode != "temporary_unavailable" {
		t.Fatalf("configured attempt limit = %s %q, error %v", retryState, retryCode, err)
	}
	concurrentOne := valueOf[agentlink.Job](t, makeJob(targetA, "quick", "concurrent-fixture-0001", 202))
	concurrentTwo := valueOf[agentlink.Job](t, makeJob(targetA, "full", "concurrent-fixture-0002", 202))
	claimTwo := func(status int) apiResult {
		return agentA.call("POST", "/agent/v1/jobs/claim", agentlink.Claim{AvailableSlots: 2}, "", status)
	}
	leaseOne := valueOf[agentlink.Lease](t, claimTwo(200))
	leaseTwo := valueOf[agentlink.Lease](t, claimTwo(200))
	if leaseOne.JobID == leaseTwo.JobID ||
		(leaseOne.JobID != concurrentOne.ID || leaseTwo.JobID != concurrentTwo.ID) &&
			(leaseOne.JobID != concurrentTwo.ID || leaseTwo.JobID != concurrentOne.ID) {
		t.Fatalf("concurrent claims returned %s and %s", leaseOne.JobID, leaseTwo.JobID)
	}
	claimTwo(204)
	send(agentA, 200, result(leaseOne, agentlink.NewID(), 90004), result(leaseTwo, agentlink.NewID(), 90005))
	admin.call(http.MethodPut, retryConfigPath, map[string]any{"expected_version": retrySettings.Version, "overrides": map[string]any{}}, session.CSRFToken, 200)
}
