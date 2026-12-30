package server

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/backup"
	"github.com/herayafpm/heemalscan/internal/config"
	"github.com/herayafpm/heemalscan/internal/retention"
	"github.com/jackc/pgx/v5/pgxpool"
)

const configurationPath = "/api/v1/configuration/"
const historyPath = "/api/v1/audit-events"

func exerciseConfiguration(t *testing.T, ctx context.Context, db *pgxpool.Pool, backend config.Service, admin, viewer apiFixture, session auth.Session) {
	t.Helper()
	admin.call("GET", configurationPath+"schema", nil, "", 200)
	viewer.call("GET", configurationPath+"global", nil, "", 403)
	viewer.call("GET", historyPath, nil, "", 403)
	base := valueOf[config.Revision](t, admin.call("GET", configurationPath+"global", nil, "", 200))
	if base.Revision != 0 || base.BackupState != "not_configured" || string(base.Effective["scan.file_worker_concurrency_per_agent"]) != "2" {
		t.Fatal("baseline configuration not loaded")
	}
	payload := func(revision config.Revision, overrides map[string]any) map[string]any {
		return map[string]any{"expected_version": revision.Version, "overrides": overrides}
	}
	write := func(path string, revision config.Revision, overrides map[string]any, status int) apiResult {
		return admin.call("PUT", configurationPath+path, payload(revision, overrides), session.CSRFToken, status)
	}
	admin.call("PUT", configurationPath+"global", payload(base, map[string]any{"scan.max_content_file_mib": 120}), "", 403)
	write("global", base, map[string]any{"licensing.trial_max_agents": 999}, 400)
	write("global", base, map[string]any{"security.admin_mfa_required": false}, 400)
	write("global", base, map[string]any{"scan.exclude_paths": []string{"../private"}}, 400)
	write("global", base, map[string]any{"scan.archive_max_entries": 100001}, 400)
	write("global", base, map[string]any{"quarantine.auto_enabled": true}, 400)
	write("global", base, map[string]any{"backup.enabled": true}, 409)
	const privatePath = "/srv/private-fixture-backup"
	initialHome := admin.call("GET", "/", nil, "", 200)
	if !bytes.Contains(initialHome.body, []byte(`content="Asia/Jakarta"`)) ||
		bytes.Contains(initialHome.body, []byte(timezonePlaceholder)) {
		t.Fatal("dashboard did not render the default timezone")
	}
	globalOverrides := map[string]any{
		"ui.timezone":                            "UTC",
		"storage.audit_retention_days":           30,
		"storage.scan_detail_retention_days":     30,
		"storage.operational_log_retention_days": 14,
		"scan.max_content_file_mib":              200,
		"storage.quota_warning_percentages":      []int{75, 92},
		"backup.destination":                     privatePath,
		"backup.interval_hours_after_setup":      12,
		"backup.retain_successful_snapshots":     3,
	}
	response := write("global", base, globalOverrides, 200)
	global := valueOf[config.Revision](t, response)
	if global.Revision != 1 || global.BackupState != "pending_verification" || string(global.Effective["ui.timezone"]) != `"UTC"` {
		t.Fatal("global configuration not committed")
	}
	if low, high, err := backend.QuotaWarningPercentages(ctx); err != nil || low != 75 || high != 92 {
		t.Fatalf("quota warning percentages = %d, %d, %v; want 75, 92", low, high, err)
	}
	updatedHome := admin.call("GET", "/", nil, "", 200)
	if !bytes.Contains(updatedHome.body, []byte(`content="UTC"`)) ||
		bytes.Contains(updatedHome.body, []byte(timezonePlaceholder)) {
		t.Fatal("dashboard did not render the configured timezone")
	}
	if _, err := db.Exec(ctx, `INSERT INTO heemalscan.audit_events(correlation_id, action, object_type, outcome, created_at) VALUES
		(gen_random_uuid(),'retention.fixture.old','test','success',clock_timestamp()-interval '60 days'),
		(gen_random_uuid(),'retention.fixture.recent','test','success',clock_timestamp()-interval '10 days')`); err != nil {
		t.Fatal(err)
	}
	if err := retention.New(db, &backend).Prune(ctx); err != nil {
		t.Fatalf("retention prune failed: %v", err)
	}
	var oldAudit, recentAudit int
	if err := db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE action='retention.fixture.old'),
		count(*) FILTER (WHERE action='retention.fixture.recent') FROM heemalscan.audit_events`).Scan(&oldAudit, &recentAudit); err != nil {
		t.Fatal(err)
	}
	if oldAudit != 0 || recentAudit != 1 {
		t.Fatalf("audit retention removed %d old and left %d recent events, want 0 and 1", oldAudit, recentAudit)
	}
	unchanged := valueOf[config.Revision](t, write("global", global, globalOverrides, 200))
	if unchanged.Revision != global.Revision {
		t.Fatal("identical array values created a new revision after JSONB read")
	}
	write("global", base, map[string]any{"scan.max_content_file_mib": 230}, 409)
	write("global", global, map[string]any{"backup.enabled": true, "backup.destination": privatePath}, 409)
	history := admin.call("GET", historyPath, nil, "", 200)
	if bytes.Contains(history.body, []byte(privatePath)) {
		t.Fatal("private backup destination was logged")
	}
	historyPage := valueOf[config.AuditPage](t, history)
	if len(historyPage.Items) != 1 || historyPage.Items[0].ActorID != session.UserID ||
		historyPage.Items[0].CorrelationID != response.headers.Get("X-Correlation-ID") {
		t.Fatal("configuration audit provenance or revision count is wrong")
	}
	var redacted, numericDiff bool
	for _, change := range historyPage.Items[0].Details.Changes {
		if change.Field == "backup.destination" {
			redacted = change.Redacted && change.Before == nil && change.After == nil
		}
		if change.Field == "scan.max_content_file_mib" {
			numericDiff = string(change.Before) == "100" && string(change.After) == "200" && !change.BeforeOverride && change.AfterOverride
		}
	}
	if !redacted || !numericDiff {
		t.Fatal("configuration audit did not preserve safe diff")
	}
	receipt := filepath.Join(t.TempDir(), "backup-receipt.json")
	if err := os.WriteFile(receipt, []byte(`{"status":"complete","role":"server"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := backup.RecordVerification(ctx, os.Getenv("HEEMALSCAN_TEST_DATABASE_URL"), privatePath, receipt); err != nil {
		t.Fatalf("record verification failed: %v", err)
	}
	activation := map[string]any{"backup.enabled": true}
	for key, value := range globalOverrides {
		activation[key] = value
	}
	activated := valueOf[config.Revision](t, write("global", global, activation, 200))
	if activated.Revision != 2 || string(activated.Effective["backup.enabled"]) != "true" {
		t.Fatal("verified backup destination did not unlock activation")
	}
	global = activated
	backupSettings, err := backend.BackupSettings(ctx)
	if err != nil || backupSettings.Destination != privatePath || !backupSettings.Enabled ||
		backupSettings.IntervalHours != 12 || backupSettings.Keep != 3 {
		t.Fatalf("backup settings = %+v, %v", backupSettings, err)
	}

	var installation, agentID, targetID string
	if err := db.QueryRow(ctx, `INSERT INTO heemalscan.installations(public_key)
		VALUES (decode(repeat('fa', 32), 'hex')) RETURNING id::text`).Scan(&installation); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `INSERT INTO heemalscan.agents(installation_id,name,version)
		VALUES ($1,'Configuration fixture','test') RETURNING id::text`, installation).Scan(&agentID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `INSERT INTO heemalscan.targets(agent_id,name,kind,root_path)
		VALUES ($1,'Configuration target','directory','/srv/config-fixture') RETURNING id::text`, agentID).Scan(&targetID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO heemalscan.agent_scan_observations(target_id,relative_path,observed_at,coverage,findings) VALUES
		($1,'old-clean.php',clock_timestamp()-interval '60 days','complete','[]'),
		($1,'old-finding.php',clock_timestamp()-interval '60 days','complete','[{"rule_id":"fixture"}]'),
		($1,'recent-clean.php',clock_timestamp(),'complete','[]')`, targetID); err != nil {
		t.Fatal(err)
	}
	var channelID string
	if err := db.QueryRow(ctx, `INSERT INTO heemalscan.notification_channels(kind,name,events,settings,secret,created_by)
		VALUES ('webhook','Retention fixture',ARRAY['finding'],'{}'::jsonb,decode('aa','hex'),$1) RETURNING id::text`, session.UserID).Scan(&channelID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO heemalscan.notification_deliveries(channel_id,event_key,event,severity,payload,status,created_at) VALUES
		($1,'ret-old-sent','finding.detected','high','{}','sent',clock_timestamp()-interval '20 days'),
		($1,'ret-old-pending','finding.detected','high','{}','pending',clock_timestamp()-interval '20 days'),
		($1,'ret-recent-sent','finding.detected','high','{}','sent',clock_timestamp())`, channelID); err != nil {
		t.Fatal(err)
	}
	var retentionRepo string
	if err := db.QueryRow(ctx, `INSERT INTO heemalscan.git_repositories(agent_id,name,url,normalized_url)
		VALUES ($1,'Retention git','https://example.invalid/retention.git','https://example.invalid/retention.git')
		RETURNING id::text`, agentID).Scan(&retentionRepo); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO heemalscan.git_repository_scans(repository_id,ref,status,finished_at,created_at) VALUES
		($1,'old','completed',clock_timestamp()-interval '60 days',clock_timestamp()-interval '60 days'),
		($1,'recent','failed',clock_timestamp(),clock_timestamp()),
		($1,'queued','queued',NULL,clock_timestamp()-interval '60 days')`, retentionRepo); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO heemalscan.git_webhook_deliveries(repository_id,delivery_id,received_at) VALUES
		($1,'old-delivery',clock_timestamp()-interval '60 days'),
		($1,'recent-delivery',clock_timestamp())`, retentionRepo); err != nil {
		t.Fatal(err)
	}
	if err := retention.New(db, &backend).Prune(ctx); err != nil {
		t.Fatalf("second retention prune failed: %v", err)
	}
	var oldClean, oldFinding, recentClean, oldSent, oldPending, recentSent int
	if err := db.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE relative_path='old-clean.php'),
		count(*) FILTER (WHERE relative_path='old-finding.php'),
		count(*) FILTER (WHERE relative_path='recent-clean.php')
		FROM heemalscan.agent_scan_observations WHERE target_id=$1`, targetID).Scan(&oldClean, &oldFinding, &recentClean); err != nil {
		t.Fatal(err)
	}
	if oldClean != 0 || oldFinding != 1 || recentClean != 1 {
		t.Fatalf("scan detail retention = %d old clean, %d old finding, %d recent; want 0, 1, 1", oldClean, oldFinding, recentClean)
	}
	if err := db.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE event_key='ret-old-sent'),
		count(*) FILTER (WHERE event_key='ret-old-pending'),
		count(*) FILTER (WHERE event_key='ret-recent-sent')
		FROM heemalscan.notification_deliveries WHERE channel_id=$1`, channelID).Scan(&oldSent, &oldPending, &recentSent); err != nil {
		t.Fatal(err)
	}
	if oldSent != 0 || oldPending != 1 || recentSent != 1 {
		t.Fatalf("notification delivery retention = %d old sent, %d old pending, %d recent; want 0, 1, 1", oldSent, oldPending, recentSent)
	}
	var oldGit, recentGit, queuedGit int
	if err := db.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE ref='old'),
		count(*) FILTER (WHERE ref='recent'),
		count(*) FILTER (WHERE ref='queued')
		FROM heemalscan.git_repository_scans WHERE repository_id=$1`, retentionRepo).Scan(&oldGit, &recentGit, &queuedGit); err != nil {
		t.Fatal(err)
	}
	if oldGit != 0 || recentGit != 1 || queuedGit != 1 {
		t.Fatalf("git scan retention = %d old, %d recent, %d queued; want 0, 1, 1", oldGit, recentGit, queuedGit)
	}
	var oldDelivery, recentDelivery int
	if err := db.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE delivery_id='old-delivery'),
		count(*) FILTER (WHERE delivery_id='recent-delivery')
		FROM heemalscan.git_webhook_deliveries WHERE repository_id=$1`, retentionRepo).
		Scan(&oldDelivery, &recentDelivery); err != nil {
		t.Fatal(err)
	}
	if oldDelivery != 0 || recentDelivery != 1 {
		t.Fatalf("git webhook delivery retention = %d old, %d recent; want 0, 1", oldDelivery, recentDelivery)
	}
	agentPath := "agent?id=" + agentID
	targetPath := "target?id=" + targetID
	agent := valueOf[config.Revision](t, admin.call("GET", configurationPath+agentPath, nil, "", 200))
	target := valueOf[config.Revision](t, admin.call("GET", configurationPath+targetPath, nil, "", 200))
	if string(target.Effective["quarantine.auto_enabled"]) != "false" {
		t.Fatal("default target must observe")
	}
	agent = valueOf[config.Revision](t, write(agentPath, agent, map[string]any{
		"agent.heartbeat_seconds": 100, "scan.max_content_file_mib": 300,
		"agent.retry_max_attempts": 2, "agent.retry_initial_seconds": 7, "agent.retry_max_seconds": 40,
		"agent.offline_spool_quota_mib":          128,
		"scan.full_scan_concurrency_per_agent":   3,
		"scan.file_worker_concurrency_per_agent": 4,
	}, 200))
	initialRetry, maxRetry, retryAttempts, err := backend.RetryPolicy(ctx, agentID)
	if err != nil || initialRetry != 7*time.Second || maxRetry != 40*time.Second || retryAttempts != 2 {
		t.Fatalf("effective retry policy = %v, %v, %d, %v", initialRetry, maxRetry, retryAttempts, err)
	}
	if heartbeat, err := backend.HeartbeatSeconds(ctx, agentID); err != nil || heartbeat != 100 {
		t.Fatalf("effective heartbeat = %d, %v; want 100", heartbeat, err)
	}
	if quota, err := backend.SpoolQuotaMiB(ctx, agentID); err != nil || quota != 128 {
		t.Fatalf("effective spool quota = %d, %v; want 128", quota, err)
	}
	if full, files, err := backend.ScanConcurrency(ctx, agentID); err != nil || full != 3 || files != 4 {
		t.Fatalf("effective scan concurrency = %d, %d, %v; want 3, 4", full, files, err)
	}
	write(targetPath, target, map[string]any{"scan.max_content_file_mib": 400}, 409)
	target = valueOf[config.Revision](t, admin.call("GET", configurationPath+targetPath, nil, "", 200))
	if string(target.Effective["scan.max_content_file_mib"]) != "300" {
		t.Fatal("target did not inherit its agent override")
	}
	write(targetPath, target, map[string]any{"agent.heartbeat_seconds": 20}, 400)
	write(targetPath, target, map[string]any{"quarantine.auto_enabled": "true"}, 400)
	target = valueOf[config.Revision](t, write(targetPath, target, map[string]any{"scan.max_content_file_mib": 400, "quarantine.auto_enabled": true}, 200))
	limits, err := backend.WorkerLimits(ctx, agentID, targetID)
	if err != nil || !limits.AutoQuarantine || limits.QuarantineGiB != 5 {
		t.Fatal("target quarantine policy did not reach the agent")
	}
	if string(target.Effective["scan.max_content_file_mib"]) != "400" {
		t.Fatal("target override did not win")
	}
	target = valueOf[config.Revision](t, write(targetPath, target, map[string]any{}, 200))
	if string(target.Effective["scan.max_content_file_mib"]) != "300" || string(target.Effective["quarantine.auto_enabled"]) != "false" || len(target.Overrides) != 0 {
		t.Fatal("reset did not restore inherited value")
	}
	write("global", global, map[string]any{"agent.stale_after_seconds": 150}, 400)
	if after := valueOf[config.Revision](t, admin.call("GET", configurationPath+"global", nil, "", 200)); after.Version != global.Version {
		t.Fatal("invalid descendant combination changed the active global version")
	}
	first := valueOf[config.AuditPage](t, admin.call("GET", historyPath+"?limit=1", nil, "", 200))
	if len(first.Items) != 1 || first.NextCursor == "" {
		t.Fatal("audit paging is missing next cursor")
	}
	next := valueOf[config.AuditPage](t, admin.call("GET", historyPath+"?limit=1&cursor="+first.NextCursor, nil, "", 200))
	if len(next.Items) != 1 || next.Items[0].ID == first.Items[0].ID {
		t.Fatal("audit cursor repeated an event")
	}

	results := make(chan error, 2)
	for index := range 2 {
		go func() {
			values := config.Values{"scan.max_content_file_mib": []byte(strconv.Itoa(210 + index))}
			_, err := backend.Save(ctx, session.Principal, config.Resource{Scope: config.Global}, global.Version, newCorrelationID(), values)
			results <- err
		}()
	}
	one, two := <-results, <-results
	if !((one == nil && two == config.ErrConflict) || (two == nil && one == config.ErrConflict)) {
		t.Fatalf("expected one concurrent write and one revision conflict, got %v and %v", one, two)
	}
}
