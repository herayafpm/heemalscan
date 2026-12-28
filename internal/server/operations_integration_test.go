package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentclient"
	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/agents"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/detect"
	"github.com/herayafpm/heemalscan/internal/filepipe"
	"github.com/jackc/pgx/v5/pgxpool"
)

func exerciseOperations(t *testing.T, ctx context.Context, pool *pgxpool.Pool, admin, viewer, own, plain, other apiFixture, state agentclient.State, target string) {
	const findings = "/api/v1/findings"
	const catalog = "/api/v1/agents"
	endpoint := "/agent/v1/targets/" + target + "/observations"
	at := time.Now().UTC().Truncate(time.Microsecond)
	f := agentlink.ScanFinding{RuleID: "fixture.metadata", RuleVersion: "1.0.0", Category: "secret", Severity: "high", Confidence: "low", Line: 3}
	report := agentlink.FileObservation{Path: "fixture.php", ObservedAt: at, Coverage: "complete", Findings: []agentlink.ScanFinding{f}}
	send := func(client apiFixture, coverage string, when time.Time, result []agentlink.ScanFinding, want int) {
		t.Helper()
		entry := report
		entry.Coverage, entry.ObservedAt, entry.Findings = coverage, when, result
		client.call(http.MethodPost, endpoint, agentlink.ObservationBatch{Items: []agentlink.FileObservation{entry}}, "", want)
	}
	plain.call("GET", findings, nil, "", 404)
	send(plain, "complete", at, report.Findings, 401)
	send(other, "complete", at, report.Findings, 404)
	send(own, "bogus", at, report.Findings, 400)
	own.call(http.MethodPost, endpoint, map[string]any{"items": []map[string]any{{
		"relative_path": report.Path, "observed_at": at, "coverage": "complete", "findings": []any{}, "raw_content": "sample fixture",
	}}}, "", 400)
	send(own, "complete", at, report.Findings, 204)
	send(own, "complete", at, report.Findings, 204)
	read := func(client apiFixture) agents.ObservationPage {
		t.Helper()
		return valueOf[agents.ObservationPage](t, client.call("GET", findings, nil, "", 200))
	}
	rows := read(admin)
	if len(rows.Items) != 1 || len(rows.Items[0].Findings) != 1 || rows.Items[0].Findings[0] != f {
		t.Fatalf("dashboard did not deduplicate or preserve metadata: %+v", rows.Items)
	}
	if rows := read(viewer); len(rows.Items) != 0 {
		t.Fatal("viewer received a target outside its read grants")
	}
	viewerAccount := valueOf[auth.Session](t, viewer.call("GET", apiAuth+"session", nil, "", 200))
	if _, err := pool.Exec(ctx, "INSERT INTO heemalscan.target_grants(target_id,user_id,capability) VALUES($1,$2,'read')", target, viewerAccount.UserID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := pool.Exec(ctx, "DELETE FROM heemalscan.target_grants WHERE target_id=$1 AND user_id=$2 AND capability='read'", target, viewerAccount.UserID); err != nil {
			t.Error(err)
		}
	})
	if rows := read(viewer); len(rows.Items) != 1 {
		t.Fatal("scoped read grant did not include findings")
	}
	send(own, "partial", at.Add(time.Second), nil, 204)
	send(own, "complete", at.Add(-time.Second), nil, 204)
	rows = read(admin)
	if len(rows.Items) != 1 || rows.Items[0].FindingsAt == nil || !rows.Items[0].FindingsAt.Equal(at) || rows.Items[0].Coverage != "partial" {
		t.Fatalf("partial or old coverage erased a known finding: %+v", rows.Items)
	}
	send(own, "complete", at.Add(2*time.Second), nil, 204)
	if rows := read(admin); len(rows.Items) != 0 {
		t.Fatalf("confirmed clean observation did not clear old findings: %+v", rows.Items)
	}
	spoolPath := filepath.Join(t.TempDir(), "state")
	store, err := agentclient.OpenStore(spoolPath, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	spool, err := store.OpenSpool(ctx, state.AgentID)
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	local, err := sql.Open("sqlite", filepath.Join(spoolPath, "queue.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	const privateMarker = "fixture_private_evidence"
	payload, err := json.Marshal(filepipe.Result{Status: "inspected", Analysis: &detect.Result{
		RuleSetVersion: "1.0.0", Status: "analyzed", Findings: []detect.Finding{{
			RuleID: f.RuleID, Category: "obfuscation", Severity: "medium", Confidence: "low", Evidence: detect.Evidence{Code: privateMarker, Line: 3},
		}, {
			RuleID: "fixture.hash", Category: "diagnostic", Severity: "low", Confidence: "high",
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := local.ExecContext(ctx, `INSERT INTO file_observations(target_id,path,stamp,policy,observed_at,payload,report_priority)
		VALUES(?, 'sqlite-fixture.php', X'', 'fixture', ?, ?, 2)`, target, at, payload); err != nil {
		t.Fatal(err)
	}
	if _, err := agentclient.RunJobs(ctx, spool, state); err != nil {
		t.Fatal(err)
	}
	last := admin.call("GET", findings, nil, "", 200)
	var reported int
	if err := local.QueryRowContext(ctx, "SELECT reported FROM file_observations WHERE path='sqlite-fixture.php'").Scan(&reported); err != nil ||
		reported != 1 || !strings.Contains(string(last.body), `"category":"obfuscation"`) ||
		!strings.Contains(string(last.body), `"category":"diagnostic"`) || strings.Contains(string(last.body), privateMarker) {
		t.Fatal("agent report failed to acknowledge safe metadata without exposing local evidence", err)
	}

	percent, memory, disk, backlog := 17, 63, int64(2<<30), int64(5)
	sequence := state.Sequence + 1
	metrics := agentlink.AgentMetrics{CPUPercent: &percent, MemoryUsedPercent: &memory, DiskFreeBytes: &disk, LocalBacklog: &backlog}
	beat := agentlink.Heartbeat{Sequence: &sequence, Version: "test", Health: "online", Metrics: &metrics}
	percent = 101
	own.call("POST", "/agent/v1/heartbeat", beat, "", 400)
	percent = 17
	own.call("POST", "/agent/v1/heartbeat", beat, "", 200)
	viewer.call("GET", catalog, nil, "", 403)
	readHealth := func() agents.Entry {
		t.Helper()
		list := valueOf[agents.Page](t, admin.call("GET", catalog, nil, "", 200))
		for _, item := range list.Items {
			if item.ID == state.AgentID {
				return item
			}
		}
		t.Fatal("expected agent missing")
		return agents.Entry{}
	}
	entry := readHealth()
	if entry.Health != "online" || entry.Metrics == nil || entry.Metrics.CPUPercent == nil || *entry.Metrics.CPUPercent != 17 ||
		entry.Metrics.LocalBacklog == nil || *entry.Metrics.LocalBacklog != 5 {
		t.Fatalf("heartbeat metrics did not reach dashboard: %+v", entry)
	}
	if _, err := pool.Exec(ctx, "UPDATE heemalscan.agents SET last_heartbeat_at=clock_timestamp()-interval '6 minutes' WHERE id=$1", state.AgentID); err != nil {
		t.Fatal(err)
	}
	if item := readHealth(); item.Health != "stale" {
		t.Fatalf("stale agent reported %q", item.Health)
	}
}
