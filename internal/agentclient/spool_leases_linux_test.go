package agentclient

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
)

func TestMultipleLocalLeases(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store, err := OpenStore(filepath.Join(t.TempDir(), "state"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	spool, err := store.OpenSpool(ctx, "11111111-1111-4111-8111-111111111111")
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	now := time.Now().UTC()
	first := agentlink.Lease{
		JobID: "22222222-2222-4222-8222-222222222221", TargetID: "33333333-3333-4333-8333-333333333331",
		Attempt: 1, Token: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), ExpiresAt: now.Add(time.Minute), Deadline: now.Add(time.Hour), Profile: "quick",
	}
	second := first
	second.JobID = "22222222-2222-4222-8222-222222222222"
	second.TargetID = "33333333-3333-4333-8333-333333333332"
	second.Token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if err := spool.SaveLease(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := spool.SaveLease(ctx, second); err != nil {
		t.Fatal(err)
	}
	leases, err := spool.Leases(ctx)
	if err != nil || len(leases) != 2 {
		t.Fatalf("Leases() = %d, %v; want 2", len(leases), err)
	}
	if err := spool.completeLease(ctx, first, ScanOutcome{Status: "completed", Files: 1}, now); err != nil {
		t.Fatal(err)
	}
	leases, err = spool.Leases(ctx)
	if err != nil || len(leases) != 1 || leases[0].JobID != second.JobID {
		t.Fatalf("Leases() after completion = %+v, %v", leases, err)
	}
	batch, err := spool.Batch(ctx)
	if err != nil || len(batch.Events) != 1 || batch.Events[0].Payload.JobID != first.JobID {
		t.Fatalf("Batch() = %+v, %v", batch, err)
	}
	if err := spool.Ack(ctx, batch, agentlink.EventAck{EventIDs: []string{batch.Events[0].ID}}); err != nil {
		t.Fatal(err)
	}
	leases, err = spool.Leases(ctx)
	if err != nil || len(leases) != 1 || leases[0].JobID != second.JobID {
		t.Fatalf("Ack removed wrong lease: %+v, %v", leases, err)
	}
}

func TestLegacySingleLeaseMigratesToMultiLease(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	directory := filepath.Join(t.TempDir(), "state")
	store, err := OpenStore(directory, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	legacy := agentlink.Lease{
		JobID: "22222222-2222-4222-8222-222222222223", TargetID: "33333333-3333-4333-8333-333333333333",
		Attempt: 1, Token: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), ExpiresAt: now.Add(time.Minute),
		Deadline: now.Add(time.Hour), Profile: "quick",
	}
	payload, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, spoolFile)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	legacyDB, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacyDB.ExecContext(ctx, `CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK (id=1), agent_id TEXT NOT NULL);
		CREATE TABLE lease (id INTEGER PRIMARY KEY CHECK (id=1), payload BLOB NOT NULL, event_id TEXT);
		PRAGMA user_version=8;`); err != nil {
		legacyDB.Close()
		t.Fatal(err)
	}
	if _, err := legacyDB.ExecContext(ctx, "INSERT INTO meta(id,agent_id) VALUES(1,'11111111-1111-4111-8111-111111111111')"); err != nil {
		legacyDB.Close()
		t.Fatal(err)
	}
	if _, err := legacyDB.ExecContext(ctx, "INSERT INTO lease(id,payload) VALUES(1,?)", payload); err != nil {
		legacyDB.Close()
		t.Fatal(err)
	}
	if err := legacyDB.Close(); err != nil {
		t.Fatal(err)
	}
	spool, err := store.OpenSpool(ctx, "11111111-1111-4111-8111-111111111111")
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	var version int
	if err := spool.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version != SpoolSchema {
		t.Fatalf("migrated user_version = %d, %v; want %d", version, err, SpoolSchema)
	}
	leases, err := spool.Leases(ctx)
	if err != nil || len(leases) != 1 || leases[0].JobID != legacy.JobID || leases[0].Token != legacy.Token {
		t.Fatalf("migrated leases = %+v, %v", leases, err)
	}
	var legacyTable int
	if err := spool.db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='lease'").Scan(&legacyTable); err != nil || legacyTable != 0 {
		t.Fatalf("legacy lease table still present: count=%d err=%v", legacyTable, err)
	}
}
