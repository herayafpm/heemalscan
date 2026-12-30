package agentclient

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/filepipe"
)

func TestObservationSchemaPreservesV2Queue(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "state")
	store, err := OpenStore(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	agentID, targetID := agentlink.NewID(), agentlink.NewID()
	spool, err := store.OpenSpool(ctx, agentID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spool.db.ExecContext(ctx, `
		DROP TABLE installed_rules;
		DROP TABLE inventory_reports;
		DROP TABLE quarantine_actions;
		DROP TABLE file_observations;
		DROP TABLE leases;
		DROP TABLE git_blob_cache;
		CREATE TABLE lease (id INTEGER PRIMARY KEY CHECK (id=1), payload BLOB NOT NULL, event_id TEXT);
		PRAGMA user_version=2;
		INSERT INTO approved_targets(target_id,payload) VALUES(?,?)`, targetID, []byte("approval fixture")); err != nil {
		t.Fatal(err)
	}
	event := agentlink.Event{ID: agentlink.NewID(), TargetID: targetID, Kind: "scheduled_result", OccurredAt: time.Now()}
	if err := spool.transact(ctx, func(tx *sql.Tx) error { return push(ctx, tx, event) }); err != nil {
		t.Fatal(err)
	}
	if err := spool.Close(); err != nil {
		t.Fatal(err)
	}
	spool, err = store.OpenSpool(ctx, agentID)
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	var approval []byte
	if err := spool.db.QueryRowContext(ctx, "SELECT payload FROM approved_targets WHERE target_id=?", targetID).Scan(&approval); err != nil ||
		string(approval) != "approval fixture" {
		t.Fatal("migration changed local approval")
	}
	batch, err := spool.Batch(ctx)
	if err != nil || len(batch.Events) != 1 || batch.Events[0].ID != event.ID {
		t.Fatal("migration lost outbox event")
	}
	result := filepipe.Result{Status: "inspected", SHA256: "hash fixture"}
	if err := spool.observe(ctx, targetID, "folder/probe.php", []byte("stamp"), "policy", result); err != nil {
		t.Fatal(err)
	}
	history, err := spool.Observations(ctx, targetID, "folder/probe.php")
	if err != nil || len(history) != 1 || history[0].Result.SHA256 != result.SHA256 {
		t.Fatal("observation could not be read after upgrade")
	}
}

func TestLifecycleSchemaPreservesV4Containment(t *testing.T) {
	ctx := context.Background()
	store, err := OpenStore(filepath.Join(t.TempDir(), "state"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	agent, target, object := agentlink.NewID(), agentlink.NewID(), agentlink.NewID()
	spool, err := store.OpenSpool(ctx, agent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spool.db.ExecContext(ctx, `
		DROP TABLE installed_rules;
		DROP TABLE inventory_reports;
		DROP TABLE leases;
		DROP TABLE git_blob_cache;
		CREATE TABLE lease (id INTEGER PRIMARY KEY CHECK (id=1), payload BLOB NOT NULL, event_id TEXT);
		DROP INDEX file_observations_pending;
		ALTER TABLE file_observations DROP COLUMN report_priority;
		ALTER TABLE file_observations DROP COLUMN reported;
		ALTER TABLE quarantine_actions DROP COLUMN last_report_attempt;
		ALTER TABLE quarantine_actions DROP COLUMN registered;
		PRAGMA user_version=4;
		INSERT INTO quarantine_actions VALUES(?,?,?,?,'contained','',unixepoch());`,
		object, target, "held.php", "fixture hash"); err != nil {
		spool.Close()
		t.Fatal(err)
	}
	if err := spool.Close(); err != nil {
		t.Fatal(err)
	}
	spool, err = store.OpenSpool(ctx, agent)
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	var status string
	var registered, lastAttempt int
	if err := spool.db.QueryRowContext(ctx, "SELECT status,registered,last_report_attempt FROM quarantine_actions WHERE id=?", object).
		Scan(&status, &registered, &lastAttempt); err != nil || status != "contained" || registered != 0 || lastAttempt != 0 {
		t.Fatalf("contained item could not be queued for initial registration after upgrade: %v", err)
	}
}
