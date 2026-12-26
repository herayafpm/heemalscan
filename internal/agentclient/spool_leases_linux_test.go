package agentclient

import (
	"context"
	"encoding/base64"
	"path/filepath"
	"testing"
	"time"

	"heemalscan.local/heemalscan/internal/agentlink"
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
