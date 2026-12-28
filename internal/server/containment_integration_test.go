package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentclient"
	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/containment"
	"github.com/herayafpm/heemalscan/internal/quarantineipc"
	"github.com/herayafpm/heemalscan/internal/workerbox"
	"github.com/jackc/pgx/v5/pgxpool"
)

func exerciseContainment(t *testing.T, ctx context.Context, pool *pgxpool.Pool, admin, viewer, agent, other apiFixture, csrf, viewerCSRF, target, otherTarget string) {
	const dash = "/api/v1/quarantine"
	const whitelist = "/api/v1/whitelist"
	const inventory = "/agent/v1/quarantine/inventory"
	const queue = "/agent/v1/quarantine/actions/"
	hash := strings.Repeat("a", 64)
	input := agentlink.QuarantineInventory{ObjectID: agentlink.NewID(), TargetID: target, Path: "fixture.php", SHA256: hash, Size: 64}
	other.call("POST", inventory, input, "", 404)
	agent.call("POST", inventory, input, "", 204)
	agent.call("POST", inventory, input, "", 204)
	mismatch := input
	mismatch.Size++
	agent.call("POST", inventory, mismatch, "", 409)

	read := func() containment.Item {
		t.Helper()
		result := valueOf[containment.Page[containment.Item]](t, admin.call("GET", dash, nil, "", 200))
		for _, item := range result.Items {
			if item.SHA256 == hash && item.Path == input.Path {
				return item
			}
		}
		t.Fatal("quarantine entry missing")
		return containment.Item{}
	}
	check := func(client apiFixture, targetID, sum string, want bool) {
		t.Helper()
		reply := valueOf[agentlink.QuarantineAllowance](t, client.call("GET", "/agent/v1/targets/"+targetID+"/whitelist/"+sum, nil, "", 200))
		if reply.Allowed != want {
			t.Fatalf("allowed=%v, want %v", reply.Allowed, want)
		}
	}
	item := read()
	if item.Status != "quarantined" || item.Version != 1 || item.TargetID != target || item.Size != input.Size {
		t.Fatalf("inventory did not render: %+v", item)
	}
	if rows := valueOf[containment.Page[containment.Item]](t, viewer.call("GET", dash, nil, "", 200)); len(rows.Items) != 0 {
		t.Fatal("viewer without read grant could access quarantine inventory")
	}
	in := containment.ActionInput{Action: "restore", Reason: "restore fixture", Version: item.Version}
	itemActions := dash + "/" + item.ID + "/actions"
	admin.callKey("POST", itemActions, in, "", "quarantine-fixture-10001", 403)
	viewer.callKey("POST", itemActions, in, viewerCSRF, "quarantine-fixture-10001", 403)
	check(agent, target, hash, false)
	ack := valueOf[containment.Action](t, admin.callKey("POST", itemActions, in, csrf, "quarantine-fixture-10001", 202))
	replay := valueOf[containment.Action](t, admin.callKey("POST", itemActions, in, csrf, "quarantine-fixture-10001", 202))
	if replay != ack || ack.Status != "pending" {
		t.Fatalf("action request was not idempotent: %+v %+v", ack, replay)
	}
	admin.callKey("POST", itemActions, in, csrf, "quarantine-fixture-10002", 409)
	other.call("POST", queue+"claim", nil, "", 204)
	cmd := valueOf[agentlink.QuarantineCommand](t, agent.call("POST", queue+"claim", nil, "", 200))
	if cmd.ID != ack.ID || cmd.ObjectID != input.ObjectID || cmd.Action != in.Action || cmd.Reason != in.Reason {
		t.Fatalf("agent received a different command: %+v", cmd)
	}
	if _, err := pool.Exec(ctx, "UPDATE heemalscan.quarantine_actions SET lease_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1", cmd.ID); err != nil {
		t.Fatal(err)
	}
	reclaimed := valueOf[agentlink.QuarantineCommand](t, agent.call("POST", queue+"claim", nil, "", 200))
	if reclaimed.ID != cmd.ID || reclaimed.Lease == cmd.Lease {
		t.Fatal("expired lease did not preserve action identity")
	}
	result := agentlink.QuarantineReceipt{Lease: cmd.Lease, Status: "restored"}
	agent.call("POST", queue+cmd.ID+"/result", result, "", 409)
	result.Lease = reclaimed.Lease
	other.call("POST", queue+cmd.ID+"/result", result, "", 404)
	agent.call("POST", queue+cmd.ID+"/result", result, "", 204)
	agent.call("POST", queue+cmd.ID+"/result", result, "", 204)
	check(agent, target, hash, false)
	agent.call("POST", inventory, input, "", 204)
	current := read()
	if current.Status != "restored" || current.Version != 2 || current.Latest == nil || current.Latest.Status != "succeeded" {
		t.Fatalf("restore outcome or replay was not reflected: %+v", current)
	}
	in.Action = "delete"
	admin.callKey("POST", itemActions, in, csrf, "quarantine-fixture-10003", 409)
	in.Version = current.Version
	admin.callKey("POST", itemActions, in, csrf, "quarantine-fixture-10003", 202)
	cmd = valueOf[agentlink.QuarantineCommand](t, agent.call("POST", queue+"claim", nil, "", 200))
	agent.call("POST", queue+cmd.ID+"/result", agentlink.QuarantineReceipt{Lease: cmd.Lease, Status: "deleted"}, "", 204)
	if current := read(); current.Status != "deleted" || current.Version != 3 {
		t.Fatalf("delete outcome missing: %+v", current)
	}

	input.ObjectID, input.Path = agentlink.NewID(), "fixture-restorable.php"
	agent.call("POST", inventory, input, "", 204)
	item = read()
	in = containment.ActionInput{Action: "restore_with_whitelist", Reason: "allow reviewed fixture", Version: item.Version}
	admin.callKey("POST", dash+"/"+item.ID+"/actions", in, csrf, "quarantine-fixture-10004", 202)
	check(agent, target, hash, true)
	cmd = valueOf[agentlink.QuarantineCommand](t, agent.call("POST", queue+"claim", nil, "", 200))
	agent.call("POST", queue+cmd.ID+"/result", agentlink.QuarantineReceipt{Lease: cmd.Lease, Status: "restored"}, "", 204)
	check(agent, target, hash, true)
	check(agent, target, strings.Repeat("b", 64), false)
	check(other, otherTarget, hash, false)
	other.call("GET", "/agent/v1/targets/"+target+"/whitelist/"+hash, nil, "", 404)
	rows := valueOf[containment.Page[containment.Whitelist]](t, admin.call("GET", whitelist, nil, "", 200))
	if len(rows.Items) != 1 || !rows.Items[0].Active || rows.Items[0].SHA256 != hash {
		t.Fatalf("verified restore did not persist its whitelist: %+v", rows)
	}
	active := valueOf[agentlink.ScopedTarget](t, agent.call("GET", "/agent/v1/targets/"+target, nil, "", 200))
	admin.call("POST", whitelist+"/"+rows.Items[0].ID+"/revoke", nil, csrf, 204)
	admin.call("POST", whitelist+"/"+rows.Items[0].ID+"/revoke", nil, csrf, 204)
	check(agent, target, hash, false)
	revoked := valueOf[agentlink.ScopedTarget](t, agent.call("GET", "/agent/v1/targets/"+target, nil, "", 200))
	if active.Limits.WhitelistRevision == "" || active.Limits.WhitelistRevision == revoked.Limits.WhitelistRevision {
		t.Fatal("revocation did not invalidate the scan policy revision")
	}
	expiry := time.Now().Add(time.Hour)
	temp := valueOf[containment.Whitelist](t, admin.call("POST", whitelist,
		containment.WhitelistInput{TargetID: target, SHA256: hash, Reason: "temporary fixture", Expires: &expiry}, csrf, 201))
	check(agent, target, hash, true)
	if _, err := pool.Exec(ctx, "UPDATE heemalscan.whitelist_entries SET created_at=clock_timestamp()-interval '1 hour',expires_at=clock_timestamp()-interval '1 second' WHERE id=$1", temp.ID); err != nil {
		t.Fatal(err)
	}
	check(agent, target, hash, false)
	var auditCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM heemalscan.audit_events
		WHERE action IN ('quarantine.registered','quarantine.restore','quarantine.restore_with_whitelist','quarantine.delete','whitelist.created','whitelist.revoked')`).Scan(&auditCount); err != nil || auditCount != 11 {
		t.Fatalf("expected audited inventory, requests, outcomes and exceptions, got %d: %v", auditCount, err)
	}
}

func exerciseAgentQuarantineBridge(t *testing.T, ctx context.Context, pool *pgxpool.Pool, state agentclient.State, admin apiFixture, csrf, target string) {
	// Keep the pathname short enough for Unix-domain sockets, even with verbose test names.
	dir, err := os.MkdirTemp("", "hsq-bridge-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	stateDir := filepath.Join(dir, "state")
	store, err := agentclient.OpenStore(stateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	spool, err := store.OpenSpool(ctx, state.AgentID)
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	db, err := sql.Open("sqlite", filepath.Join(stateDir, "queue.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	object, hash := agentlink.NewID(), strings.Repeat("c", 64)
	if _, err := db.ExecContext(ctx, `INSERT INTO quarantine_actions(id,target_id,path,sha256,status,reason,updated_at)
		VALUES(?,?,?,?,'contained','',unixepoch())`, object, target, "agent-bridge.php", hash); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "helper.sock")
	helper, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: socket, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer helper.Close()
	scanner := agentclient.NewScannerWithQuarantine(spool, workerbox.Options{Binary: "fixture", Cgroup: "fixture", DiskPath: dir,
		UID: 65534, GID: 65534, CPUPercent: 50, MemoryMiB: 128, Timeout: time.Second, DiskGiB: 1, DiskPercent: 1}, socket)
	if scanner == nil {
		t.Fatal("scanner was not enabled")
	}
	respond := func(check func(quarantineipc.Request) (quarantineipc.Outcome, error)) <-chan error {
		done := make(chan error, 1)
		go func() {
			conn, err := helper.AcceptUnix()
			if err == nil {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
				var packet [32768]byte
				size, readErr := conn.Read(packet[:])
				err = readErr
				if err == nil {
					var request quarantineipc.Request
					if err = json.Unmarshal(packet[:size], &request); err == nil {
						var outcome quarantineipc.Outcome
						if outcome, err = check(request); err == nil {
							var payload []byte
							if payload, err = json.Marshal(outcome); err == nil {
								_, err = conn.Write(payload)
							}
						}
					}
				}
			}
			done <- err
		}()
		return done
	}
	size := int64(71)
	report := respond(func(request quarantineipc.Request) (quarantineipc.Outcome, error) {
		if request.Operation != "status" || request.ID != object {
			return quarantineipc.Outcome{}, fmt.Errorf("unexpected inventory lookup: %+v", request)
		}
		return quarantineipc.Outcome{ID: request.ID, Status: "contained", Size: &size}, nil
	})
	_ = helper.SetDeadline(time.Now().Add(4 * time.Second))
	_, err = agentclient.RunJobsWithScanner(ctx, spool, state, scanner)
	if err := errors.Join(err, <-report); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := pool.QueryRow(ctx, "SELECT id::text FROM heemalscan.quarantine_items WHERE object_id=$1 AND size_bytes=$2", object, size).Scan(&id); err != nil {
		t.Fatal("agent inventory was not registered", err)
	}
	ack := valueOf[containment.Action](t, admin.callKey("POST", "/api/v1/quarantine/"+id+"/actions",
		containment.ActionInput{Action: "restore_with_whitelist", Version: 1, Reason: "fixture bridge"}, csrf, "quarantine-bridge-"+object, 202))
	command := respond(func(request quarantineipc.Request) (quarantineipc.Outcome, error) {
		if request.Operation != "restore_with_whitelist" || request.ID != ack.ID || request.ObjectID != object ||
			request.TargetID != target || request.SHA256 != hash || request.Reason != "fixture bridge" {
			return quarantineipc.Outcome{}, fmt.Errorf("unexpected helper command: %+v", request)
		}
		return quarantineipc.Outcome{ID: request.ID, Status: "restored"}, nil
	})
	_ = helper.SetDeadline(time.Now().Add(4 * time.Second))
	_, err = agentclient.RunJobsWithScanner(ctx, spool, state, scanner)
	if err := errors.Join(err, <-command); err != nil {
		t.Fatal(err)
	}
	var finished string
	if err := pool.QueryRow(ctx, "SELECT status FROM heemalscan.quarantine_items WHERE id=$1", id).Scan(&finished); err != nil || finished != "restored" {
		t.Fatalf("agent receipt did not reach dashboard: %q %v", finished, err)
	}
}
