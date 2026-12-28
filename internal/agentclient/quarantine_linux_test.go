package agentclient

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/detect"
	"github.com/herayafpm/heemalscan/internal/filepipe"
	"github.com/herayafpm/heemalscan/internal/quarantineipc"
	"github.com/herayafpm/heemalscan/internal/targetpath"
)

func TestQuarantineJournalsBeforeDispatchAndRecoversLostReply(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	work, err := os.MkdirTemp("/tmp", "hsqa-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(work)
	store, err := OpenStore(filepath.Join(work, "state"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	spool, err := store.OpenSpool(ctx, agentlink.NewID())
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	socket := filepath.Join(work, "helper")
	listener, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: socket, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_ = listener.SetDeadline(time.Now().Add(4 * time.Second))
	target := agentlink.NewID()
	digest := strings.Repeat("ab", 32)
	stamp := targetpath.Stamp{Device: 1, Inode: 2, Size: 3}
	id := quarantineipc.ActionID(target, "fixture.php", digest, stamp)
	type packet struct {
		request quarantineipc.Request
		pending bool
		err     error
	}
	calls := make(chan packet, 2)
	go func() {
		for n := range 2 {
			conn, err := listener.AcceptUnix()
			if err != nil {
				calls <- packet{err: err}
				return
			}
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			var raw [8192]byte
			count, err := conn.Read(raw[:])
			var request quarantineipc.Request
			if err == nil {
				err = json.Unmarshal(raw[:count], &request)
			}
			rows, query := spool.QuarantineRecords(ctx, target)
			calls <- packet{request: request, pending: query == nil && len(rows) == 1 && rows[0].Status == "pending", err: err}
			if n == 1 {
				data, _ := json.Marshal(quarantineipc.Outcome{ID: id, Status: "contained"})
				_, _ = conn.Write(data)
			}
			conn.Close()
		}
	}()
	scanner := &Scanner{spool: spool, quarantineSocket: socket, worker: newWorkerLimiter(1)}
	result := filepipe.Result{Status: "inspected", SHA256: digest, Analysis: &detect.Result{RuleSetVersion: "1.0.0", Findings: []detect.Finding{
		{RuleID: "fixture.hash", Category: "malware", Severity: "high", Confidence: "high", Action: "quarantine_candidate"}}}}
	if err := scanner.quarantine(ctx, target, "fixture.php", stamp, result, 5); err == nil {
		t.Fatal("lost reply reported as a success")
	}
	if first := <-calls; first.err != nil || first.request.Operation != "quarantine" || first.request.ID != id || !first.pending {
		t.Fatalf("intent was not durable before IPC: %+v", first)
	}
	if err := scanner.ReconcileQuarantine(ctx); err != nil {
		t.Fatal(err)
	}
	if second := <-calls; second.err != nil || second.request.Operation != "status" || second.request.ID != id || !second.pending {
		t.Fatal("reconciliation did not use a status-only lookup")
	}
	rows, err := spool.QuarantineRecords(ctx, target)
	if err != nil || len(rows) != 1 || rows[0].Status != "contained" {
		t.Fatal("status was not recovered from the helper")
	}
}
