package quarantineipc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"golang.org/x/sys/unix"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 4 && os.Args[1] == "--quarantine-permission-fixture" {
		var setup struct {
			Options Options
			Entries map[string]entry
		}
		var action Request
		if json.Unmarshal([]byte(os.Args[2]), &setup) != nil || json.Unmarshal([]byte(os.Args[3]), &action) != nil {
			os.Exit(2)
		}
		v, err := newVault(setup.Options, setup.Entries)
		if err != nil {
			os.Exit(3)
		}
		_ = json.NewEncoder(os.Stdout).Encode(v.run(context.Background(), action))
		v.close()
		os.Exit(0)
	}
	if len(os.Args) != 4 || os.Args[1] != "--ipc-test-peer" {
		os.Exit(m.Run())
	}
	conn, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: os.Args[2], Net: "unixpacket"})
	if err != nil {
		os.Exit(5)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write([]byte(os.Args[3]))
	data := make([]byte, maxPacket)
	n, _ := conn.Read(data)
	_, _ = os.Stdout.Write(data[:n])
	os.Exit(0)
}

func TestLocalIPCRejectsUnauthorizedRequests(t *testing.T) {
	if unix.Geteuid() != 0 || os.Getenv("HEEMALSCAN_TEST_PRIVILEGED_LINUX") != "1" {
		t.Skip("requires opt-in Linux root fixture and an executable accessible to the fixture UIDs")
	}
	work, err := os.MkdirTemp("/tmp", "hsq-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(work) })
	private := filepath.Join(work, "ipc")
	path := filepath.Join(work, "scope")
	if err := os.Chmod(work, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(private, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(private, 0, 65534); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0755); err != nil {
		t.Fatal(err)
	}
	root, identity, err := targetpath.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	root.Close()
	for _, name := range []string{"good", "linked"} {
		if err := os.WriteFile(filepath.Join(path, name), []byte("fixture"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(filepath.Join(path, "linked"), filepath.Join(work, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(work, "alias"), filepath.Join(path, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(path, "fifo"), 0600); err != nil {
		t.Fatal(err)
	}
	id := agentlink.NewID()
	hold, vaultDir := filepath.Join(work, "hold"), filepath.Join(work, "vault")
	for _, directory := range []string{hold, vaultDir} {
		if err := os.Mkdir(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	manifest, err := json.Marshal(map[string][]entry{"targets": {{ID: id, Root: path, HoldPath: hold, Identity: identity}}})
	if err != nil {
		t.Fatal(err)
	}
	o := Options{Socket: filepath.Join(private, "socket"), Manifest: filepath.Join(private, "targets.json"), PeerUID: 65534, GroupID: 65534,
		Vault: vaultDir, QuotaGiB: 5, DiskGiB: 1, DiskPercent: 1}
	if err := os.WriteFile(o.Manifest, manifest, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan error, 1)
	go func() { finished <- Serve(ctx, o) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-finished:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("helper did not shut down")
		}
		if _, err := os.Lstat(o.Socket); !errors.Is(err, os.ErrNotExist) {
			t.Error("helper left the socket entry")
		}
	})
	for deadline := time.Now().Add(3 * time.Second); ; {
		if info, err := os.Stat(o.Socket); err == nil && info.Mode().Perm() == 0660 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("helper socket did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	request := func(operation, target, path string) string {
		raw, _ := json.Marshal(map[string]string{"operation": operation, "target_id": target, "relative_path": path})
		return string(raw)
	}
	for _, test := range []struct {
		name, payload, want string
		uid                 uint32
	}{
		{"allowed", request("check", id, "good"), `{"ok":true}`, 65534},
		{"different peer", request("check", id, "good"), "", 65533},
		{"unsupported operation", request("move", id, "good"), `{"ok":false}`, 65534},
		{"unlisted target", request("check", agentlink.NewID(), "good"), `{"ok":false}`, 65534},
		{"absolute", request("check", id, "/etc/passwd"), `{"ok":false}`, 65534},
		{"traversal", request("check", id, "../alias"), `{"ok":false}`, 65534},
		{"symlink", request("check", id, "escape"), `{"ok":false}`, 65534},
		{"hardlink", request("check", id, "linked"), `{"ok":false}`, 65534},
		{"fifo", request("check", id, "fifo"), `{"ok":false}`, 65534},
		{"oversized", request("check", id, "good") + strings.Repeat(" ", maxPacket), `{"ok":false}`, 65534},
	} {
		t.Run(test.name, func(t *testing.T) {
			cmd := exec.Command(binary, "--ipc-test-peer", o.Socket, test.payload)
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: test.uid, Gid: 65534}}
			if output, err := cmd.Output(); err != nil || string(output) != test.want {
				t.Fatalf("helper output %q, want %q (%v)", output, test.want, err)
			}
		})
	}
	fd, _, err := targetpath.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	stamp, err := targetpath.RegularStamp(int(fd.Fd()), "good")
	fd.Close()
	if err != nil {
		t.Fatal(err)
	}
	md := sha256.Sum256([]byte("fixture"))
	digest := hex.EncodeToString(md[:])
	action := Request{Operation: "quarantine", TargetID: id, Relative: "good", SHA256: digest, Stamp: stamp, RuleID: "fixture.hash", RuleVersion: "1.0.0", QuotaGiB: 5}
	action.ID = ActionID(id, "good", digest, stamp)
	call := func(request Request, uid uint32) []byte {
		t.Helper()
		raw, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(binary, "--ipc-test-peer", o.Socket, string(raw))
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: 65534}}
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if received := call(action, 65533); len(received) != 0 {
		t.Fatal("unauthorized peer submitted a move")
	}
	if _, err := os.Stat(filepath.Join(path, "good")); err != nil {
		t.Fatal("unauthorized peer removed the file")
	}
	var contained, lookup Outcome
	if err := json.Unmarshal(call(action, 65534), &contained); err != nil || contained.Status != "contained" {
		t.Fatalf("authorized peer failed to contain test file: %+v, %v", contained, err)
	}
	if err := json.Unmarshal(call(Request{Operation: "status", ID: action.ID}, 65534), &lookup); err != nil ||
		lookup.ID != contained.ID || lookup.Status != contained.Status || lookup.Size == nil || *lookup.Size != stamp.Size {
		t.Fatal("status lookup did not converge with the journal")
	}
	restore := Request{Operation: "restore", ID: agentlink.NewID(), TargetID: id, ObjectID: action.ID, SHA256: digest,
		ActorID: agentlink.NewID(), Reason: "fixture approved"}
	if received := call(restore, 65533); len(received) != 0 {
		t.Fatal("unauthorized peer submitted a restore")
	}
	var restored Outcome
	if err := json.Unmarshal(call(restore, 65534), &restored); err != nil || restored.Status != "restored" {
		t.Fatalf("authorized IPC restore failed: %+v, %v", restored, err)
	}
}

func TestPermissionDeniedPreservesSource(t *testing.T) {
	if unix.Geteuid() != 0 || os.Getenv("HEEMALSCAN_TEST_PRIVILEGED_LINUX") != "1" {
		t.Skip("requires a disposable root fixture")
	}
	work, err := os.MkdirTemp("/tmp", "hsq-deny-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(work)
	if err := os.Chmod(work, 0755); err != nil {
		t.Fatal(err)
	}
	root, hold, vaultDir := filepath.Join(work, "root"), filepath.Join(work, "hold"), filepath.Join(work, "vault")
	if err := os.Mkdir(root, 0755); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{hold, vaultDir} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(dir, 65534, 65534); err != nil {
			t.Fatal(err)
		}
	}
	source := filepath.Join(root, "file.txt")
	if err := os.WriteFile(source, []byte("fixture"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(source, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	fd, id, err := targetpath.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	stamp, err := targetpath.RegularStamp(int(fd.Fd()), "file.txt")
	fd.Close()
	if err != nil {
		t.Fatal(err)
	}
	target := agentlink.NewID()
	sum := sha256.Sum256([]byte("fixture"))
	action := Request{Operation: "quarantine", TargetID: target, Relative: "file.txt", Stamp: stamp, SHA256: hex.EncodeToString(sum[:]),
		RuleID: "fixture.hash", RuleVersion: "1.0.0", QuotaGiB: 5}
	action.ID = ActionID(target, action.Relative, action.SHA256, stamp)
	marshal := func(value any) string {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	options := Options{Vault: vaultDir, QuotaGiB: 5, DiskGiB: 1, DiskPercent: 1}
	entries := map[string]entry{target: {ID: target, Root: root, HoldPath: hold, Identity: id}}
	cmd := exec.Command(binary, "--quarantine-permission-fixture", marshal(struct {
		Options Options
		Entries map[string]entry
	}{options, entries}), marshal(action))
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	raw, err := cmd.CombinedOutput()
	var outcome Outcome
	if err != nil || json.Unmarshal(raw, &outcome) != nil || outcome.Status != "failed" || outcome.Reason != "capture_failed" {
		t.Fatalf("unexpected permission result: %s (%v)", raw, err)
	}
	if raw, err := os.ReadFile(source); err != nil || string(raw) != "fixture" {
		t.Fatal("capture failure did not preserve the source")
	}
}
