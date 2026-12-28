package quarantineipc

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/targetpath"
)

func (f fixture) lifecycle(operation string) Request {
	return Request{Operation: operation, ID: agentlink.NewID(), ObjectID: f.action.ID, TargetID: f.action.TargetID,
		SHA256: f.action.SHA256, ActorID: agentlink.NewID(), Reason: "approved fixture"}
}

func TestLifecycleRestoreAndDelete(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "")
	neighbor := filepath.Join(filepath.Dir(f.source), "keep.txt")
	const neighborData = "unrelated project fixture"
	if err := os.WriteFile(neighbor, []byte(neighborData), 0640); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(neighbor)
	if err != nil {
		t.Fatal(err)
	}
	verifyNeighbor := func() {
		t.Helper()
		info, err := os.Stat(neighbor)
		if err != nil || !os.SameFile(info, before) || info.Mode() != before.Mode() {
			t.Fatal("unrelated file identity or mode changed")
		}
		if data, err := os.ReadFile(neighbor); err != nil || string(data) != neighborData {
			t.Fatal("unrelated file contents changed")
		}
	}
	const mode = 0751 | os.ModeSetuid | os.ModeSetgid
	if err := os.Chmod(f.source, mode); err != nil {
		t.Fatal(err)
	}
	root, _, err := targetpath.OpenRoot(filepath.Dir(f.source))
	if err != nil {
		t.Fatal(err)
	}
	f.action.Stamp, err = targetpath.RegularStamp(int(root.Fd()), f.action.Relative)
	root.Close()
	if err != nil {
		t.Fatal(err)
	}
	f.action.ID = ActionID(f.action.TargetID, f.action.Relative, f.action.SHA256, f.action.Stamp)
	v := f.open(t)
	defer v.close()
	f.assertContained(t, v.run(ctx, f.action))
	verifyNeighbor()

	restore := f.lifecycle("restore_with_whitelist")
	result := v.applyLifecycle(ctx, restore)
	if result.Status != "restored" || v.applyLifecycle(ctx, restore) != result {
		t.Fatalf("restore or replay failed: %+v", result)
	}
	info, err := os.Stat(f.source)
	if err != nil || info.Mode() != 0751 {
		t.Fatalf("restored mode should include only ordinary permissions: %v %v", info, err)
	}
	source, err := os.Open(f.source)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if !sourceHash(ctx, source, f.action.Stamp.Size, f.action.SHA256) {
		t.Fatal("restored bytes differ")
	}
	if _, err := os.Stat(filepath.Join(f.dir, f.action.ID+".blob")); err != nil {
		t.Fatal("restore must retain the vault copy", err)
	}
	verifyNeighbor()
	remove := f.lifecycle("delete")
	result = v.applyLifecycle(ctx, remove)
	if result.Status != "deleted" || v.applyLifecycle(ctx, remove) != result {
		t.Fatalf("vault delete or replay failed: %+v", result)
	}
	if _, err := os.Lstat(filepath.Join(f.dir, f.action.ID+".blob")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("vault copy still exists: %v", err)
	}
	if _, err := os.Stat(f.source); err != nil {
		t.Fatal("vault deletion removed the restored path", err)
	}
	verifyNeighbor()
	if result := v.applyLifecycle(ctx, f.lifecycle("restore")); result.Status != "failed" {
		t.Fatalf("restored a deleted object: %+v", result)
	}
}

func TestLifecyclePreservesOccupiedDestination(t *testing.T) {
	for _, link := range []bool{false, true} {
		name := "regular"
		if link {
			name = "symlink"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, "")
			v := f.open(t)
			defer v.close()
			f.assertContained(t, v.run(ctx, f.action))
			destination := f.source
			if link {
				destination = filepath.Join(filepath.Dir(f.hold), "other.php")
				if err := os.Symlink(destination, f.source); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(destination, []byte("existing content"), 0600); err != nil {
				t.Fatal(err)
			}
			result := v.applyLifecycle(ctx, f.lifecycle("restore"))
			if result.Status != "failed" || result.Reason != "destination_conflict" {
				t.Fatalf("destination conflict not recorded: %+v", result)
			}
			if content, err := os.ReadFile(f.source); err != nil || string(content) != "existing content" {
				t.Fatalf("destination was altered: %q %v", content, err)
			}
		})
	}
}

func TestLifecycleRecoversAfterInterruption(t *testing.T) {
	for _, test := range []struct{ point, operation, want string }{
		{"lifecycle_ready", "restore", "restored"},
		{"lifecycle_after_restore", "restore", "restored"},
		{"lifecycle_after_delete", "delete", "deleted"},
	} {
		t.Run(test.point, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, "")
			v := f.open(t)
			f.assertContained(t, v.run(ctx, f.action))
			v.checkpoint = func(point string) error {
				if point == test.point {
					return errors.New("fixture interruption")
				}
				return nil
			}
			command := f.lifecycle(test.operation)
			first := v.applyLifecycle(ctx, command)
			v.close()
			if first.Status != "pending" {
				t.Fatalf("interruption incorrectly acknowledged as terminal: %+v", first)
			}
			restarted := f.open(t)
			defer restarted.close()
			result := restarted.applyLifecycle(ctx, command)
			if result.Status != test.want || restarted.applyLifecycle(ctx, command) != result {
				t.Fatalf("command restart or replay failed: %+v", result)
			}
			if test.operation == "restore" {
				file, err := os.Open(f.source)
				if err != nil {
					t.Fatal(err)
				}
				defer file.Close()
				if !sourceHash(ctx, file, f.action.Stamp.Size, f.action.SHA256) {
					t.Fatal("recovered file has incorrect contents")
				}
			}
		})
	}
}
