package quarantineipc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"golang.org/x/sys/unix"
)

type fixture struct {
	source, hold, dir string
	options           Options
	entries           map[string]entry
	action            Request
}

func newFixture(t *testing.T, destination string) fixture {
	t.Helper()
	if os.Getenv("HEEMALSCAN_TEST_PRIVILEGED_LINUX") != "1" {
		t.Skip("requires a disposable Linux filesystem with leases")
	}
	work := t.TempDir()
	root, hold := filepath.Join(work, "target"), filepath.Join(work, "hold")
	if destination == "" {
		destination = filepath.Join(work, "vault")
	}
	for _, name := range []string{root, hold, destination} {
		if err := os.Mkdir(name, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if !targetpath.Within(work, destination) {
		t.Cleanup(func() { _ = os.RemoveAll(destination) })
	}
	source := filepath.Join(root, "sample.php")
	content := []byte("<?php echo 'quarantine fixture';")
	if err := os.WriteFile(source, content, 0644); err != nil {
		t.Fatal(err)
	}
	fd, id, err := targetpath.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	stamp, err := targetpath.RegularStamp(int(fd.Fd()), "sample.php")
	fd.Close()
	if err != nil {
		t.Fatal(err)
	}
	target := agentlink.NewID()
	digest := sha256.Sum256(content)
	action := Request{Operation: "quarantine", TargetID: target, Relative: "sample.php", Stamp: stamp, SHA256: hex.EncodeToString(digest[:]),
		RuleID: "fixture.signature", RuleVersion: "1.0.0", QuotaGiB: 5}
	action.ID = ActionID(target, action.Relative, action.SHA256, stamp)
	return fixture{source: source, hold: hold, dir: destination, options: Options{Vault: destination, QuotaGiB: 5, DiskGiB: 1, DiskPercent: 1},
		entries: map[string]entry{target: {ID: target, Root: root, HoldPath: hold, Identity: id}}, action: action}
}

func (f fixture) open(t *testing.T) *vault {
	t.Helper()
	v, err := newVault(f.options, f.entries)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (f fixture) assertContained(t *testing.T, result Outcome) {
	t.Helper()
	if result.Status != "contained" {
		t.Fatalf("expected containment: %+v", result)
	}
	for _, name := range []string{f.source, filepath.Join(f.hold, f.action.ID+".hold")} {
		if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("active pathname retained: %v", err)
		}
	}
	filename := filepath.Join(f.dir, f.action.ID+".blob")
	blob, err := os.Open(filename)
	if err != nil {
		t.Fatal(err)
	}
	defer blob.Close()
	info, err := blob.Stat()
	if err != nil || info.Mode().Perm() != 0600 || !sourceHash(context.Background(), blob, f.action.Stamp.Size, f.action.SHA256) {
		t.Fatal("safe copy or digest did not survive")
	}
}

func TestQuarantineSameAndCrossFilesystem(t *testing.T) {
	t.Run("same", func(t *testing.T) {
		f := newFixture(t, "")
		v := f.open(t)
		defer v.close()
		out := v.run(context.Background(), f.action)
		f.assertContained(t, out)
		if again := v.run(context.Background(), f.action); again != out {
			t.Fatalf("duplicate was not idempotent: %+v", again)
		}
		if rec := v.records[f.action.ID]; rec.Request.Stamp != f.action.Stamp || rec.Phase != "terminal" || rec.At.IsZero() {
			t.Fatal("journal did not preserve source metadata")
		}
	})
	t.Run("cross", func(t *testing.T) {
		mount := os.Getenv("HEEMALSCAN_TEST_QUARANTINE_CROSS_DIR")
		if mount == "" {
			t.Skip("requires a disposable mount for the vault")
		}
		f := newFixture(t, filepath.Join(mount, agentlink.NewID()))
		v := f.open(t)
		defer v.close()
		id, err := identity(v.dir)
		if err != nil || id.Device == f.action.Stamp.Device {
			t.Fatal("vault fixture must use another filesystem")
		}
		ctx := context.Background()
		f.assertContained(t, v.run(ctx, f.action))
		restore := f.lifecycle("restore")
		if result := v.applyLifecycle(ctx, restore); result.Status != "restored" || v.applyLifecycle(ctx, restore) != result {
			t.Fatalf("cross-filesystem restore or retry failed: %+v", result)
		}
		file, err := os.Open(f.source)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		if !sourceHash(ctx, file, f.action.Stamp.Size, f.action.SHA256) {
			t.Fatal("cross-filesystem restore changed file contents")
		}
	})
}

func TestQuarantineRecoversAtEachCommitBoundary(t *testing.T) {
	for _, test := range []struct {
		point         string
		sourceRemains bool
	}{
		{"prepared", true}, {"after_blob", true}, {"staged", true}, {"after_capture", false},
		{"captured", false}, {"after_unlink", false}, {"removed", false}, {"terminal", false},
	} {
		t.Run(test.point, func(t *testing.T) {
			f := newFixture(t, "")
			v := f.open(t)
			v.checkpoint = func(point string) error {
				if point == test.point {
					return errors.New("fixture interruption")
				}
				return nil
			}
			first := v.run(context.Background(), f.action)
			v.close()
			if first.Status != "pending" {
				t.Fatalf("failure point was not reached: %+v", first)
			}
			if test.point == "prepared" {
				tmp := filepath.Join(f.dir, f.action.ID+".copy")
				if err := os.WriteFile(tmp, []byte("part"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			recovered := f.open(t)
			defer recovered.close()
			recovered.recover(context.Background())
			rec := recovered.records[f.action.ID]
			if test.sourceRemains {
				if rec.Result.Status != "failed" || rec.Result.Reason != "interrupted_before_capture" {
					t.Fatalf("uncaptured source reported as contained: %+v", rec.Result)
				}
				if _, err := os.Stat(f.source); err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(filepath.Join(f.dir, f.action.ID+".copy")); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("copy was not reconciled")
				}
			} else if test.point == "after_unlink" {
				if rec.Result.Status != "partial" || rec.Result.Reason != "capture_unconfirmed" {
					t.Fatalf("lost proof after unlink was reported as containment: %+v", rec.Result)
				}
				if !recovered.verify(context.Background(), &rec) {
					t.Fatal("partial recovery did not preserve verified copy")
				}
			} else {
				f.assertContained(t, rec.Result)
			}
		})
	}
}

func TestQuarantineRejectsRacesAndLimits(t *testing.T) {
	for _, mode := range []string{"hardlink", "active_writer", "wrong_hash", "disk", "quota", "swapped", "replacement_after_capture"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t, "")
			v := f.open(t)
			defer v.close()
			original := f.source + ".previous"
			switch mode {
			case "hardlink":
				if err := os.Link(f.source, original); err != nil {
					t.Fatal(err)
				}
			case "active_writer":
				file, err := os.OpenFile(f.source, os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer file.Close()
			case "wrong_hash":
				digest := sha256.Sum256([]byte("different bytes"))
				f.action.SHA256 = hex.EncodeToString(digest[:])
				f.action.ID = ActionID(f.action.TargetID, f.action.Relative, f.action.SHA256, f.action.Stamp)
			case "disk":
				var fs unix.Statfs_t
				if err := unix.Fstatfs(int(v.dir.Fd()), &fs); err != nil {
					t.Fatal(err)
				}
				v.o.DiskGiB = int(fs.Bavail*uint64(fs.Bsize)/uint64(gib)) + 1
			case "quota":
				v.o.QuotaGiB = 1
				v.records["existing"] = journal{Request: Request{Stamp: targetpath.Stamp{Size: gib}}, Result: Outcome{Status: "contained"}}
			case "swapped", "replacement_after_capture":
				v.checkpoint = func(point string) error {
					if mode == "swapped" && point == "before_capture" {
						if err := os.Rename(f.source, original); err != nil {
							t.Fatal(err)
						}
					} else if mode != "replacement_after_capture" || point != "after_capture" {
						return nil
					}
					if err := os.WriteFile(f.source, []byte("replacement fixture"), 0644); err != nil {
						t.Fatal(err)
					}
					return nil
				}
			}
			got := v.run(context.Background(), f.action)
			expected := map[string]string{"hardlink": "source_unavailable", "active_writer": "source_busy_or_lease_unavailable",
				"wrong_hash": "source_hash_mismatch", "disk": "disk_limit", "quota": "quarantine_quota",
				"swapped": "source_changed", "replacement_after_capture": "source_reappeared"}[mode]
			if got.Status == "contained" || got.Reason != expected {
				t.Fatalf("unexpected outcome: %+v", got)
			}
			data, err := os.ReadFile(f.source)
			if err != nil {
				t.Fatal("original path not safeguarded", err)
			}
			if mode == "swapped" || mode == "replacement_after_capture" {
				if string(data) != "replacement fixture" {
					t.Fatal("replacement was overwritten")
				}
			}
			if mode == "replacement_after_capture" {
				if got.Status != "partial" {
					t.Fatal("replacement requires incomplete containment status")
				}
				if _, err := os.Stat(filepath.Join(f.hold, f.action.ID+".hold")); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
