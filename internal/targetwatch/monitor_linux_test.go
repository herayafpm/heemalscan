package targetwatch

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/targetpath"
	"golang.org/x/sys/unix"
)

func TestLinuxEventsAndScope(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "outside")); err != nil {
		t.Fatal(err)
	}
	root, _, err := targetpath.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	monitor := New()
	monitor.Reset()
	t.Cleanup(monitor.Close)
	listen := func() {
		t.Helper()
		if _, err := Walk(context.Background(), root, nil, monitor.Add, func(string) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	listen()
	if monitor.Degraded {
		t.Fatal("watcher could not start")
	}
	entered := filepath.Join(dir, "new")
	if err := os.Mkdir(entered, 0755); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	const debounce = 2 * time.Second
	monitor.Poll(now, debounce, nil)
	if !monitor.Rebuild {
		t.Fatal("new directory did not request recursive discovery")
	}
	monitor.Rebuild = false
	listen()
	upload, err := os.Create(filepath.Join(entered, "upload.php"))
	if err != nil {
		t.Fatal(err)
	}
	defer upload.Close()
	_, _ = upload.WriteString("part-one")
	monitor.Poll(now, debounce, nil)
	if !monitor.Blocked("new/upload.php", now.Add(10*time.Second)) || len(monitor.Ready(now.Add(10*time.Second), 4)) != 0 {
		t.Fatal("an open upload became ready before close")
	}
	_, _ = upload.WriteString("part-two")
	if err := upload.Close(); err != nil {
		t.Fatal(err)
	}
	monitor.Poll(now, debounce, nil)
	if len(monitor.Ready(now.Add(time.Second), 4)) != 0 {
		t.Fatal("debounce was bypassed")
	}
	batch := monitor.Ready(now.Add(debounce), 4)
	if len(batch) != 1 || batch[0] != (Change{Path: "new/upload.php"}) {
		t.Fatalf("unexpected close batch: %+v", batch)
	}
	monitor.Done(batch[0].Path)
	renameFrom := filepath.Join(outside, "prepared.js")
	if err := os.WriteFile(renameFrom, []byte("prepared"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(renameFrom, filepath.Join(dir, "ready.js")); err != nil {
		t.Fatal(err)
	}
	monitor.Poll(now, debounce, nil)
	batch = monitor.Ready(now.Add(debounce), 4)
	if len(batch) != 1 || batch[0].Path != "ready.js" {
		t.Fatalf("rename event missing: %+v", batch)
	}
	if err := os.Remove(filepath.Join(dir, "ready.js")); err != nil {
		t.Fatal(err)
	}
	monitor.Poll(now, debounce, nil)
	batch = monitor.Ready(now, 4)
	if len(batch) != 1 || !batch[0].Removed {
		t.Fatalf("delete event missing: %+v", batch)
	}
}

func TestOverflowAndBurstTriggerReconciliation(t *testing.T) {
	monitor := New()
	monitor.dirs = map[int32]string{1: ""}
	now := time.Now()
	for range 100 {
		monitor.event(1, unix.IN_CLOSE_WRITE, "burst.php", now, time.Second, nil)
	}
	if len(monitor.Ready(now.Add(time.Second), maxPending)) != 1 {
		t.Fatal("same-path writes did not coalesce")
	}
	monitor.event(-1, unix.IN_Q_OVERFLOW, "", now, time.Second, nil)
	if !monitor.Overflow || !monitor.Rebuild || len(monitor.pending) != 0 {
		t.Fatal("kernel overflow did not invalidate pending paths")
	}
	monitor.Reset()
	t.Cleanup(monitor.Close)
	monitor.dirs = map[int32]string{1: ""}
	for i := 0; i <= maxPending; i++ {
		monitor.event(1, unix.IN_CLOSE_WRITE, "event-"+strconv.Itoa(i), now, time.Second, nil)
	}
	if !monitor.Overflow || !monitor.Rebuild || len(monitor.pending) != 0 {
		t.Fatal("bounded queue overflow did not request a sweep")
	}
}
