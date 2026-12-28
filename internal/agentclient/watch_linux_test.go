//go:build linux && (amd64 || arm64)

package agentclient

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/detect"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"github.com/herayafpm/heemalscan/internal/targetwatch"
	"github.com/herayafpm/heemalscan/internal/workerbox"
)

func TestMain(m *testing.M) {
	if len(os.Args) != 2 || os.Args[1] != "--inspect-file" {
		os.Exit(m.Run())
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
	time.Sleep(500 * time.Millisecond)
	_, _ = io.WriteString(os.Stdout, "{\"status\":\"inspected\"}\n")
	os.Exit(0)
}

func TestWatchRecoversAndInvalidatesCache(t *testing.T) {
	worker := os.Getenv("HEEMALSCAN_TEST_WORKER_BIN")
	group := os.Getenv("HEEMALSCAN_TEST_CGROUP_PARENT")
	if worker == "" || group == "" {
		t.Skip("requires a Linux worker and disposable cgroup v2 subtree")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	work := t.TempDir()
	rootPath := filepath.Join(work, "root")
	if err := os.Mkdir(rootPath, 0755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(work, "state")
	store, err := OpenStore(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	spool, err := store.OpenSpool(ctx, agentlink.NewID())
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	root, identity, err := targetpath.OpenRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	binContents, err := os.ReadFile(worker)
	if err != nil {
		t.Fatal(err)
	}
	localWorker := filepath.Join(work, "worker")
	replace := func() {
		t.Helper()
		tmp := localWorker + ".new"
		if err := os.WriteFile(tmp, binContents, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, localWorker); err != nil {
			t.Fatal(err)
		}
	}
	replace()
	scanner := NewScanner(spool, workerbox.Options{Binary: localWorker, Cgroup: group, UID: 65534, GID: 65534, DiskPath: dir,
		CPUPercent: 50, MemoryMiB: 512, Timeout: 6 * time.Second, DiskGiB: 1, DiskPercent: 1})
	scope := scanScope{approval: approval{Path: rootPath, Version: 1, Identity: identity},
		limits: agentlink.WorkerLimits{CPUPercent: 50, MemoryMiB: 512, TimeoutSeconds: 6, DiskGiB: 1, DiskPercent: 1,
			FileMiB: 100, ExpandedMiB: 500, Entries: 10000, Depth: 5, StabilitySeconds: 1, ReconcileHours: 24}}
	id := agentlink.NewID()
	watch := &activeWatch{scope: scope, monitor: targetwatch.New()}
	defer watch.monitor.Close()
	write := func(name, contents string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(rootPath, name), []byte(contents), 0644); err != nil {
			t.Fatal(err)
		}
	}
	observation := func(name string) Observation {
		t.Helper()
		rows, err := spool.Observations(ctx, id, name)
		if err != nil || len(rows) != 1 {
			t.Fatalf("missing scan for %s: %v", name, err)
		}
		return rows[0]
	}
	write("file.php", "<?php echo 'initial';")
	time.Sleep(1100 * time.Millisecond)
	if err := scanner.tickWatch(ctx, id, watch); err != nil {
		t.Fatal(err)
	}
	initial := observation("file.php")
	key := watch.key
	scanner.options.Cgroup = group + "-new-unit"
	movedKey, err := scanner.scanKey(scope, "quick")
	scanner.options.Cgroup = group
	if err != nil || movedKey != key {
		t.Fatal("the delegated cgroup pathname changed the scan cache key")
	}
	if result, retry, err := scanner.scanOne(ctx, id, root, scope, key, "file.php", true); err != nil ||
		retry || result.SHA256 != initial.Result.SHA256 || !observation("file.php").At.Equal(initial.At) {
		t.Fatal("quick scan did not use the verified hash cache")
	}
	replace()
	if err := scanner.tickWatch(ctx, id, watch); err != nil {
		t.Fatal(err)
	}
	if watch.key == key || !observation("file.php").At.After(initial.At) {
		t.Fatal("replacement worker did not invalidate the cache")
	}
	key = watch.key
	watch.monitor.Close()
	write("file.php", "<?php echo 'written during lost event';")
	time.Sleep(1100 * time.Millisecond)
	watch.monitor.Overflow, watch.monitor.Rebuild = true, true
	if err := scanner.tickWatch(ctx, id, watch); err == nil {
		t.Fatal("overflow was not reported")
	}
	recovered := observation("file.php")
	if recovered.Result.SHA256 == initial.Result.SHA256 {
		t.Fatal("overflow recovery did not inspect changed content")
	}

	stub, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	actualWorker := scanner.options.Binary
	scanner.options.Binary = stub
	changed := make(chan error, 1)
	go func() {
		for {
			cgroups, _ := filepath.Glob(filepath.Join(group, "worker-*"))
			if len(cgroups) > 0 {
				changed <- os.WriteFile(filepath.Join(rootPath, "file.php"), []byte("<?php echo 'updated during scan';"), 0644)
				return
			}
			select {
			case <-ctx.Done():
				changed <- ctx.Err()
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
	result, retry, err := scanner.scanOne(ctx, id, root, scope, key, "file.php", false)
	if err != nil || !retry || result.Reason != "file_changed" || result.SHA256 != "" {
		t.Fatalf("changed scan must be retried without a hash: %+v (%v)", result, err)
	}
	if err := <-changed; err != nil {
		t.Fatal(err)
	}
	scanner.options.Binary = actualWorker
	time.Sleep(1100 * time.Millisecond)
	watch.monitor.Rebuild = false
	watch.monitor.Poll(time.Now(), scope.stability(), nil)
	watch.monitor.Done("file.php")
	watch.monitor.Defer("file.php", time.Now())
	if err := scanner.tickWatch(ctx, id, watch); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	latest := observation("file.php")
	if latest.Result.Status != "inspected" || latest.Result.SHA256 == recovered.Result.SHA256 {
		t.Fatal("retried scan did not read the new stable content")
	}
}

func TestCatalogChangeReinspectsCachedObservation(t *testing.T) {
	worker := os.Getenv("HEEMALSCAN_TEST_WORKER_BIN")
	group := os.Getenv("HEEMALSCAN_TEST_CGROUP_PARENT")
	if worker == "" || group == "" {
		t.Skip("requires a Linux worker and disposable cgroup v2 subtree")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	work := t.TempDir()
	rootPath := filepath.Join(work, "root")
	if err := os.Mkdir(rootPath, 0755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(work, "state")
	store, err := OpenStore(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	spool, err := store.OpenSpool(ctx, agentlink.NewID())
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	root, identity, err := targetpath.OpenRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	content := "<?php echo 'katalog sintetis';"
	if err := os.WriteFile(filepath.Join(rootPath, "file.php"), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	scanner := NewScanner(spool, workerbox.Options{Binary: worker, Cgroup: group, UID: 65534, GID: 65534, DiskPath: dir,
		CPUPercent: 50, MemoryMiB: 512, Timeout: 6 * time.Second, DiskGiB: 1, DiskPercent: 1})
	scope := scanScope{approval: approval{Path: rootPath, Version: 1, Identity: identity},
		limits: agentlink.WorkerLimits{CPUPercent: 50, MemoryMiB: 512, TimeoutSeconds: 6, DiskGiB: 1, DiskPercent: 1,
			FileMiB: 100, ExpandedMiB: 500, Entries: 10000, Depth: 5, StabilitySeconds: 1, ReconcileHours: 24}}
	key, err := scanner.scanKey(scope, "quick")
	if err != nil {
		t.Fatal(err)
	}
	id := agentlink.NewID()
	latest := func() Observation {
		t.Helper()
		rows, err := spool.Observations(ctx, id, "file.php")
		if err != nil || len(rows) != 1 {
			t.Fatalf("observasi tidak tersimpan: %v", err)
		}
		return rows[0]
	}
	hasSignature := func(o Observation) bool {
		return o.Result.Analysis != nil && len(o.Result.Analysis.Findings) > 0 &&
			o.Result.Analysis.Findings[0].RuleID == detect.SignatureRuleID
	}
	if _, _, err := scanner.scanOne(ctx, id, root, scope, key, "file.php", false); err != nil {
		t.Fatal(err)
	}
	clean := latest()
	if hasSignature(clean) {
		t.Fatal("file tercatat cocok sebelum katalog dipasang")
	}
	scope.signatures, err = detect.ParseSignatures(strings.NewReader("HSSIG1 1.0.0\n" + clean.Result.SHA256 + " malware high fixture.family\n"))
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := scanner.scanKey(scope, "quick"); again != key {
		t.Fatal("katalog tidak boleh mengubah kunci cache seluruh target")
	}
	time.Sleep(1100 * time.Millisecond)
	if _, _, err := scanner.scanOne(ctx, id, root, scope, key, "file.php", true); err != nil {
		t.Fatal(err)
	}
	matched := latest()
	if !hasSignature(matched) || !matched.At.After(clean.At) || quarantineRule(matched.Result) != detect.SignatureRuleID {
		t.Fatalf("hash baru di katalog tidak memicu pemeriksaan ulang: %+v", matched.Result)
	}
	if _, _, err := scanner.scanOne(ctx, id, root, scope, key, "file.php", true); err != nil || !latest().At.Equal(matched.At) {
		t.Fatalf("hasil yang sudah sesuai katalog seharusnya memakai cache: %v", err)
	}
	scope.signatures = nil
	time.Sleep(1100 * time.Millisecond)
	if _, _, err := scanner.scanOne(ctx, id, root, scope, key, "file.php", true); err != nil {
		t.Fatal(err)
	}
	if revoked := latest(); hasSignature(revoked) || !revoked.At.After(matched.At) {
		t.Fatal("hash yang dicabut dari katalog masih tercatat")
	}
}
