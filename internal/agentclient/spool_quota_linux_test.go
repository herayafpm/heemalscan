package agentclient

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSpoolQuotaApplication(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	directory := filepath.Join(t.TempDir(), "state")
	store, err := OpenStore(directory, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	spool, err := store.OpenSpoolWithQuota(ctx, "11111111-1111-4111-8111-111111111111", 16)
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	if spool.pageSize <= 0 || int64(16)*1024*1024%spool.pageSize != 0 {
		t.Fatalf("unexpected spool page size %d", spool.pageSize)
	}
	if got := spoolQuotaPages(t, spool); got*spool.pageSize > 16*1024*1024 {
		t.Fatalf("initial spool quota = %d bytes, want at most 16 MiB", got*spool.pageSize)
	}
	if err := spool.SetQuotaMiB(ctx, 32); err != nil {
		t.Fatal(err)
	}
	if got := spoolQuotaPages(t, spool); got*spool.pageSize > 32*1024*1024 || got*spool.pageSize <= 16*1024*1024 {
		t.Fatalf("updated spool quota = %d bytes, want above 16 MiB and at most 32 MiB", got*spool.pageSize)
	}
	if err := spool.SetQuotaMiB(ctx, 15); err == nil {
		t.Fatal("SetQuotaMiB accepted quota below minimum")
	}
	if _, err := store.OpenSpoolWithQuota(ctx, "11111111-1111-4111-8111-111111111112", 65537); err == nil {
		t.Fatal("OpenSpoolWithQuota accepted quota above maximum")
	}
}

func spoolQuotaPages(t *testing.T, spool *Spool) int64 {
	t.Helper()
	var pages int64
	if err := spool.db.QueryRowContext(context.Background(), "PRAGMA max_page_count").Scan(&pages); err != nil || pages <= 0 {
		t.Fatalf("PRAGMA max_page_count = %d, %v", pages, err)
	}
	return pages
}
