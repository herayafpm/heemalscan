//go:build linux && (amd64 || arm64)

package agentclient

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/detect"
)

func TestGitBlobCacheRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store, err := OpenStore(filepath.Join(t.TempDir(), "state"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	spool, err := store.OpenSpool(ctx, agentlink.NewID())
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	oid := strings.Repeat("a", 40)
	key := gitBlobCacheKey(oid, ".php", nil, nil)
	if _, ok := spool.cachedGitBlob(ctx, key); ok {
		t.Fatal("empty cache returned an entry")
	}
	entry := cachedGitBlob{
		SHA256: strings.Repeat("b", 64),
		Findings: []agentlink.GitScanFinding{{
			RuleID: "php.dynamic-request", RuleVersion: "1.2.0", Category: "backdoor",
			Severity: "high", Confidence: "medium", Line: 2,
		}},
	}
	spool.storeGitBlob(ctx, key, entry)
	got, ok := spool.cachedGitBlob(ctx, key)
	if !ok || got.SHA256 != entry.SHA256 || len(got.Findings) != 1 ||
		got.Findings[0].RuleID != entry.Findings[0].RuleID || got.Findings[0].Line != 2 {
		t.Fatalf("cachedGitBlob() = %+v, %v", got, ok)
	}
	if other := gitBlobCacheKey(oid, ".php", []byte(`{"rules":[]}`), nil); other == key {
		t.Fatal("cache key ignored rules payload")
	}
	signatures, err := detect.ParseSignatures(strings.NewReader("HSSIG1 1.2.0\n" +
		strings.Repeat("c", 64) + " malware high fixture.family\n"))
	if err != nil {
		t.Fatal(err)
	}
	if other := gitBlobCacheKey(oid, ".php", nil, signatures); other == key {
		t.Fatal("cache key ignored signature catalog")
	}
	spool.storeGitBlob(ctx, key, cachedGitBlob{SHA256: "invalid"})
	if got, ok := spool.cachedGitBlob(ctx, key); !ok || got.SHA256 != entry.SHA256 {
		t.Fatal("invalid cache write replaced a valid entry")
	}
}
