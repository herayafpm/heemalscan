package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/advisories"
)

func exerciseAdvisoryAPI(t *testing.T, ctx context.Context, admin, viewer apiFixture, csrf, viewerCSRF string, private ed25519.PrivateKey) {
	const statusPath = "/api/v1/advisories/sources"
	const importPath = "/api/v1/update-packages/import"
	const sourcePath = statusPath + "/osv-pypi"
	send := func(client apiFixture, payload []byte, token, origin string, want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, client.base+importPath, bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Origin", origin)
		req.Header.Set("X-CSRF-Token", token)
		response, err := client.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		if response.StatusCode != want {
			t.Fatalf("import status %d, want %d: %s", response.StatusCode, want, body)
		}
	}
	build := func(serial int64, version string) []byte {
		t.Helper()
		var raw, signed bytes.Buffer
		w := zip.NewWriter(&raw)
		f, err := w.Create("TEST-PYPI-1.json")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprintf(f, `{"id":"TEST-PYPI-1","modified":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"PyPI","name":"test-fixture"},"versions":[%q]}]}`, version); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if err := advisories.WritePackage(ctx, &signed, &raw, private, "osv-pypi", serial, time.Now().Add(-48*time.Hour)); err != nil {
			t.Fatal(err)
		}
		return signed.Bytes()
	}
	state := func(client apiFixture) advisories.SourceStatus {
		t.Helper()
		result := valueOf[advisories.Status](t, client.call("GET", statusPath, nil, "", 200))
		if result.Online || !result.OfflineImport || len(result.Sources) != len(advisories.SourceNames(true)) {
			t.Fatalf("unexpected advisory status %+v", result)
		}
		if npm := advisorySource(t, result, "osv-npm"); npm.Ecosystem != "npm" || npm.ActiveID != "" {
			t.Fatalf("npm source should start inactive: %+v", npm)
		}
		return advisorySource(t, result, "osv-pypi")
	}
	first, second := build(1, "1.0.0"), build(2, "1.0.1")
	send(viewer, first, viewerCSRF, viewer.base, 403)
	send(admin, first, "", admin.base, 403)
	send(admin, first, csrf, "https://fixture.invalid", 403)
	send(admin, first, csrf, admin.base, 204)
	old := state(viewer)
	if old.ActiveID == "" || !old.Stale || len(old.Datasets) != 1 {
		t.Fatalf("offline age or promotion missing: %+v", old)
	}
	bad := bytes.Clone(second)
	bad[len(bad)-1] ^= 1
	send(admin, bad, csrf, admin.base, 422)
	if s := state(admin); s.ActiveID != old.ActiveID || len(s.Datasets) != 1 {
		t.Fatal("invalid signed package changed the active dataset")
	}
	send(admin, second, csrf, admin.base, 204)
	newer := state(admin)
	if newer.ActiveID == old.ActiveID || len(newer.Datasets) != 2 {
		t.Fatal("new offline dataset was not activated")
	}
	r := advisories.RollbackInput{DatasetID: old.ActiveID, ExpectedActiveID: newer.ActiveID}
	viewer.call("POST", sourcePath+"/rollback", r, viewerCSRF, 403)
	admin.call("POST", sourcePath+"/rollback", r, csrf, 204)
	if s := state(admin); s.ActiveID != old.ActiveID || !s.Paused {
		t.Fatalf("rollback did not restore and pause: %+v", s)
	}
	send(admin, second, csrf, admin.base, 204)
	send(admin, first, csrf, admin.base, 409)
	if s := state(admin); s.ActiveID != old.ActiveID || len(s.Datasets) != 2 {
		t.Fatal("offline replay reverted an explicit rollback")
	}
	admin.call("POST", sourcePath+"/resume", nil, csrf, 204)
	if s := state(admin); s.Paused {
		t.Fatal("source remained paused after resume")
	}
}

func advisorySource(t *testing.T, status advisories.Status, name string) advisories.SourceStatus {
	t.Helper()
	for _, source := range status.Sources {
		if source.Name == name {
			return source
		}
	}
	t.Fatalf("advisory source %s is missing", name)
	return advisories.SourceStatus{}
}
