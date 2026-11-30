package advisories

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type fixtureTransport func(*http.Request) (*http.Response, error)

func (f fixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestIndependentAdvisoryPromotionsWithPostgres(t *testing.T) {
	dsn := os.Getenv("HEEMALSCAN_TEST_ADVISORY_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires a disposable migrated PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var count int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM heemalscan.advisory_datasets").Scan(&count); err != nil || count != 0 {
		t.Fatal("test needs an empty advisory database")
	}
	policy := Settings{Interval: time.Hour, StaleAfter: 24 * time.Hour}
	s := New(pool, func(context.Context) (Settings, error) { return policy, nil }, true, nil)
	if err := s.RequireSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Status(ctx); err != nil {
		t.Fatal(err)
	}
	record := sampleAdvisory
	archive := fixtureArchive(t, map[string]string{"TEST-2026-1.json": record})
	npmArchive := fixtureArchive(t, map[string]string{"TEST-NPM-1.json": `{"id":"TEST-NPM-1","modified":"2026-03-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"@fixture/demo"},"versions":["1.0.0"]}]}`})
	code := http.StatusOK
	pyRequests := 0
	conditional := ""
	s.client.Transport = fixtureTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "storage.googleapis.com" || r.URL.RawQuery != "" {
			t.Fatal("advisory updater requested an unexpected host or query")
		}
		out := &http.Response{StatusCode: code, Header: http.Header{"Etag": {`"revision"`}},
			Body: io.NopCloser(bytes.NewReader(archive)), ContentLength: int64(len(archive))}
		if strings.Contains(r.URL.Path, "/npm/") {
			out.Body, out.ContentLength = io.NopCloser(bytes.NewReader(npmArchive)), int64(len(npmArchive))
		} else if strings.Contains(r.URL.Path, "/PyPI/") {
			pyRequests++
			out.StatusCode = http.StatusTooManyRequests
			out.Header.Set("Retry-After", "7200")
		} else {
			conditional = r.Header.Get("If-None-Match")
		}
		return out, nil
	})
	refresh := func() error { return s.refresh(ctx, sources[0], policy) }
	status := func(name string) SourceStatus {
		t.Helper()
		result, err := s.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range result.Sources {
			if item.Name == name {
				return item
			}
		}
		t.Fatalf("missing source %s", name)
		return SourceStatus{}
	}
	if err := refresh(); err != nil {
		t.Fatal(err)
	}
	initial := status("osv-packagist").ActiveID
	if initial == "" {
		t.Fatal("first dataset was not activated")
	}
	if err := s.refresh(ctx, sources[1], policy); err == nil {
		t.Fatal("rate limit did not produce a source failure")
	}
	if err := s.refresh(ctx, sources[1], policy); err != nil || pyRequests != 1 {
		t.Fatal("the second request bypassed scheduled retry")
	}
	npm, _ := Lookup("osv-npm")
	if err := s.refresh(ctx, npm, policy); err != nil {
		t.Fatal(err)
	}
	if source := status(npm.Name); source.ActiveID == "" || source.Stale || len(source.Datasets) != 1 || source.Datasets[0].RecordCount != 1 {
		t.Fatalf("npm dataset was not activated: %+v", source)
	}
	pypi := status("osv-pypi")
	if status("osv-packagist").ActiveID != initial || pypi.LastError != "upstream_limited" ||
		pypi.NextCheck == nil || pypi.NextCheck.Before(time.Now().Add(119*time.Minute)) {
		t.Fatalf("source independence or Retry-After failed: %+v", pypi)
	}
	due := func() {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE heemalscan.advisory_sources SET next_check_at=NULL WHERE name='osv-packagist'`); err != nil {
			t.Fatal(err)
		}
	}
	due()
	code = http.StatusNotModified
	if err := refresh(); err != nil || conditional != `"revision"` || status("osv-packagist").ActiveID != initial {
		t.Fatalf("conditional request changed the dataset: %v %s", err, conditional)
	}
	due()
	code = http.StatusOK
	record = strings.Replace(record, `"summary":`, `"withdrawn":"2026-03-02T00:00:00Z","summary":`, 1)
	record = strings.Replace(record, "1.2.3", "1.2.4", 1)
	archive = fixtureArchive(t, map[string]string{"TEST-2026-1.json": record})
	if err := refresh(); err != nil {
		t.Fatal(err)
	}
	revised := status("osv-packagist").ActiveID
	var withdrawn time.Time
	if err := pool.QueryRow(ctx, `SELECT withdrawn_at FROM heemalscan.active_advisory_revisions WHERE external_id='TEST-2026-1'`).
		Scan(&withdrawn); err != nil || revised == initial {
		t.Fatalf("withdrawal did not activate: %v", err)
	}
	due()
	archive = fixtureArchive(t, map[string]string{"TEST-2026-2.json": `{"id":"invalid"}`, "TEST-2026-1.json": record})
	if err := refresh(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("malformed advisory passed staging: %v", err)
	}
	current := status("osv-packagist")
	if current.ActiveID != revised || len(current.Datasets) != 2 ||
		current.LastError != "invalid_archive" || status("osv-pypi").LastError != "upstream_limited" {
		t.Fatalf("a failed staging attempt changed active data: %+v", current)
	}
}

func TestOfficialOSVRefreshWithPostgres(t *testing.T) {
	dsn := os.Getenv("HEEMALSCAN_TEST_ADVISORY_DATABASE_URL")
	selection := os.Getenv("HEEMALSCAN_TEST_ONLINE_ADVISORIES")
	if dsn == "" || selection == "" {
		t.Skip("requires explicit network validation and a disposable PostgreSQL database")
	}
	feeds := sources
	if selection != "1" {
		feed, ok := Lookup(selection)
		if !ok {
			t.Fatal("unknown upstream advisory source")
		}
		feeds = []Source{feed}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(len(feeds))*attemptTimeout)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var count int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM heemalscan.advisory_datasets").Scan(&count); err != nil || count != 0 {
		t.Fatal("test needs an empty advisory database")
	}
	policy := Settings{Interval: time.Hour, StaleAfter: 24 * time.Hour}
	service := New(pool, func(context.Context) (Settings, error) { return policy, nil }, true, nil)
	defer service.client.CloseIdleConnections()
	for _, feed := range feeds {
		if err := service.refresh(ctx, feed, policy); err != nil {
			t.Fatalf("%s rejected the upstream dataset: %v", feed.Name, err)
		}
	}
	status, err := service.Status(ctx)
	if err != nil || len(status.Sources) != len(sources) {
		t.Fatalf("source status: %v", err)
	}
	for _, source := range status.Sources {
		if selection != "1" && source.Name != selection {
			continue
		}
		if source.ActiveID == "" || len(source.Datasets) != 1 || source.Datasets[0].RecordCount == 0 {
			t.Fatalf("source not activated: %+v", source)
		}
		t.Logf("%s activated %d records", source.Name, source.Datasets[0].RecordCount)
	}
}
