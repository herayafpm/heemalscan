package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/herayafpm/heemalscan/internal/advisories"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/detect"
	"github.com/herayafpm/heemalscan/internal/inventory"
	"github.com/herayafpm/heemalscan/internal/jobs"
	"github.com/herayafpm/heemalscan/internal/uploads"
	"github.com/herayafpm/heemalscan/internal/vulnerabilities"
	"github.com/herayafpm/heemalscan/internal/workerbox"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestDashboardUploadsOverHTTPSWithPostgres(t *testing.T) {
	dsn := os.Getenv("HEEMALSCAN_TEST_DATABASE_URL")
	binary := os.Getenv("HEEMALSCAN_TEST_WORKER_BIN")
	group := os.Getenv("HEEMALSCAN_TEST_CGROUP_PARENT")
	if runtime.GOOS != "linux" || dsn == "" || binary == "" || group == "" {
		t.Skip("requires Linux worker, disposable cgroup and migrated PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var existing bool
	if err := pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM heemalscan.users)").Scan(&existing); err != nil || existing {
		t.Fatal("upload integration needs a disposable empty database")
	}
	authentication, err := auth.New(pool, bytes.Repeat([]byte{87}, 32))
	if err != nil {
		t.Fatal(err)
	}
	stage := t.TempDir()
	if err := os.Chmod(stage, 0700); err != nil {
		t.Fatal(err)
	}
	queue := jobs.New(pool)
	matcher := vulnerabilities.New(pool, func(context.Context) (time.Duration, error) { return 24 * time.Hour, nil })
	catalogSum := sha256.Sum256([]byte("<!doctype html><p>Fixture upload &amp; preview</p>"))
	catalog, err := detect.ParseSignatures(strings.NewReader(fmt.Sprintf("HSSIG1 1.0.0\n%x malware high fixture.upload\n", catalogSum)))
	if err != nil {
		t.Fatal(err)
	}
	upload, err := uploads.New(ctx, pool, uploads.Options{Staging: stage, FileMiB: 1, QuotaMiB: 8, AssessImage: matcher.AssessImage,
		Signatures: func(context.Context) (*detect.SignatureSet, error) { return catalog, nil }, Worker: workerbox.Options{
			Binary: binary, Cgroup: group, UID: 65534, GID: 65534, CPUPercent: 50, MemoryMiB: 512, Timeout: 10 * time.Second, DiskGiB: 1, DiskPercent: 1}})
	if err != nil {
		t.Fatal(err)
	}
	defer upload.Close()
	dashboard := httptest.NewTLSServer(New(fstest.MapFS{"index.html": {Data: []byte("dashboard fixture")}},
		Dependencies{Auth: authentication, Jobs: queue, Uploads: upload}))
	defer dashboard.Close()
	admin := fixtureClient(t, dashboard)
	bootstrap, err := authentication.IssueBootstrap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, codes, _ := setupAccount(t, admin, "upload.admin", bootstrap.Token)
	owner := valueOf[auth.Session](t, verifyFixture(admin, passwordChallenge(t, admin, "upload.admin"), "recovery_code", codes[0], 200))
	operator := enrollFixture(t, admin, owner.CSRFToken, "upload.operator", auth.Operator)
	viewer := enrollFixture(t, admin, owner.CSRFToken, "upload.viewer", auth.Viewer)
	viewerSession := valueOf[auth.Session](t, viewer.call("GET", apiAuth+"session", nil, "", 200))
	other := valueOf[auth.Session](t, operator.call("GET", apiAuth+"session", nil, "", 200))
	plain := fixtureClient(t, dashboard)
	plain.call("GET", "/api/v1/uploads", nil, "", 401)
	viewer.call("GET", "/api/v1/uploads", nil, "", 403)
	viewer.call("POST", "/api/v1/uploads", nil, viewerSession.CSRFToken, 403)
	admin.call("POST", "/api/v1/uploads", nil, "", 403)
	admin.call("POST", "/api/v1/uploads", map[string]string{}, owner.CSRFToken, 415)

	source := []byte("<!doctype html><p>Fixture upload &amp; preview</p>")
	first := submitUpload(t, ctx, admin, owner.CSRFToken, "markup<fixture>.html", source, false, 202)
	detail := "/api/v1/uploads/" + first.ID
	sum := sha256.Sum256(source)
	if first.Status != "queued" || first.SHA256 != hex.EncodeToString(sum[:]) || first.Size != int64(len(source)) {
		t.Fatalf("wrong queued response: %+v", first)
	}
	info, err := os.Stat(filepath.Join(stage, first.ID+".blob"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("blob must remain private")
	}
	for _, suffix := range []string{"", "/preview", "/blob"} {
		operator.call("GET", detail+suffix, nil, "", 404)
		plain.call("GET", detail+suffix, nil, "", 401)
	}
	for _, public := range []string{"/" + first.ID + ".blob", "/assets/" + first.ID + ".blob", "/uploads/" + first.ID + ".blob"} {
		plain.call("GET", public, nil, "", 404)
	}
	admin.call("GET", detail+"/preview", nil, "", 409)
	if done, err := upload.RunOnce(ctx); err != nil || !done {
		t.Fatalf("central worker: %v, %v", done, err)
	}
	checked := valueOf[uploads.Record](t, admin.call("GET", detail, nil, "", 200))
	if checked.Status != "partial" || checked.Result == nil || checked.Result.SHA256 != first.SHA256 ||
		checked.Result.Analysis == nil || checked.Result.Analysis.Status != "partial" {
		t.Fatalf("worker did not scan via the private descriptor: %+v", checked)
	}
	if findings := checked.Result.Analysis.Findings; len(findings) == 0 || findings[0].RuleID != detect.SignatureRuleID ||
		findings[0].Evidence.Code != "fixture.upload" || findings[0].Action != "quarantine_candidate" {
		t.Fatalf("katalog signature tidak diterapkan pada upload: %+v", findings)
	}
	preview := admin.call("GET", detail+"/preview", nil, "", 200)
	previewData := valueOf[uploads.Preview](t, preview)
	if previewData.Text != string(source) || previewData.Truncated || bytes.Contains(preview.body, []byte("<p>")) {
		t.Fatal("markup preview was not escaped as JSON text")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", dashboard.URL+detail+"/blob", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := admin.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	download, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	disp, attr, parseErr := mime.ParseMediaType(resp.Header.Get("Content-Disposition"))
	if err != nil || parseErr != nil || resp.StatusCode != 200 || !bytes.Equal(download, source) ||
		disp != "attachment" || attr["filename"] != first.Filename || resp.Header.Get("Content-Type") != "application/octet-stream" ||
		resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("owner download is not protected as a private attachment")
	}
	op := submitUpload(t, ctx, operator, other.CSRFToken, "owner.php", []byte("<?php echo 'fixture';"), false, 202)
	if first.TargetID == op.TargetID {
		t.Fatal("upload targets are not isolated by account")
	}
	admin.call("GET", "/api/v1/uploads/"+op.ID+"/blob", nil, "", 404)
	history := valueOf[uploads.Page](t, operator.call("GET", "/api/v1/uploads", nil, "", 200))
	if len(history.Items) != 1 || history.Items[0].ID != op.ID || history.MaxFileBytes != 1<<20 {
		t.Fatal("private upload list leaked another owner's record")
	}
	submitUpload(t, ctx, admin, owner.CSRFToken, "oversized.txt", make([]byte, (1<<20)+1), false, 413)
	submitUpload(t, ctx, admin, owner.CSRFToken, "extra.txt", []byte("fixture"), true, 400)
	cancelUploadFixture(t, ctx, pool, admin, owner.CSRFToken)
	files, err := os.ReadDir(stage)
	if err != nil || len(files) != 2 {
		t.Fatalf("interrupted or rejected upload left an untracked blob: %v", err)
	}
	var receiving int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM heemalscan.dashboard_uploads WHERE job_id IS NULL").Scan(&receiving); err != nil || receiving != 0 {
		t.Fatal("upload reservation survived recoverable request failure")
	}

	// Recover a central claim that expired after a prior worker stopped.
	if _, err := pool.Exec(ctx, "UPDATE heemalscan.jobs SET status='running' WHERE id=$1", op.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO heemalscan.job_attempts(job_id,attempt,lease_token_hash,lease_expires_at,started_at)
		VALUES($1,1,decode(repeat('a1',32),'hex'),clock_timestamp()-interval '1 minute',clock_timestamp()-interval '2 minutes')`, op.ID); err != nil {
		t.Fatal(err)
	}
	if err := queue.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "UPDATE heemalscan.jobs SET available_at=clock_timestamp()-interval '1 second' WHERE id=$1", op.ID); err != nil {
		t.Fatal(err)
	}
	if done, err := upload.RunOnce(ctx); err != nil || !done {
		t.Fatalf("reclaim upload: %v (%v)", done, err)
	}
	reclaimed := valueOf[uploads.Record](t, operator.call("GET", "/api/v1/uploads/"+op.ID, nil, "", 200))
	if reclaimed.Status != "completed" || reclaimed.Result == nil || reclaimed.Result.SHA256 != op.SHA256 {
		t.Fatal("stale claim did not recover")
	}
	var attempts int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM heemalscan.job_attempts WHERE job_id=$1", op.ID).Scan(&attempts); err != nil || attempts != 2 {
		t.Fatal("central lease did not preserve prior attempt")
	}

	var interrupted string
	if err := pool.QueryRow(ctx, `INSERT INTO heemalscan.dashboard_uploads(owner_id,target_id,filename,bytes_reserved,created_at)
		VALUES($1,$2,'stale.txt',128,clock_timestamp()-interval '6 minutes') RETURNING id::text`, owner.UserID, first.TargetID).
		Scan(&interrupted); err != nil {
		t.Fatal(err)
	}
	stalePath := filepath.Join(stage, interrupted+".blob")
	if err := os.WriteFile(stalePath, []byte("receiving-only fixture"), 0600); err != nil {
		t.Fatal(err)
	}

	if _, err := pool.Exec(ctx, `UPDATE heemalscan.dashboard_uploads SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, first.ID); err != nil {
		t.Fatal(err)
	}
	if err := upload.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	admin.call("GET", detail, nil, "", 404)
	if _, err := os.Stat(filepath.Join(stage, first.ID+".blob")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expired upload left a blob")
	}
	if _, err := os.Stat(stalePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("abandoned reservation left a partial blob")
	}
	inspectArchive := func(format string, data []byte, status string) (uploads.Result, []byte) {
		t.Helper()
		image := submitUpload(t, ctx, admin, owner.CSRFToken, format+".tar", data, false, 202)
		if done, err := upload.RunOnce(ctx); err != nil || !done {
			t.Fatalf("%s image upload: %v (%v)", format, done, err)
		}
		imagePath := "/api/v1/uploads/" + image.ID
		operator.call("GET", imagePath, nil, "", 404)
		response := admin.call("GET", imagePath, nil, "", 200)
		imageRecord := valueOf[uploads.Record](t, response)
		if imageRecord.Status != status || imageRecord.Result == nil || imageRecord.Result.SHA256 != image.SHA256 {
			t.Fatalf("%s image upload got job status %s, want %s with a persisted report", format, imageRecord.Status, status)
		}
		assertImageInspection(t, format, &imageRecord.Result.Result, response.body)
		return *imageRecord.Result, response.body
	}
	// The Python METADATA file has no supported heuristic language. Its package
	// evidence still contributes to the independent inventory and advisory report.
	before, _ := inspectArchive("docker_save", generatedImageArchive(t, "docker_save"), "partial")
	if report := before.ImageAdvisories; report == nil || report.Status != "partial" || len(report.Images) != 1 || report.Images[0].MatchCount != 0 {
		t.Fatalf("empty catalog should leave advisory coverage partial: %+v", report)
	}
	importFixtureAdvisory(t, ctx, pool, owner.Principal, "osv-pypi", "fixture-image", "CVE-2026-99999", "2.0")
	for _, item := range []struct{ format, state, fix string }{{"docker_save", "available", "2.0"}, {"oci_layout", "stale", ""}} {
		npmStatus, wantedMatches := "unavailable", 1
		if item.state == "stale" {
			if _, err := pool.Exec(ctx, `UPDATE heemalscan.advisory_sources SET last_success_at=clock_timestamp()-interval '25 hours' WHERE name='osv-pypi'`); err != nil {
				t.Fatal(err)
			}
			importFixtureAdvisory(t, ctx, pool, owner.Principal, "osv-npm", "@fixture/demo", "CVE-2026-99998", "1.0.1")
			npmStatus, wantedMatches = "available", 2
		}
		result, body := inspectArchive(item.format, generatedImageArchive(t, item.format), "partial")
		inventory := result.ImageArchive.Images[0].Inventory
		if inventory == nil || inventory.Coverage != "complete" || len(inventory.Packages) != 2 ||
			bytes.Contains(body, []byte("private-venv")) || bytes.Contains(body, []byte("private-app")) || bytes.Contains(body, []byte("private-distribution-placeholder")) {
			t.Fatalf("unexpected package inventory: %+v", inventory)
		}
		report := result.ImageAdvisories
		if report == nil || report.CheckedAt == nil || report.Status != "partial" || len(report.Catalog) != 2 ||
			report.Catalog[0] != (vulnerabilities.Catalog{Ecosystem: "PyPI", Status: item.state}) ||
			report.Catalog[1] != (vulnerabilities.Catalog{Ecosystem: "npm", Status: npmStatus}) ||
			len(report.Images) != 1 || report.Images[0].MatchCount != wantedMatches || len(report.Images[0].Matches) != wantedMatches {
			t.Fatalf("expected CVE with explicit catalog coverage: %+v", report)
		}
		hit := report.Images[0].Matches[wantedMatches-1]
		if hit.Advisory != "CVE-2026-99999" || hit.Package != "fixture-image" || hit.Status != "affected" || hit.Severity != "critical" ||
			len(hit.Versions) != 1 || hit.Versions[0] != "1.0" || hit.FixedVersion != item.fix {
			t.Fatalf("unexpected affected version or upgrade guidance: %+v", hit)
		}
		if wantedMatches == 2 {
			npm := report.Images[0].Matches[0]
			if npm.Ecosystem != "npm" || npm.Advisory != "CVE-2026-99998" || npm.Package != "@fixture/demo" || npm.Status != "affected" ||
				len(npm.Versions) != 1 || npm.Versions[0] != "1.0.0" || npm.FixedVersion != "1.0.1" {
				t.Fatalf("unexpected npm package result: %+v", npm)
			}
		}
	}
	for _, item := range []struct{ format, variable string }{{"docker_save", "HEEMALSCAN_TEST_DOCKER_SAVE"}, {"oci_layout", "HEEMALSCAN_TEST_OCI_ARCHIVE"}} {
		if os.Getenv(item.variable) != "" {
			inspectArchive(item.format, imageArchiveFixture(t, item.format), "completed")
		}
	}
	if _, err := pool.Exec(ctx, `WITH source AS (
		SELECT id FROM heemalscan.advisory_sources WHERE name='ubuntu-2604-oci'
	), dataset AS (
		INSERT INTO heemalscan.advisory_datasets(source_id,sha256,origin,data_at,record_count)
		SELECT id,decode(repeat('f1',32),'hex'),'online',clock_timestamp(),1 FROM source RETURNING id,source_id
	), revision AS (
		INSERT INTO heemalscan.advisory_revisions(source_id,external_id,source_revision,digest,aliases,affected,severity)
		SELECT id,'USN-99999-1','ubuntu-fixture',decode(repeat('e1',32),'hex'),ARRAY['CVE-2026-99996'],
		'[ { "package":{"ecosystem":"Ubuntu:26.04:LTS","name":"libfixture"},
		"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:2.0-1ubuntu0.26.04.10"}]}] } ]'::jsonb,
		'[{"type":"Ubuntu","score":"high"}]'::jsonb FROM source RETURNING id,source_id
	), association AS (
		INSERT INTO heemalscan.advisory_dataset_revisions(dataset_id,source_id,revision_id)
		SELECT d.id,d.source_id,r.id FROM dataset d JOIN revision r USING (source_id)
	) UPDATE heemalscan.advisory_sources s SET active_dataset_id=d.id,last_success_at=clock_timestamp()
	FROM dataset d WHERE d.source_id=s.id`); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		format, distro, version string
		want                    bool
	}{
		{"oci_layout", "ubuntu", "1:2.0-1ubuntu0.26.04.9", true},
		{"docker_save", "ubuntu", "1:2.0-1ubuntu0.26.04.10", false},
		{"docker_save", "debian", "1:2.0-1ubuntu0.26.04.9", false},
	} {
		release := []byte(fmt.Sprintf("ID=%s\nVERSION_ID=\"26.04\"\nVERSION_CODENAME=resolute\n", item.distro))
		dpkg := []byte(fmt.Sprintf("Package: libfixture\nStatus: hold ok installed\nArchitecture: amd64\nVersion: %s\n\n", item.version))
		result, _ := inspectArchive(item.format, generatedImageArchive(t, item.format,
			imageFixtureFile{"usr/share/doc/fixture/opaque.xz", []byte{0xfd, '7', 'z', 'X', 'Z', 0}},
			imageFixtureFile{inventory.ImageEtcOSRelease, release}, imageFixtureFile{inventory.ImageDpkgStatus, dpkg}), "partial")
		if result.ImageAdvisories == nil || len(result.ImageAdvisories.Images) != 1 || result.ImageArchive.Images[0].Inventory == nil {
			t.Fatalf("missing Ubuntu image assessment: %+v", result.ImageAdvisories)
		}
		if !slices.Contains(result.Analysis.Reasons, "inspection_incomplete") {
			t.Fatal("content coverage should reflect the opaque nested archive")
		}
		var pkg, hit bool
		for _, item := range result.ImageArchive.Images[0].Inventory.Packages {
			if item.Ecosystem == inventory.Ubuntu2604 && item.Name == "libfixture" && item.Architecture == "amd64" {
				pkg = true
			}
		}
		for _, match := range result.ImageAdvisories.Images[0].Matches {
			if match.Advisory == "USN-99999-1" {
				hit = true
				if match.Severity != "high" || match.RelatedCVECount != 1 || len(match.RelatedCVEs) != 1 ||
					match.RelatedCVEs[0] != "CVE-2026-99996" || match.Package != "libfixture" ||
					match.FixedVersion != "1:2.0-1ubuntu0.26.04.10" || len(match.Versions) != 1 || match.Versions[0] != item.version {
					t.Fatalf("incorrect Ubuntu fix evidence: %+v", match)
				}
			}
		}
		if pkg != (item.distro == "ubuntu") || hit != item.want {
			t.Fatalf("unexpected result for %s %s: inventory=%v, vulnerable=%v", item.distro, item.version, pkg, hit)
		}
	}
	submitUpload(t, ctx, admin, owner.CSRFToken, "boundary.bin", make([]byte, 1<<20), false, 202)
	submitUpload(t, ctx, admin, owner.CSRFToken, "waiting.txt", []byte("waiting"), false, 202)
	submitUpload(t, ctx, admin, owner.CSRFToken, "waiting2.txt", []byte("waiting"), false, 202)
	submitUpload(t, ctx, admin, owner.CSRFToken, "quota.txt", []byte("over concurrent quota"), false, 429)
}

func importFixtureAdvisory(t *testing.T, ctx context.Context, pool *pgxpool.Pool, actor auth.Principal, source, pkg, alias, fixed string) {
	t.Helper()
	feed, ok := advisories.Lookup(source)
	if !ok {
		t.Fatal("unknown fixture advisory source")
	}
	key, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UTC().Truncate(time.Second)
	var raw, signed bytes.Buffer
	archive := zip.NewWriter(&raw)
	file, err := archive.Create("TEST-IMAGE-1.json")
	if err != nil {
		t.Fatal(err)
	}
	rangeType := "ECOSYSTEM"
	if feed.Ecosystem == "npm" {
		rangeType = "SEMVER"
	}
	if _, err := fmt.Fprintf(file, `{"id":"TEST-IMAGE-1","modified":%q,"aliases":[%q],
		"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
		"affected":[{"package":{"ecosystem":%q,"name":%q},
		"ranges":[{"type":%q,"events":[{"introduced":"0"},{"fixed":%q}]}]}]}`, stamp.Format(time.RFC3339), alias, feed.Ecosystem, pkg, rangeType, fixed); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := advisories.WritePackage(ctx, &signed, &raw, signer, source, 1, stamp); err != nil {
		t.Fatal(err)
	}
	updater := advisories.New(pool, func(context.Context) (advisories.Settings, error) {
		return advisories.Settings{Interval: time.Hour, StaleAfter: 24 * time.Hour}, nil
	}, false, key)
	if err := updater.Import(ctx, actor, newCorrelationID(), &signed); err != nil {
		t.Fatal(err)
	}
}

func submitUpload(t *testing.T, ctx context.Context, client apiFixture, csrf, name string, data []byte, extra bool, expected int) uploads.Record {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("file", name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(data); err != nil {
		t.Fatal(err)
	}
	if extra {
		if err := form.WriteField("unexpected", "fixture"); err != nil {
			t.Fatal(err)
		}
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	// Keep Content-Length unknown so the per-file limit has to be enforced while reading.
	req, err := http.NewRequestWithContext(ctx, "POST", client.base+"/api/v1/uploads", struct{ io.Reader }{&body})
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", form.FormDataContentType())
	req.Header.Set("Origin", client.base)
	req.Header.Set("X-CSRF-Token", csrf)
	resp, err := client.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != expected {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("upload got HTTP %d, want %d: %s", resp.StatusCode, expected, raw)
	}
	var item uploads.Record
	if expected == 202 {
		if err := json.NewDecoder(resp.Body).Decode(&item); err != nil {
			t.Fatal(err)
		}
		if resp.Header.Get("Location") != "/api/v1/uploads/"+item.ID {
			t.Fatal("upload location missing")
		}
	}
	return item
}

func cancelUploadFixture(t *testing.T, ctx context.Context, pool *pgxpool.Pool, client apiFixture, csrf string) {
	t.Helper()
	work, stop := context.WithCancel(ctx)
	defer stop()
	input, output := io.Pipe()
	defer input.Close()
	defer output.Close()
	form := multipart.NewWriter(output)
	req, err := http.NewRequestWithContext(work, "POST", client.base+"/api/v1/uploads", input)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", form.FormDataContentType())
	req.Header.Set("Origin", client.base)
	req.Header.Set("X-CSRF-Token", csrf)
	done := make(chan error, 1)
	go func() {
		resp, err := client.client.Do(req)
		if resp != nil {
			resp.Body.Close()
		}
		done <- err
	}()
	part, err := form.CreateFormFile("file", "interrupted.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(part, strings.NewReader(strings.Repeat("x", 16*1024))); err != nil {
		t.Fatal(err)
	}
	awaitReceiving := func(expected int) {
		t.Helper()
		for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
			var count int
			if err := pool.QueryRow(ctx, "SELECT count(*) FROM heemalscan.dashboard_uploads WHERE job_id IS NULL").Scan(&count); err == nil && count == expected {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("receiving row count did not reach %d", expected)
	}
	awaitReceiving(1)
	stop()
	_ = output.Close()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("request was not interrupted: %v", err)
	}
	awaitReceiving(0)
}
