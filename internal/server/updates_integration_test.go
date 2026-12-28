package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"github.com/herayafpm/heemalscan/internal/advisories"
	"github.com/herayafpm/heemalscan/internal/agentclient"
	"github.com/herayafpm/heemalscan/internal/agents"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/filepipe"
	"github.com/herayafpm/heemalscan/internal/licensing"
	"github.com/herayafpm/heemalscan/internal/updatepkg"
	"github.com/herayafpm/heemalscan/internal/workerbox"
	"github.com/jackc/pgx/v5/pgxpool"
)

const updatePath = "/api/v1/updates"

func updateRules(version string) []byte {
	hash := sha256.Sum256([]byte("fixture diagnostic\n"))
	return []byte(fmt.Sprintf(`{"schema_version":1,"version":%q,"rules":[{"id":"fixture.update","kind":"sha256","category":"diagnostic",
	"severity":"low","confidence":"low","action":"review","evidence":"fixture","sha256":"%x"}]}`, version, hash))
}

func updateCatalog(version string) []byte {
	hash := sha256.Sum256([]byte("fixture catalog malware\n"))
	return []byte(fmt.Sprintf("HSSIG1 %s\n%x malware high fixture.family\n", version, hash))
}

// exerciseDeliveredSignatures memeriksa katalog sampai di agent, tidak diganti tanpa hak lisensi,
// dihapus saat pusat menonaktifkannya, dan kembali saat versi lama dipilih ulang.
func exerciseDeliveredSignatures(t *testing.T, ctx context.Context, work string, admin apiFixture, csrf string, state agentclient.State, key ed25519.PrivateKey) {
	t.Helper()
	admin.test = t
	dir := filepath.Join(work, "signature-cache")
	store, err := agentclient.OpenStore(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	spool, err := store.OpenSpool(ctx, state.AgentID)
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	m := updatepkg.Manifest{Kind: "signatures", Channel: "malware-hashes", Version: "2026.11.30", Serial: 1, MinimumEngine: "0.1.0-dev",
		ReleasedAt: time.Now().UTC().Add(-time.Minute).Truncate(time.Second).Format(time.RFC3339), Provenance: "fixture/catalog", KeyID: "update"}
	first := signedUpdate(t, ctx, m, key, updateCatalog(m.Version))
	uploadUpdate(t, admin, csrf, first, 201)
	selected := func() updatepkg.Record {
		for _, item := range valueOf[struct {
			Items []updatepkg.Record `json:"items"`
		}](t, admin.call("GET", updatePath, nil, "", 200)).Items {
			if item.Manifest.Kind == "signatures" && item.Manifest.Serial == m.Serial {
				return item
			}
		}
		t.Fatal("katalog tidak tercantum")
		return updatepkg.Record{}
	}
	a := selected()
	assertLocal := func(want []byte, st agentclient.State) {
		t.Helper()
		if _, err := agentclient.RunJobs(ctx, spool, st); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(dir, "signatures.hsupdate"))
		if want == nil {
			if !os.IsNotExist(err) {
				t.Fatalf("katalog lokal seharusnya dihapus: %v", err)
			}
			return
		}
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("katalog lokal tidak sesuai pilihan pusat: %v", err)
		}
	}
	assertLocal(first, state)
	m.Version, m.Serial = "2026.12.1", 2
	second := signedUpdate(t, ctx, m, key, updateCatalog(m.Version))
	uploadUpdate(t, admin, csrf, second, 201)
	b := selected()
	unentitled := state
	unentitled.Entitlement = nil
	assertLocal(first, unentitled)
	assertLocal(second, state)
	admin.call("POST", updatePath+"/rollback", updatepkg.Rollback{Kind: "signatures", Channel: "malware-hashes", Expected: b.ID}, csrf, 204)
	assertLocal(nil, state)
	admin.call("POST", updatePath+"/rollback", updatepkg.Rollback{Kind: "signatures", Channel: "malware-hashes", Target: a.ID}, csrf, 204)
	assertLocal(first, state)
	admin.call("POST", updatePath+"/rollback", updatepkg.Rollback{Kind: "software", Channel: "agent-linux-amd64", Expected: a.ID}, csrf, 400)
}

func exerciseDeliveredRules(t *testing.T, ctx context.Context, work string, admin apiFixture, csrf string, state agentclient.State, key ed25519.PrivateKey) {
	t.Helper()
	admin.test = t
	dir := filepath.Join(work, "rule-cache")
	store, err := agentclient.OpenStore(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	spool, err := store.OpenSpool(ctx, state.AgentID)
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	db, err := sql.Open("sqlite", filepath.Join(dir, "queue.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	m := updatepkg.Manifest{Kind: "rules", Channel: "baseline", Version: "2.0.0", Serial: 1, MinimumEngine: "0.1.0-dev",
		ReleasedAt: time.Now().UTC().Add(-time.Minute).Truncate(time.Second).Format(time.RFC3339), Provenance: "fixture/agent", KeyID: "update"}
	uploadUpdate(t, admin, csrf, signedUpdate(t, ctx, m, key, updateRules(m.Version)), 201)
	top := func() updatepkg.Record {
		return valueOf[struct {
			Items []updatepkg.Record `json:"items"`
		}](t, admin.call("GET", updatePath, nil, "", 200)).Items[0]
	}
	a := top()
	assertLocal := func(serial int, st agentclient.State) {
		t.Helper()
		if _, err := agentclient.RunJobs(ctx, spool, st); err != nil {
			t.Fatal(err)
		}
		var selected int
		if err := db.QueryRowContext(ctx, `SELECT COALESCE(max(serial),0) FROM installed_rules WHERE active=1`).Scan(&selected); err != nil || selected != serial {
			t.Fatalf("local selected revision = %d, want %d: %v", selected, serial, err)
		}
	}
	assertLocal(1, state)
	m.Version, m.Serial = "2.1.0", 2
	uploadUpdate(t, admin, csrf, signedUpdate(t, ctx, m, key, updateRules(m.Version)), 201)
	b := top()
	unentitled := state
	unentitled.Entitlement = nil
	assertLocal(1, unentitled)
	admin.call("POST", updatePath+"/rollback", updatepkg.Rollback{Kind: "rules", Channel: "baseline", Expected: b.ID}, csrf, 204)
	assertLocal(0, unentitled)
	admin.call("POST", updatePath+"/rollback", updatepkg.Rollback{Kind: "rules", Channel: "baseline", Target: a.ID}, csrf, 204)
	assertLocal(1, unentitled)
}

func signedUpdate(t *testing.T, ctx context.Context, m updatepkg.Manifest, key ed25519.PrivateKey, payload []byte) []byte {
	t.Helper()
	var output bytes.Buffer
	if err := updatepkg.Write(ctx, &output, bytes.NewReader(payload), m, key, time.Now()); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func uploadUpdate(t *testing.T, client apiFixture, csrf string, body []byte, want int) {
	t.Helper()
	req, err := http.NewRequest("POST", client.base+updatePath+"/import", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Origin", client.base)
	req.Header.Set("X-CSRF-Token", csrf)
	response, err := client.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != want {
		data, _ := io.ReadAll(response.Body)
		t.Fatalf("update import got %d, wanted %d: %s", response.StatusCode, want, data)
	}
}

func TestSignedUpdatesOverHTTPSWithPostgres(t *testing.T) {
	dsn := os.Getenv("HEEMALSCAN_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires a disposable migrated database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	work := t.TempDir()
	pki := filepath.Join(work, "pki")
	if err := agents.GeneratePKI(pki); err != nil {
		t.Fatal(err)
	}
	license := newLicenseFixture(t, ctx, pool, work, pki)
	account, err := auth.New(pool, bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := account.IssueBootstrap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	one, old, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	two, newKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	advice := advisories.New(pool, func(context.Context) (advisories.Settings, error) {
		return advisories.Settings{Interval: time.Hour, StaleAfter: 24 * time.Hour}, nil
	}, false, nil)
	manager, err := updatepkg.NewService(ctx, pool, "0.1.0-dev", map[string]ed25519.PublicKey{"old": one, "new": two}, license.customer, advice)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(New(
		fstest.MapFS{"index.html": {Data: []byte("<title>HeemalScan</title>")}},
		Dependencies{Auth: account, Advisories: advice, Licenses: license.customer, Packages: manager}))
	defer server.Close()
	admin := fixtureClient(t, server)
	_, codes, _ := setupAccount(t, admin, "updates.admin", token.Token)
	session := valueOf[auth.Session](t, verifyFixture(admin, passwordChallenge(t, admin, "updates.admin"), "recovery_code", codes[0], 200))
	viewer := enrollFixture(t, admin, session.CSRFToken, "updates.viewer", auth.Viewer)
	viewer.call("GET", updatePath, nil, "", 403)
	csrf := session.CSRFToken
	now := time.Now().UTC().Truncate(time.Second)
	const serialDate = time.RFC3339
	release := now.Add(-96 * time.Hour).Format(serialDate)
	manifest := updatepkg.Manifest{Kind: "rules", Channel: "baseline", Version: "2.0.0", Serial: 1, ReleasedAt: release,
		MinimumEngine: "0.1.0-dev", Provenance: "fixture/r0", KeyID: "old"}
	first := signedUpdate(t, ctx, manifest, old, updateRules("2.0.0"))
	uploadUpdate(t, admin, csrf, first, 403)
	issued := now.Add(-10 * 24 * time.Hour).Format(serialDate)
	licenseDoc, err := licensing.SignLicense(licensing.Claims{Version: licensing.Version, Plan: licensing.Perpetual,
		LicenseID: "12000000-0000-4000-8000-000000000001", Revision: 1, CustomerID: "fixture", Binding: license.binding,
		IssuedAt: issued, ValidFrom: issued, UpdatesUntil: now.Add(-48 * time.Hour).Format(serialDate), MaxAgents: 3,
		Features: []string{"paid_advisories", "paid_rules", "paid_software"}, KeyID: "fixture"}, license.signing)
	if err != nil {
		t.Fatal(err)
	}
	uploadLicense(t, admin, "/api/v1/licenses/import", csrf, licenseDoc, 201)
	uploadUpdate(t, admin, "", first, 403)
	uploadUpdate(t, admin, csrf, first, 201)
	read := func() []updatepkg.Record {
		return valueOf[struct {
			Items []updatepkg.Record `json:"items"`
		}](t, admin.call("GET", updatePath, nil, "", 200)).Items
	}
	a := read()[0]
	assertRules := func(version string) {
		t.Helper()
		rules, err := manager.Rules(ctx)
		if err != nil || !bytes.Equal(rules, updateRules(version)) {
			t.Fatalf("effective rules should be %s: %v", version, err)
		}
	}
	assertRules("2.0.0")
	manifest.Serial, manifest.Version, manifest.KeyID = 2, "2.1.0", "new"
	second := signedUpdate(t, ctx, manifest, newKey, updateRules("2.1.0"))
	damaged := bytes.Clone(second)
	damaged[len(damaged)-3] ^= 1
	uploadUpdate(t, admin, csrf, damaged, 422)
	badEngine := manifest
	badEngine.MinimumEngine = "0.1.0"
	uploadUpdate(t, admin, csrf, signedUpdate(t, ctx, badEngine, newKey, updateRules("2.1.0")), 409)
	newer := manifest
	newer.ReleasedAt = now.Add(-time.Hour).Format(serialDate)
	uploadUpdate(t, admin, csrf, signedUpdate(t, ctx, newer, newKey, updateRules("2.1.0")), 403)
	assertRules("2.0.0")
	uploadUpdate(t, admin, csrf, second, 201)
	b := read()[0]
	if b.Manifest.KeyID != "new" || !b.Active {
		t.Fatalf("rotation did not activate: %+v", b)
	}
	assertRules("2.1.0")
	if _, err := pool.Exec(ctx, `UPDATE heemalscan.installed_update_packages SET envelope=$1 WHERE id=$2`, damaged, b.ID); err != nil {
		t.Fatal(err)
	}
	assertRules("2.0.0")
	if _, err := pool.Exec(ctx, `UPDATE heemalscan.installed_update_packages SET envelope=$1 WHERE id=$2`, second, b.ID); err != nil {
		t.Fatal(err)
	}
	admin.call("POST", updatePath+"/rollback", updatepkg.Rollback{Kind: "rules", Channel: "baseline", Expected: b.ID, Target: a.ID}, csrf, 204)
	uploadUpdate(t, admin, csrf, second, 201)
	assertRules("2.0.0")
	exerciseRuleWorker(t, ctx, work, manager)

	if set, err := manager.Signatures(ctx); err != nil || set != nil {
		t.Fatalf("katalog belum dipilih: %v %v", set, err)
	}
	catalog := updatepkg.Manifest{Kind: "signatures", Channel: "malware-hashes", Version: "2026.11.30", Serial: 1, ReleasedAt: release,
		MinimumEngine: "0.1.0-dev", Provenance: "fixture/catalog", KeyID: "new"}
	catalogPackage := signedUpdate(t, ctx, catalog, newKey, updateCatalog(catalog.Version))
	uploadUpdate(t, admin, csrf, catalogPackage, 201)
	catalogHash := sha256.Sum256([]byte("fixture catalog malware\n"))
	set, err := manager.Signatures(ctx)
	if err != nil || set == nil {
		t.Fatalf("katalog terpilih tidak terbaca: %v", err)
	}
	if finding, ok := set.Match(fmt.Sprintf("%x", catalogHash)); !ok || finding.Action != "quarantine_candidate" {
		t.Fatalf("katalog tidak mencocokkan hash: %+v", finding)
	}
	if again, _ := manager.Signatures(ctx); again != set {
		t.Fatal("katalog yang sama diurai ulang")
	}
	var catalogID string
	for _, item := range read() {
		if item.Manifest.Kind == "signatures" && item.Active {
			catalogID = item.ID
		}
	}
	viewer.call("POST", updatePath+"/rollback", updatepkg.Rollback{Kind: "signatures", Channel: "malware-hashes", Expected: catalogID}, csrf, 403)
	admin.call("POST", updatePath+"/rollback", updatepkg.Rollback{Kind: "signatures", Channel: "malware-hashes", Expected: catalogID}, csrf, 204)
	if set, err := manager.Signatures(ctx); err != nil || set != nil {
		t.Fatalf("katalog yang dinonaktifkan masih dipakai: %v", err)
	}
	admin.call("POST", updatePath+"/rollback", updatepkg.Rollback{Kind: "signatures", Channel: "malware-hashes", Target: catalogID}, csrf, 204)
	if set, err := manager.Signatures(ctx); err != nil || set == nil {
		t.Fatalf("katalog tidak aktif kembali: %v", err)
	}
	tamperedCatalog := bytes.Clone(catalogPackage)
	tamperedCatalog[len(tamperedCatalog)-3] ^= 1
	if _, err := pool.Exec(ctx, `UPDATE heemalscan.installed_update_packages SET envelope=$1 WHERE id=$2`, tamperedCatalog, catalogID); err != nil {
		t.Fatal(err)
	}
	if set, err := manager.Signatures(ctx); err == nil || set != nil {
		t.Fatal("cache katalog menutupi amplop yang dirusak di database")
	}
	if _, err := pool.Exec(ctx, `UPDATE heemalscan.installed_update_packages SET envelope=$1 WHERE id=$2`, catalogPackage, catalogID); err != nil {
		t.Fatal(err)
	}
	if set, err := manager.Signatures(ctx); err != nil || set == nil {
		t.Fatalf("katalog asli tidak terbaca lagi: %v", err)
	}

	advisory := updatepkg.Manifest{Kind: "advisory", Channel: "osv-npm", Version: "1.0.0", Serial: 1, ReleasedAt: release,
		DataAt: release, MinimumEngine: "0.1.0-dev", Provenance: "fixture/data", KeyID: "new"}
	var archive bytes.Buffer
	z := zip.NewWriter(&archive)
	member, err := z.Create("TEST-UPDATE-1.json")
	if err != nil {
		t.Fatal(err)
	}
	_, err = fmt.Fprintf(member, `{"id":"TEST-UPDATE-1","modified":%q,"affected":[{"package":{"ecosystem":"npm","name":"@fixture/demo"},"versions":["1.0.0"]}]}`, release)
	if err != nil {
		t.Fatal(err)
	}
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	uploadUpdate(t, admin, csrf, signedUpdate(t, ctx, advisory, newKey, archive.Bytes()), 201)
	status, err := advice.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	npm := advisorySource(t, status, advisory.Channel)
	if len(npm.Datasets) != 1 || npm.Datasets[0].UpdateManifest == nil {
		t.Fatalf("signed data did not reach the current advisory catalog: %+v", status)
	}
	oldDataset := npm.ActiveID
	archive.Reset()
	z = zip.NewWriter(&archive)
	member, err = z.Create("TEST-UPDATE-2.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = fmt.Fprintf(member, `{"id":"TEST-UPDATE-2","modified":%q,"affected":[{"package":{"ecosystem":"npm","name":"@fixture/demo"},"versions":["1.1.0"]}]}`, release); err != nil {
		t.Fatal(err)
	}
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	advisory.Version, advisory.Serial = "1.1.0", 2
	uploadUpdate(t, admin, csrf, signedUpdate(t, ctx, advisory, newKey, archive.Bytes()), 201)
	status, err = advice.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	admin.call("POST", "/api/v1/advisories/sources/osv-npm/rollback",
		advisories.RollbackInput{DatasetID: oldDataset, ExpectedActiveID: advisorySource(t, status, advisory.Channel).ActiveID}, csrf, 204)
	status, err = advice.Status(ctx)
	if err != nil || advisorySource(t, status, advisory.Channel).ActiveID != oldDataset {
		t.Fatalf("dataset rollback failed: %v", err)
	}

	software := updatepkg.Manifest{Kind: "software", Channel: "agent-linux-amd64", Version: "0.1.0", Serial: 1, ReleasedAt: release,
		MinimumEngine: "0.1.0-dev", Provenance: "fixture/software", KeyID: "new"}
	deb := fixtureDeb(t)
	packageBytes := signedUpdate(t, ctx, software, newKey, deb)
	uploadUpdate(t, admin, csrf, packageBytes, 201)
	var candidate updatepkg.Record
	for _, item := range read() {
		if item.Manifest.Kind == "software" {
			candidate = item
		}
	}
	if !candidate.Active {
		t.Fatal("verified software candidate was not staged")
	}
	got := admin.call("GET", updatePath+"/"+candidate.ID+"/download", nil, "", 200)
	if !bytes.Equal(got.body, packageBytes) {
		t.Fatal("software download changed the signed artifact")
	}
	revocation, err := licensing.SignRevocation(licensing.Revocation{
		Version: licensing.Version, LicenseID: "12000000-0000-4000-8000-000000000001", Binding: license.binding,
		ThroughRevision: 1, RevokedAt: now.Format(serialDate), Reason: "revoked", KeyID: "fixture",
	}, license.signing)
	if err != nil {
		t.Fatal(err)
	}
	uploadLicense(t, admin, "/api/v1/licenses/revocations", csrf, revocation, 201)
	admin.call("GET", updatePath+"/"+candidate.ID+"/download", nil, "", 403)
	assertRules("2.0.0")
}

func fixtureDeb(t *testing.T) []byte {
	t.Helper()
	var out bytes.Buffer
	out.WriteString("!<arch>\n")
	for _, entry := range []struct{ name, body string }{{"debian-binary", "2.0\n"}, {"control.tar", "control framing"}, {"data.tar", "data framing"}} {
		_, err := fmt.Fprintf(&out, "%-16s%-12d%-6d%-6d%-8d%-10d`\n", entry.name, 0, 0, 0, 644, len(entry.body))
		if err != nil {
			t.Fatal(err)
		}
		out.WriteString(entry.body)
		if len(entry.body)%2 != 0 {
			out.WriteByte('\n')
		}
	}
	return out.Bytes()
}

func exerciseRuleWorker(t *testing.T, ctx context.Context, work string, manager *updatepkg.Service) {
	t.Helper()
	binary, cgroup := os.Getenv("HEEMALSCAN_TEST_WORKER_BIN"), os.Getenv("HEEMALSCAN_TEST_CGROUP_PARENT")
	if binary == "" || cgroup == "" {
		return
	}
	filePath := filepath.Join(work, "fixture.txt")
	if err := os.WriteFile(filePath, []byte("fixture diagnostic\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filePath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rules, err := manager.Rules(ctx)
	if err != nil {
		t.Fatal(err)
	}
	result, err := workerbox.InspectUpload(ctx, f, workerbox.Options{Binary: binary, Cgroup: cgroup, DiskPath: work,
		UID: 65534, GID: 65534, CPUPercent: 50, MemoryMiB: 128, Timeout: 5 * time.Second, DiskGiB: 1, DiskPercent: 1, Rules: rules},
		"fixture.txt", filepipe.Limits{FileMiB: 1, ExpandedMiB: 2, Entries: 10, Depth: 2})
	if err != nil || result.Analysis == nil || result.Analysis.RuleSetVersion != "2.0.0" || len(result.Analysis.Findings) != 1 {
		t.Fatalf("worker did not apply selected signed rules: %+v %v", result, err)
	}
}
