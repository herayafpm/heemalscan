package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http/httptest"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/herayafpm/heemalscan/internal/advisories"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/vulnerabilities"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestVulnerabilityMatchingOverHTTPSWithPostgres(t *testing.T) {
	dsn := os.Getenv("HEEMALSCAN_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires a disposable migrated PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	service, err := auth.New(pool, bytes.Repeat([]byte{27}, 32))
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, err := service.IssueBootstrap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	settings := advisories.Settings{Interval: time.Hour, StaleAfter: 24 * time.Hour}
	matcher := vulnerabilities.New(pool, func(context.Context) (time.Duration, error) { return settings.StaleAfter, nil })
	if err := matcher.RequireSchema(ctx); err != nil {
		t.Fatal(err)
	}
	tls := httptest.NewTLSServer(New(
		fstest.MapFS{"index.html": {Data: []byte("<title>HeemalScan</title>")}},
		Dependencies{Auth: service, Vulnerabilities: matcher}))
	defer tls.Close()
	admin := fixtureClient(t, tls)
	_, codes, _ := setupAccount(t, admin, "matches.admin", bootstrap.Token)
	session := valueOf[auth.Session](t, verifyFixture(admin, passwordChallenge(t, admin, "matches.admin"), "recovery_code", codes[0], 200))
	viewer := enrollFixture(t, admin, session.CSRFToken, "matches.viewer", auth.Viewer)
	viewerSession := valueOf[auth.Session](t, viewer.call("GET", apiAuth+"session", nil, "", 200))

	var target, other, snapshot string
	if err := pool.QueryRow(ctx, `WITH installation AS (
		INSERT INTO heemalscan.installations(public_key) VALUES ($1) RETURNING id
	), agent AS (
		INSERT INTO heemalscan.agents(installation_id,name,version)
		SELECT id,'matching fixture','test' FROM installation RETURNING id
	), asset AS (
		INSERT INTO heemalscan.targets(agent_id,name,kind,root_path,status)
		SELECT id,'inventory fixture','project','/srv/matching-fixture','active' FROM agent RETURNING id,version
	), waiting AS (
		INSERT INTO heemalscan.targets(agent_id,name,kind,root_path,status)
		SELECT id,'no inventory fixture','project','/srv/waiting-fixture','active' FROM agent RETURNING id
	)
	INSERT INTO heemalscan.component_snapshots(target_id,target_version,coverage)
	SELECT id,version,'complete' FROM asset
	RETURNING target_id::text,(SELECT id::text FROM waiting),id::text`, bytes.Repeat([]byte{1}, 32)).Scan(&target, &other, &snapshot); err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO heemalscan.components(snapshot_id,target_id,ecosystem,package_name,version,evidence_source,evidence_location,dependency_kind)
		VALUES ($1,$2,'PyPI','Fixture_Pkg','1.1','declared','requirements.txt','direct'),
			($1,$2,'PyPI','fixture-pkg','1.1','installed','site-packages','direct'),
			($1,$2,'PyPI','second-pkg','1.1+site.1','installed','site-packages','transitive'),
			($1,$2,'npm','fixture-js','1.0.0','declared','package-lock.json','direct'),
			($1,$2,'python','python','3.9.7','host_runtime','python3','runtime')`, snapshot, target)
	path := "/api/v1/targets/" + target + "/vulnerabilities"
	otherPath := "/api/v1/targets/" + other + "/vulnerabilities"
	read := func(expected string) vulnerabilities.Page {
		t.Helper()
		result := valueOf[vulnerabilities.Page](t, viewer.call("GET", path, nil, "", 200))
		if result.State != expected || result.SnapshotID != snapshot {
			t.Fatalf("wanted %s for same snapshot, got %+v", expected, result)
		}
		return result
	}
	fixtureClient(t, tls).call("GET", path, nil, "", 401)
	viewer.call("GET", path, nil, "", 404)
	exec(`INSERT INTO heemalscan.target_grants(user_id,target_id,capability) VALUES ($1,$2,'read')`, viewerSession.UserID, target)
	viewer.call("GET", otherPath, nil, "", 404)
	if got := valueOf[vulnerabilities.Page](t, admin.call("GET", otherPath, nil, "", 200)); got.State != "waiting_inventory" {
		t.Fatalf("unexpected empty target status %+v", got)
	}
	run := func(expected bool) {
		t.Helper()
		if didWork, err := matcher.CheckNext(ctx); err != nil || didWork != expected {
			t.Fatalf("check worked=%v want=%v, error=%v", didWork, expected, err)
		}
	}
	read("pending")
	run(true)
	first := read("current")
	if first.Uncovered != 4 || first.Affected != 0 || len(first.Runtimes) != 1 || first.Runtimes[0].Status != "end_of_life" {
		t.Fatalf("expected uncovered ecosystems and separate runtime status: %+v", first)
	}

	key, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	updater := advisories.New(pool, func(context.Context) (advisories.Settings, error) { return settings, nil }, false, key)
	importFeed := func(serial int64, fixed string, withdraw bool) {
		t.Helper()
		var raw, signed bytes.Buffer
		archive := zip.NewWriter(&raw)
		stamp := time.Now().UTC().Add(time.Duration(serial-3) * time.Minute).Truncate(time.Second)
		for _, entry := range []struct{ id, name, purl string }{
			{"TEST-MATCH-1", "Fixture.Pkg", ""},
			{"TEST-MATCH-2", "fixture-legacy", "pkg:pypi/fixture_pkg"},
			{"TEST-MATCH-3", "second-pkg", ""},
		} {
			file, err := archive.Create(entry.id + ".json")
			if err != nil {
				t.Fatal(err)
			}
			modified := stamp.Format(time.RFC3339)
			end := ""
			if withdraw {
				end = fmt.Sprintf(`,"withdrawn":%q`, modified)
			}
			_, err = fmt.Fprintf(file, `{"id":%q,"modified":%q%s,"aliases":["CVE-2026-1234"],
				"summary":"Fixture dependency advisory","affected":[{"package":{"ecosystem":"PyPI","name":%q,"purl":%q},
				"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":%q}]}]}]}`,
				entry.id, modified, end, entry.name, entry.purl, fixed)
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
		if err := advisories.WritePackage(ctx, &signed, &raw, signer, "osv-pypi", serial, stamp); err != nil {
			t.Fatal(err)
		}
		if err := updater.Import(ctx, session.Principal, newCorrelationID(), &signed); err != nil {
			t.Fatal(err)
		}
	}
	importFeed(1, "2.0", false)
	activeDataset := func() string {
		t.Helper()
		var id string
		if err := pool.QueryRow(ctx, `SELECT active_dataset_id::text FROM heemalscan.advisory_sources WHERE name='osv-pypi'`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	initialDataset := activeDataset()
	read("pending")
	run(true)
	current := read("current")
	if current.CheckID == first.CheckID || current.Affected != 1 || current.Unknown != 1 || current.Uncovered != 2 || len(current.Items) != 2 {
		t.Fatalf("expected one deduplicated match and one uncertain package after feed update: %+v", current)
	}
	hit, uncertain := current.Items[0], current.Items[1]
	if hit.Package != "fixture-pkg" || hit.Confidence != "high" || hit.EvidenceCount != 4 || len(hit.Aliases) != 3 ||
		uncertain.Package != "second-pkg" || uncertain.Evidence[0].Reason != "vendor_evidence_required" {
		t.Fatalf("unexpected deduplication or evidence: %+v %+v", hit, uncertain)
	}
	run(false)
	viewer.call("GET", path+"?offset=30&check="+first.CheckID, nil, "", 409)
	exec(`UPDATE heemalscan.component_snapshots SET observed_at=clock_timestamp()-interval '72 hours' WHERE id=$1`, snapshot)
	if pending := read("pending"); !pending.InventoryStale || pending.Affected != 1 {
		t.Fatalf("previous results should be marked pending: %+v", pending)
	}
	run(true)
	old := read("current")
	if old.Affected != 0 || old.Unknown != 2 || !old.InventoryStale {
		t.Fatalf("expected stale inventory to downgrade the match: %+v", old)
	}
	for _, item := range old.Items {
		if item.Package == "fixture-pkg" && (item.ID != hit.ID || item.Evidence[0].Reason != "stale_inventory") {
			t.Fatalf("expected original finding and stale evidence: %+v", item)
		}
	}
	importFeed(2, "1.1", true)
	read("pending")
	run(true)
	after := read("current")
	if len(after.Items) != 0 || after.CheckID == old.CheckID {
		t.Fatalf("withdrawn advisories still appear in current results: %+v", after)
	}
	var historical, live int
	if err := pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM heemalscan.findings WHERE target_id=$1 AND category='vulnerability'),
		(SELECT count(*) FROM heemalscan.vulnerability_matches WHERE target_id=$1)`, target).Scan(&historical, &live); err != nil || historical != 2 || live != 0 {
		t.Fatalf("expected findings to survive withdrawal without live matches: %d %d %v", historical, live, err)
	}
	if err := updater.Rollback(ctx, session.Principal, "osv-pypi", newCorrelationID(),
		advisories.RollbackInput{DatasetID: initialDataset, ExpectedActiveID: activeDataset()}); err != nil {
		t.Fatal(err)
	}
	read("pending")
	run(true)
	restored := read("current")
	if restored.Unknown != 2 || restored.CheckID == after.CheckID {
		t.Fatalf("expected rollback to recalculate the same snapshot: %+v", restored)
	}
	for _, item := range restored.Items {
		if item.Package == "fixture-pkg" && item.ID != hit.ID {
			t.Fatalf("rollback created a new finding for the same package: %+v", item)
		}
	}
	t.Run("manual remediation and verification", func(t *testing.T) {
		exerciseRemediation(t, ctx, pool, matcher, admin, viewer, session, viewerSession, target, other, snapshot, hit.ID, run)
	})
	t.Run("npm catalog activation rechecks existing inventory", func(t *testing.T) {
		viewer.test = t
		addInventory := func(version string) {
			t.Helper()
			exec(`WITH snap AS (
				INSERT INTO heemalscan.component_snapshots(target_id,target_version,coverage)
				SELECT id,version,'complete' FROM heemalscan.targets WHERE id=$1 RETURNING id
			) INSERT INTO heemalscan.components(snapshot_id,target_id,ecosystem,package_name,version,evidence_source,evidence_location,dependency_kind)
			SELECT id,$1,'npm','@fixture/demo',$2,'declared','package-lock.json','direct' FROM snap`, target, version)
		}
		read := func() vulnerabilities.Page {
			t.Helper()
			return valueOf[vulnerabilities.Page](t, viewer.call("GET", path, nil, "", 200))
		}
		catalogStatus := func(page vulnerabilities.Page, ecosystem string) string {
			for _, item := range page.Catalog {
				if item.Ecosystem == ecosystem {
					return item.Status
				}
			}
			return ""
		}
		addInventory("1.0.0")
		run(true)
		before := read()
		if before.State != "current" || before.Uncovered != 1 || before.Affected != 0 || len(before.Catalog) != len(advisories.SourceNames(false)) ||
			catalogStatus(before, "npm") != "unavailable" {
			t.Fatalf("initial npm coverage should be unavailable: %+v", before)
		}
		importFixtureAdvisory(t, ctx, pool, session.Principal, "osv-npm", "@fixture/demo", "CVE-2026-99998", "1.0.1")
		if pending := read(); pending.State != "pending" || pending.SnapshotID != before.SnapshotID {
			t.Fatalf("catalog promotion should queue a recheck of the same inventory: %+v", pending)
		}
		run(true)
		matched := read()
		if matched.CheckID == before.CheckID || matched.Uncovered != 0 || matched.Affected != 1 || len(matched.Items) != 1 ||
			catalogStatus(matched, "npm") != "available" ||
			matched.Items[0].Package != "@fixture/demo" || matched.Items[0].FixedVersion != "1.0.1" {
			t.Fatalf("npm range did not match or did not provide guidance: %+v", matched)
		}
		addInventory("1.0.1")
		run(true)
		if fixed := read(); fixed.State != "current" || fixed.Affected != 0 || fixed.Uncovered != 0 || len(fixed.Items) != 0 {
			t.Fatalf("fixed version remained affected: %+v", fixed)
		}
	})
}

func exerciseRemediation(t *testing.T, ctx context.Context, pool *pgxpool.Pool, matcher *vulnerabilities.Service,
	admin, viewer apiFixture, adminSession, viewerSession auth.Session, target, other, snapshot, finding string, run func(bool)) {
	t.Helper()
	admin.test, viewer.test = t, t
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE heemalscan.component_snapshots SET observed_at=clock_timestamp() WHERE id=$1`, snapshot)
	run(true)
	base := "/api/v1/targets/" + target + "/remediation-plans"
	detail := base + "?finding=" + finding
	read := func(client apiFixture) vulnerabilities.PlanWorkspace {
		t.Helper()
		return valueOf[vulnerabilities.PlanWorkspace](t, client.call("GET", detail, nil, "", 200))
	}
	if page := read(viewer); page.CanEdit || page.Finding == nil || page.Finding.FixedVersion != "2.0" {
		t.Fatalf("expected advisory-backed guidance for viewer: %+v", page)
	}
	admin.call("GET", "/api/v1/targets/"+other+"/remediation-plans?finding="+finding, nil, "", 404)
	operator := enrollFixture(t, admin, adminSession.CSRFToken, "matches.operator", auth.Operator)
	operatorSession := valueOf[auth.Session](t, operator.call("GET", apiAuth+"session", nil, "", 200))
	exec(`INSERT INTO heemalscan.target_grants(user_id,target_id,capability) VALUES($1,$2,'read')`, operatorSession.UserID, target)
	sameKey := "fixture-plan-key-0001"
	body := map[string]any{"finding_id": finding, "status": "planned", "owner_id": operatorSession.UserID, "due_at": time.Now().UTC().Add(-time.Hour)}
	create := "/api/v1/remediation-plans"
	viewer.callKey("POST", create, body, viewerSession.CSRFToken, sameKey, 403)
	operator.callKey("POST", create, body, operatorSession.CSRFToken, sameKey, 404)
	admin.callKey("POST", create, body, adminSession.CSRFToken, sameKey, 400)
	exec(`INSERT INTO heemalscan.target_grants(user_id,target_id,capability) VALUES($1,$2,'triage')`, operatorSession.UserID, target)
	admin.callKey("POST", create, body, "", sameKey, 403)
	plan := valueOf[vulnerabilities.Plan](t, admin.callKey("POST", create, body, adminSession.CSRFToken, sameKey, 201))
	replay := valueOf[vulnerabilities.Plan](t, admin.callKey("POST", create, body, adminSession.CSRFToken, sameKey, 201))
	if plan.ID == "" || replay.ID != plan.ID || replay.Version != plan.Version || plan.Owner != "matches.operator" {
		t.Fatalf("creation or retry failed: %+v %+v", plan, replay)
	}
	if err := matcher.RefreshPlanNotifications(ctx); err != nil {
		t.Fatal(err)
	}
	if err := matcher.RefreshPlanNotifications(ctx); err != nil {
		t.Fatal(err)
	}
	page := read(operator)
	if !page.CanEdit || len(page.Notices) != 2 || len(read(viewer).Notices) != 0 || len(read(admin).Notices) != 0 {
		t.Fatalf("notifications should reach only the designated owner: %+v", page.Notices)
	}
	noticePath := "/api/v1/targets/" + target + "/remediation-notifications/" + page.Notices[0].ID + "/read"
	viewer.call("POST", noticePath, nil, viewerSession.CSRFToken, 404)
	operator.call("POST", noticePath, nil, operatorSession.CSRFToken, 204)
	var wasRead bool
	for _, notice := range read(operator).Notices {
		wasRead = wasRead || notice.ID == page.Notices[0].ID && notice.ReadAt != nil
	}
	if !wasRead {
		t.Fatal("notice was not marked read")
	}

	update := func(status, reason string, expiry *time.Time, want int) {
		t.Helper()
		input := map[string]any{"status": status, "reason": reason, "version": plan.Version, "owner_id": plan.OwnerID, "due_at": plan.DueAt}
		if expiry != nil {
			input["risk_expires_at"] = expiry
		}
		res := operator.call("PUT", base+"/"+finding, input, operatorSession.CSRFToken, want)
		if want == 200 {
			plan = valueOf[vulnerabilities.Plan](t, res)
		}
	}
	update("verified_fixed", "", nil, 400)
	update("mitigated", "Containment applied in fixture", nil, 200)
	if plan.Applicability != "affected" {
		t.Fatal("mitigation must preserve applicability")
	}
	operator.call("PUT", base+"/"+finding, map[string]any{"status": "planned", "version": 1}, operatorSession.CSRFToken, 409)
	update("risk_accepted", "", nil, 400)
	expiry := time.Now().UTC().Add(time.Hour)
	update("risk_accepted", "Manual compatibility review pending", &expiry, 200)
	if plan.Applicability != "affected" {
		t.Fatal("accepting risk must preserve applicability")
	}
	exec(`UPDATE heemalscan.remediation_plans SET risk_expires_at=clock_timestamp()-interval '5 seconds' WHERE id=$1`, plan.ID)
	for range 2 {
		if err := matcher.RefreshPlanNotifications(ctx); err != nil {
			t.Fatal(err)
		}
	}
	page = read(operator)
	if page.Selected == nil || page.Selected.Status != "needs_review" {
		t.Fatalf("expired acceptance did not reopen review: %+v", page.Selected)
	}
	expired := 0
	for _, n := range page.Notices {
		if n.Kind == "remediation.risk_expired" {
			expired++
		}
	}
	if expired != 1 {
		t.Fatalf("expected one risk expiry notice, got %d", expired)
	}
	plan = *page.Selected
	update("awaiting_verification", "Manual update deployed", nil, 200)
	if plan.RequestedAt == nil {
		t.Fatal("missing verification baseline")
	}
	run(false)
	addSnapshot := func(coverage, source, version string) {
		t.Helper()
		exec(`WITH snap AS (
			INSERT INTO heemalscan.component_snapshots(target_id,target_version,coverage)
			SELECT id,version,$2 FROM heemalscan.targets WHERE id=$1 RETURNING id
		)
		INSERT INTO heemalscan.components(snapshot_id,target_id,ecosystem,package_name,version,evidence_source,evidence_location,dependency_kind)
		SELECT id,$1,'PyPI','fixture-pkg',$4,$3,'fixture-location','direct' FROM snap`, target, coverage, source, version)
		run(true)
	}
	wantState := func(want string) {
		t.Helper()
		p := read(operator).Selected
		if p == nil || p.Status != want {
			t.Fatalf("expected plan status %s, got %+v", want, p)
		}
		plan = *p
	}
	addSnapshot("complete", "installed", "2.0")
	wantState("awaiting_verification")
	exec(`UPDATE heemalscan.agents a SET last_heartbeat_at=clock_timestamp() FROM heemalscan.targets t WHERE t.agent_id=a.id AND t.id=$1`, target)
	addSnapshot("complete", "declared", "2.0")
	wantState("awaiting_verification")
	addSnapshot("partial", "installed", "2.0")
	wantState("awaiting_verification")
	addSnapshot("complete", "installed", "2.0")
	wantState("verified_fixed")
	if plan.VerifiedAt == nil || plan.VerifiedSnapshot == "" {
		t.Fatal("missing verification evidence")
	}
	addSnapshot("complete", "installed", "1.1")
	wantState("needs_review")
	if plan.Applicability != "affected" || plan.VerifiedAt != nil {
		t.Fatalf("regression was not reopened: %+v", plan)
	}
}
