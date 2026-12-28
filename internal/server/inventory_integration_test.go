package server

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/jackc/pgx/v5/pgxpool"
)

func exerciseComponentInventory(t *testing.T, ctx context.Context, db *pgxpool.Pool, admin, viewer, own, plain, other apiFixture, target string) {
	path := "/api/v1/targets/" + target + "/inventory"
	remote := "/agent/v1/targets/" + target + "/inventory"
	report := agentlink.InventoryReport{ID: agentlink.NewID(), TargetVersion: 1, ObservedAt: time.Now().Add(-72 * time.Hour),
		Inventory: agentlink.Inventory{Coverage: "complete", Issues: []string{}, Components: []agentlink.Component{}}}
	for n := range 51 {
		report.Components = append(report.Components, agentlink.Component{Ecosystem: "npm", Name: fmt.Sprintf("fixture-%02d", n),
			Version: "1.2.3", Source: "declared", Location: "package-lock.json", Kind: "transitive"})
	}
	admin.call("GET", path, nil, "", 204)
	viewer.call("GET", path, nil, "", 404)
	plain.call(http.MethodPost, remote, report, "", 401)
	other.call(http.MethodPost, remote, report, "", 404)
	bad := report
	bad.TargetVersion++
	own.call(http.MethodPost, remote, bad, "", 409)
	bad = report
	bad.Components = []agentlink.Component{{Ecosystem: "npm", Name: "bad", Version: "^2.0.0", Source: "declared", Location: "package.json", Kind: "direct"}}
	own.call(http.MethodPost, remote, bad, "", 400)
	own.call(http.MethodPost, remote, report, "", 204)
	own.call(http.MethodPost, remote, report, "", 204)
	bad = report
	bad.Components = nil
	own.call(http.MethodPost, remote, bad, "", 409)
	late := report
	late.ID, late.ObservedAt = agentlink.NewID(), report.ObservedAt.Add(-time.Hour)
	own.call(http.MethodPost, remote, late, "", 204)
	page := valueOf[agentlink.InventoryPage](t, admin.call("GET", path, nil, "", 200))
	if page.ID != report.ID || !page.Stale || page.ComponentCount != 51 || len(page.Items) != 50 || page.NextOffset == nil || *page.NextOffset != 50 {
		t.Fatalf("unexpected inventory page: %+v", page)
	}
	tail := valueOf[agentlink.InventoryPage](t, admin.call("GET", path+"?snapshot="+page.ID+"&offset=50", nil, "", 200))
	if len(tail.Items) != 1 || tail.Items[0].Name != "fixture-50" || tail.NextOffset != nil {
		t.Fatalf("unexpected last inventory page: %+v", tail)
	}
	var snapshots int
	if err := db.QueryRow(ctx, "SELECT count(*) FROM heemalscan.component_snapshots WHERE target_id=$1", target).Scan(&snapshots); err != nil || snapshots != 1 {
		t.Fatalf("inventory replay created duplicate state: %d %v", snapshots, err)
	}
	for n := range 8 {
		latest := report
		latest.ID, latest.ObservedAt = agentlink.NewID(), time.Now().Add(time.Duration(n-8)*time.Minute)
		latest.Components = latest.Components[:1]
		own.call(http.MethodPost, remote, latest, "", 204)
	}
	admin.call("GET", path+"?snapshot="+page.ID+"&offset=50", nil, "", 404)
	latest := valueOf[agentlink.InventoryPage](t, admin.call("GET", path, nil, "", 200))
	if latest.Stale || latest.ComponentCount != 1 {
		t.Fatal("new snapshot was not published with current freshness")
	}
}

func checkInventoryWorker(t *testing.T, root, target string, admin apiFixture, run func(string, ...string) ([]byte, error)) {
	t.Helper()
	for name, data := range map[string]string{
		"package.json":      `{"dependencies":{"fixture-npm":"^2.0.0"},"scripts":{"install":"touch inventory-hook-ran"}}`,
		"package-lock.json": `{"lockfileVersion":2,"packages":{"node_modules/fixture-npm":{"version":"2.0.2"}}}`,
		"requirements.txt":  "Fixture_Python==2.3.0\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"--target", target}
	_, systemPython := os.Stat("/usr/bin/python3")
	if systemPython == nil {
		args = append(args, "--inventory-host-runtimes", "python")
	}
	if output, err := run("inventory", args...); err != nil {
		t.Fatalf("inventory CLI failed: %v %s", err, output)
	}
	page := valueOf[agentlink.InventoryPage](t, admin.call("GET", "/api/v1/targets/"+target+"/inventory", nil, "", 200))
	want := []agentlink.Component{
		{Ecosystem: "npm", Name: "fixture-npm", Version: "2.0.2", Source: "declared", Location: "package-lock.json", Kind: "direct"},
		{Ecosystem: "PyPI", Name: "fixture-python", Version: "2.3.0", Source: "declared", Location: "requirements.txt", Kind: "unknown"},
	}
	for _, item := range want {
		if !slices.Contains(page.Items, item) {
			t.Fatalf("sandbox collector did not report %v: %+v", item, page)
		}
	}
	if systemPython == nil && !slices.ContainsFunc(page.Items, func(item agentlink.Component) bool {
		return item.Name == "python" && item.Source == "host_runtime" && item.Location == "usr/bin/python3"
	}) {
		t.Fatalf("permitted Python system runtime was not verified: %+v", page)
	}
	if _, err := os.Stat(filepath.Join(root, "inventory-hook-ran")); !os.IsNotExist(err) {
		t.Fatal("inventory executed a project hook")
	}
}
