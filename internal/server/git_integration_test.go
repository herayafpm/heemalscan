package server

import (
	"bytes"
	"context"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/gitrepos"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestGitReposOverHTTPSWithPostgres(t *testing.T) {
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
	key := bytes.Repeat([]byte{42}, 32)
	authentication, err := auth.New(pool, key)
	if err != nil {
		t.Fatal(err)
	}
	repositories, err := gitrepos.New(pool, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := repositories.RequireSchema(ctx); err != nil {
		t.Fatal(err)
	}
	token, err := authentication.IssueBootstrap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var agentID string
	if err := pool.QueryRow(ctx, `WITH installation AS (
		INSERT INTO heemalscan.installations(public_key) VALUES(decode(repeat('ef',32),'hex')) RETURNING id
	) INSERT INTO heemalscan.agents(installation_id,name,version)
		SELECT id,'git api agent','test' FROM installation RETURNING id::text`).Scan(&agentID); err != nil {
		t.Fatal(err)
	}
	backend := httptest.NewTLSServer(New(
		fstest.MapFS{"index.html": {Data: []byte("<title>HeemalScan</title>")}},
		Dependencies{Auth: authentication, GitRepositories: repositories}))
	defer backend.Close()
	anonymous := fixtureClient(t, backend)
	anonymous.call("GET", "/api/v1/git/credentials", nil, "", 401)
	admin := fixtureClient(t, backend)
	_, codes, _ := setupAccount(t, admin, "git.admin", token.Token)
	session := valueOf[auth.Session](t, verifyFixture(admin, passwordChallenge(t, admin, "git.admin"), "recovery_code", codes[0], 200))
	csrf := session.CSRFToken
	secret := "ghp_fixture_1234567890"
	created := admin.call("POST", "/api/v1/git/credentials", map[string]any{
		"name": "GitHub token", "kind": "token", "username": "x-access-token", "secret": secret,
	}, csrf, 201)
	if strings.Contains(string(created.body), secret) {
		t.Fatal("credential API response leaked the secret")
	}
	credential := valueOf[gitrepos.Credential](t, created)
	if credential.Kind != "token" || credential.Last4 != "7890" {
		t.Fatalf("unexpected credential: %+v", credential)
	}
	list := valueOf[gitrepos.CredentialList](t, admin.call("GET", "/api/v1/git/credentials", nil, "", 200))
	if len(list.Items) != 1 || list.Items[0].ID != credential.ID {
		t.Fatalf("credential list = %+v", list)
	}
	rotated := valueOf[gitrepos.Credential](t, admin.call("POST", "/api/v1/git/credentials/"+credential.ID+"/rotate",
		map[string]string{"secret": "ghp_rotated_9876543210"}, csrf, 200))
	if rotated.Last4 != "3210" || rotated.RotatedAt == nil {
		t.Fatalf("rotated credential = %+v", rotated)
	}
	for range 19 {
		admin.call("POST", "/api/v1/git/credentials/"+credential.ID+"/rotate",
			map[string]string{"secret": "bad"}, csrf, 400)
	}
	admin.call("POST", "/api/v1/git/credentials/"+credential.ID+"/rotate",
		map[string]string{"secret": "ghp_rotated_9876543210"}, csrf, 429)
	admin.call("POST", "/api/v1/git/repositories", map[string]any{
		"agent_id": agentID, "name": "invalid", "url": "http://github.com/owner/repo.git",
	}, "", 403)
	admin.call("POST", "/api/v1/git/repositories", map[string]any{
		"agent_id": agentID, "name": "invalid", "url": "http://github.com/owner/repo.git",
	}, csrf, 400)
	public := valueOf[gitrepos.Repository](t, admin.call("POST", "/api/v1/git/repositories", map[string]any{
		"agent_id": agentID, "name": "public", "url": "https://github.com/owner/repo.git", "default_branch": "main",
	}, csrf, 201))
	admin.call("POST", "/api/v1/git/repositories", map[string]any{
		"agent_id": agentID, "name": "private", "url": "https://192.168.1.10/team/repo.git", "credential_id": credential.ID,
	}, csrf, 400)
	allow := valueOf[gitrepos.AgentAllowlist](t, admin.call("PUT", "/api/v1/git/agents/"+agentID+"/allowlist",
		map[string]any{"hosts": []string{"192.168.1.10"}}, csrf, 200))
	if len(allow.Hosts) != 1 || allow.Hosts[0] != "192.168.1.10" {
		t.Fatalf("allowlist = %+v", allow)
	}
	loaded := valueOf[gitrepos.AgentAllowlist](t, admin.call("GET", "/api/v1/git/agents/"+agentID+"/allowlist", nil, "", 200))
	if len(loaded.Hosts) != 1 {
		t.Fatalf("loaded allowlist = %+v", loaded)
	}
	private := valueOf[gitrepos.Repository](t, admin.call("POST", "/api/v1/git/repositories", map[string]any{
		"agent_id": agentID, "name": "private", "url": "https://192.168.1.10/team/repo.git", "credential_id": credential.ID,
	}, csrf, 201))
	admin.call("POST", "/api/v1/git/repositories", map[string]any{
		"agent_id": agentID, "name": "public", "url": "https://github.com/other/repo.git",
	}, csrf, 409)
	repos := valueOf[gitrepos.RepositoryList](t, admin.call("GET", "/api/v1/git/repositories", nil, "", 200))
	if len(repos.Items) != 2 {
		t.Fatalf("repository list = %+v", repos)
	}
	scan := valueOf[gitrepos.Scan](t, admin.call("POST", "/api/v1/git/repositories/"+public.ID+"/scans",
		map[string]any{"ref": "main"}, csrf, 202))
	if scan.Status != "queued" || scan.Ref != "main" {
		t.Fatalf("created scan = %+v", scan)
	}
	admin.call("POST", "/api/v1/git/repositories/"+public.ID+"/scans",
		map[string]any{"include_history": true}, csrf, 400)
	scans := valueOf[gitrepos.ScanList](t, admin.call("GET", "/api/v1/git/repositories/"+public.ID+"/scans", nil, "", 200))
	if len(scans.Items) != 1 || scans.Items[0].ID != scan.ID {
		t.Fatalf("scan list = %+v", scans)
	}
	detail := valueOf[gitrepos.ScanDetail](t, admin.call("GET", "/api/v1/git/repositories/"+public.ID+"/scans/"+scan.ID, nil, "", 200))
	if detail.ID != scan.ID || len(detail.Findings) != 0 {
		t.Fatalf("scan detail = %+v", detail)
	}
	got := valueOf[gitrepos.Repository](t, admin.call("GET", "/api/v1/git/repositories/"+public.ID, nil, "", 200))
	if got.ID != public.ID || got.CredentialID != "" {
		t.Fatalf("get repository = %+v", got)
	}
	admin.call("POST", "/api/v1/git/credentials/"+credential.ID+"/revoke", nil, csrf, 409)
	admin.call("POST", "/api/v1/git/repositories/"+private.ID+"/disable", nil, csrf, 204)
	admin.call("POST", "/api/v1/git/repositories/"+private.ID+"/disable", nil, csrf, 409)
	admin.call("POST", "/api/v1/git/credentials/"+credential.ID+"/revoke", nil, csrf, 204)
	empty := valueOf[gitrepos.CredentialList](t, admin.call("GET", "/api/v1/git/credentials", nil, "", 200))
	if len(empty.Items) != 0 {
		t.Fatalf("credential list after revoke = %+v", empty)
	}
}
