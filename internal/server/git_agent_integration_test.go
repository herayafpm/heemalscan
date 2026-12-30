package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentclient"
	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/agents"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/gitrepos"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestGitAgentEndpointsOverHTTPSWithPostgres(t *testing.T) {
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
	var existing bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.users) OR EXISTS(SELECT 1 FROM heemalscan.installations)`).Scan(&existing); err != nil || existing {
		t.Fatal("Git agent integration needs an empty migrated database")
	}
	key := bytes.Repeat([]byte{42}, 32)
	authentication, err := auth.New(pool, key)
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	pki := work + "/pki"
	if err := agents.GeneratePKI(pki); err != nil {
		t.Fatal(err)
	}
	authority, err := agents.LoadAuthority(pki)
	if err != nil {
		t.Fatal(err)
	}
	license := newLicenseFixture(t, ctx, pool, work, pki)
	agentService, err := agents.New(ctx, pool, authority, license.customer)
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
	dashboard := httptest.NewTLSServer(New(
		fstest.MapFS{"index.html": {Data: []byte("<title>HeemalScan</title>")}},
		Dependencies{Auth: authentication, Agents: agentService, Licenses: license.customer, GitRepositories: repositories}))
	defer dashboard.Close()
	admin := fixtureClient(t, dashboard)
	bootstrap, err := authentication.IssueBootstrap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, codes, _ := setupAccount(t, admin, "git.agent.admin", bootstrap.Token)
	session := valueOf[auth.Session](t, verifyFixture(admin, passwordChallenge(t, admin, "git.agent.admin"), "recovery_code", codes[0], 200))
	viewer := enrollFixture(t, admin, session.CSRFToken, "git.agent.viewer", auth.Viewer)
	license.seed(t, ctx, admin, viewer, session.CSRFToken)

	listener := httptest.NewUnstartedServer(NewGitAgentHandler(authentication, agentService, nil, nil, nil, nil, repositories))
	listener.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: authority.ClientRoots(), MinVersion: tls.VersionTLS12}
	listener.StartTLS()
	defer listener.Close()
	serverCA := agentlink.PEM("CERTIFICATE", listener.Certificate().Raw)
	token := valueOf[agents.Token](t, admin.call("POST", "/api/v1/agent-enrollment-tokens", map[string]any{}, session.CSRFToken, 201))
	state, err := agentclient.Enroll(ctx, listener.URL, serverCA, "git-agent", "test", token.Token, license.keys)
	if err != nil {
		t.Fatal(err)
	}
	repo := valueOf[gitrepos.Repository](t, admin.call("POST", "/api/v1/git/repositories", map[string]any{
		"agent_id": state.AgentID, "name": "upstream", "url": "https://github.com/herayafpm/heemalscan.git", "default_branch": "main",
	}, session.CSRFToken, 201))
	scan := valueOf[gitrepos.Scan](t, admin.call("POST", "/api/v1/git/repositories/"+repo.ID+"/scans",
		map[string]any{"ref": "main", "include_history": true}, session.CSRFToken, 202))
	if !scan.IncludeHistory || scan.Status != "queued" {
		t.Fatalf("queued scan = %+v", scan)
	}
	plain := fixtureClient(t, listener)
	plain.call("POST", "/agent/v1/git/scans/claim", nil, "", 401)
	agent := withAgentCertificate(t, listener, state)
	lease := valueOf[gitrepos.ScanLease](t, agent.call("POST", "/agent/v1/git/scans/claim", nil, "", 200))
	if lease.ScanID != scan.ID || lease.RepositoryID != repo.ID || !lease.IncludeHistory || lease.Ref != "main" ||
		len(lease.Token) != 64 || lease.CredentialKind != "" {
		t.Fatalf("lease = %+v", lease)
	}
	agent.call("POST", "/agent/v1/git/scans/claim", nil, "", 204)
	commit := strings.Repeat("a", 40)
	report := gitrepos.ScanReport{
		Attempt: lease.Attempt, Token: lease.Token, Status: "completed", Coverage: "complete",
		ResolvedCommit: commit, FilesProcessed: 2,
		Findings: []gitrepos.ScanFinding{{
			CommitSHA: commit, Path: "fixture.php", BlobSHA256: strings.Repeat("b", 64),
			RuleID: "php.dynamic-request", RuleVersion: "1.2.0", Category: "backdoor",
			Severity: "high", Confidence: "medium", Line: 1,
		}},
	}
	bad := report
	bad.Token = strings.Repeat("0", 64)
	agent.call("POST", "/agent/v1/git/scans/"+scan.ID+"/result", bad, "", 409)
	agent.call("POST", "/agent/v1/git/scans/"+scan.ID+"/result", report, "", 204)
	detail := valueOf[gitrepos.ScanDetail](t, admin.call("GET", "/api/v1/git/repositories/"+repo.ID+"/scans/"+scan.ID, nil, "", 200))
	if detail.Status != "completed" || detail.Coverage != "complete" || detail.FilesProcessed != 2 ||
		len(detail.Findings) != 1 || detail.Findings[0].Path != "fixture.php" || detail.Findings[0].CommitSHA != commit {
		t.Fatalf("completed scan detail = %+v", detail)
	}
	cacheKey := strings.Repeat("a", 40) + "|.php|" + strings.Repeat("f", 64) + "|none|0|test"
	entry := agentlink.GitBlobCacheEntry{
		Key: cacheKey, SHA256: strings.Repeat("9", 64),
		Findings: []agentlink.GitScanFinding{{
			RuleID: "php.dynamic-request", RuleVersion: "1.2.0", Category: "backdoor",
			Severity: "high", Confidence: "medium", Line: 2,
		}},
	}
	agent.call("POST", "/agent/v1/git/blobs/store", agentlink.GitBlobCacheStore{Items: []agentlink.GitBlobCacheEntry{entry}}, "", 204)
	lookup := valueOf[agentlink.GitBlobCacheResponse](t, agent.call("POST", "/agent/v1/git/blobs/lookup",
		agentlink.GitBlobCacheLookup{Keys: []string{cacheKey}}, "", 200))
	if len(lookup.Items) != 1 || lookup.Items[0].Key != cacheKey || len(lookup.Items[0].Findings) != 1 ||
		lookup.Items[0].Findings[0].RuleID != "php.dynamic-request" {
		t.Fatalf("blob cache lookup = %+v", lookup)
	}
	agent.call("POST", "/agent/v1/git/blobs/lookup", agentlink.GitBlobCacheLookup{Keys: []string{"bad key"}}, "", 400)
	plain.call("POST", "/agent/v1/git/blobs/lookup", agentlink.GitBlobCacheLookup{Keys: []string{cacheKey}}, "", 401)
}
