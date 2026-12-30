package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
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
	historyScan := valueOf[gitrepos.Scan](t, admin.call("POST", "/api/v1/git/repositories/"+public.ID+"/scans",
		map[string]any{"include_history": true}, csrf, 202))
	if !historyScan.IncludeHistory {
		t.Fatalf("history scan = %+v", historyScan)
	}
	scans := valueOf[gitrepos.ScanList](t, admin.call("GET", "/api/v1/git/repositories/"+public.ID+"/scans", nil, "", 200))
	if len(scans.Items) != 2 || scans.Items[0].ID != historyScan.ID || scans.Items[1].ID != scan.ID {
		t.Fatalf("scan list = %+v", scans)
	}
	detail := valueOf[gitrepos.ScanDetail](t, admin.call("GET", "/api/v1/git/repositories/"+public.ID+"/scans/"+scan.ID, nil, "", 200))
	if detail.ID != scan.ID || len(detail.Findings) != 0 {
		t.Fatalf("scan detail = %+v", detail)
	}
	summary := valueOf[gitrepos.ScanSummary](t, admin.call("GET", "/api/v1/git/summary", nil, "", 200))
	if summary.Queued != 2 || summary.Completed != 0 {
		t.Fatalf("scan summary = %+v", summary)
	}
	webhook := valueOf[gitrepos.WebhookConfig](t, admin.call("POST", "/api/v1/git/repositories/"+public.ID+"/webhook", nil, csrf, 200))
	if !webhook.Enabled || webhook.Secret == "" || webhook.Path == "" {
		t.Fatalf("webhook config = %+v", webhook)
	}
	hookBody := []byte(`{"ref":"refs/heads/feature/pr"}`)
	hookDelivery := "github-delivery-1"
	sendHook := func(signature string, status int) string {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, backend.URL+webhook.Path, bytes.NewReader(hookBody))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-HeemalScan-Signature", signature)
		req.Header.Set("X-GitHub-Event", "push")
		req.Header.Set("X-GitHub-Delivery", hookDelivery)
		resp, err := admin.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != status {
			t.Fatalf("webhook status = %d (%s), want %d", resp.StatusCode, data, status)
		}
		return string(data)
	}
	mac := hmac.New(sha256.New, []byte(webhook.Secret))
	mac.Write(hookBody)
	signature := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	sendHook("sha256="+strings.Repeat("0", 64), 401)
	hookResult := valueOf[gitrepos.WebhookResult](t, apiResult{body: []byte(sendHook(signature, 202))})
	if !hookResult.Queued || hookResult.Ref != "feature/pr" {
		t.Fatalf("webhook result = %+v", hookResult)
	}
	replay := valueOf[gitrepos.WebhookResult](t, apiResult{body: []byte(sendHook(signature, 202))})
	if !replay.Replay || replay.Queued {
		t.Fatalf("webhook replay = %+v", replay)
	}
	scans = valueOf[gitrepos.ScanList](t, admin.call("GET", "/api/v1/git/repositories/"+public.ID+"/scans", nil, "", 200))
	if len(scans.Items) != 3 || scans.Total != 3 {
		t.Fatalf("scan list after webhook = %+v", scans)
	}
	filtered := valueOf[gitrepos.ScanList](t, admin.call("GET",
		"/api/v1/git/repositories/"+public.ID+"/scans?limit=1&offset=1&status=queued", nil, "", 200))
	if filtered.Total != 3 || len(filtered.Items) != 1 || filtered.Limit != 1 || filtered.Offset != 1 {
		t.Fatalf("filtered scan list = %+v", filtered)
	}
	createdScan := valueOf[gitrepos.Scan](t, admin.call("POST",
		"/api/v1/git/repositories/"+public.ID+"/scans/"+scan.ID+"/cancel", nil, csrf, 200))
	if createdScan.Status != "canceled" {
		t.Fatalf("canceled scan = %+v", createdScan)
	}
	retried := valueOf[gitrepos.Scan](t, admin.call("POST",
		"/api/v1/git/repositories/"+public.ID+"/scans/"+scan.ID+"/retry", nil, csrf, 202))
	if retried.Status != "queued" || retried.Ref != scan.Ref {
		t.Fatalf("retried scan = %+v", retried)
	}
	known := valueOf[gitrepos.KnownHosts](t, admin.call("PUT", "/api/v1/git/agents/"+agentID+"/known-hosts",
		map[string]any{"known_hosts": "[git.example.com]:22 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA\n"}, csrf, 200))
	if known.AgentID != agentID || known.KnownHosts == "" {
		t.Fatalf("known hosts = %+v", known)
	}
	loadedKnown := valueOf[gitrepos.KnownHosts](t, admin.call("GET", "/api/v1/git/agents/"+agentID+"/known-hosts", nil, "", 200))
	if loadedKnown.KnownHosts != known.KnownHosts {
		t.Fatalf("loaded known hosts = %+v", loadedKnown)
	}
	updated := valueOf[gitrepos.Repository](t, admin.call("PUT", "/api/v1/git/repositories/"+public.ID, map[string]any{
		"name": "public-updated", "url": public.URL, "default_branch": "main",
		"scan_interval_minutes": 15, "history_commit_limit": 20, "scan_retention_days": 30,
	}, csrf, 200))
	if updated.Name != "public-updated" || updated.ScanIntervalMin != 15 || updated.HistoryCommitLimit != 20 || updated.ScanRetentionDays != 30 {
		t.Fatalf("updated repository = %+v", updated)
	}
	testScan := admin.call("POST", "/api/v1/git/repositories/"+public.ID+"/test", nil, csrf, 202)
	if valueOf[gitrepos.Scan](t, testScan).Status != "queued" {
		t.Fatalf("test scan = %s", testScan.body)
	}
	deliveryPage := valueOf[struct {
		Items []gitrepos.WebhookDelivery `json:"items"`
	}](t, admin.call("GET", "/api/v1/git/repositories/"+public.ID+"/webhooks?limit=20", nil, "", 200))
	if len(deliveryPage.Items) == 0 || deliveryPage.Items[0].DeliveryID != hookDelivery {
		t.Fatalf("webhook deliveries = %+v", deliveryPage)
	}
	retryWebhook := valueOf[gitrepos.WebhookResult](t, admin.call("POST",
		"/api/v1/git/repositories/"+public.ID+"/webhooks/"+hookDelivery+"/retry", nil, csrf, 202))
	if !retryWebhook.Queued || retryWebhook.Ref != "feature/pr" || retryWebhook.ScanID == "" {
		t.Fatalf("retry webhook = %+v", retryWebhook)
	}
	completedLease, err := repositories.ClaimScan(ctx, agentID)
	if err != nil {
		t.Fatal(err)
	}
	commit := strings.Repeat("c", 40)
	if err := repositories.CompleteScan(ctx, agentID, completedLease.ScanID, gitrepos.ScanReport{
		Attempt: completedLease.Attempt, Token: completedLease.Token, Status: "completed",
		Coverage: "complete", ResolvedCommit: commit, FilesProcessed: 1,
		Findings: []gitrepos.ScanFinding{{
			CommitSHA: commit, Path: "fixture.php", BlobSHA256: strings.Repeat("d", 64),
			RuleID: "php.dynamic-request", RuleVersion: "1.2.0", Category: "backdoor",
			Severity: "high", Confidence: "medium", Line: 1,
		}},
	}, "00000000-0000-4000-8000-000000000002"); err != nil {
		t.Fatal(err)
	}
	findingPage := valueOf[gitrepos.GitFindingList](t, admin.call("GET", "/api/v1/git/findings?limit=10", nil, "", 200))
	if findingPage.Total != 1 || len(findingPage.Items) != 1 || len(findingPage.Owners) == 0 {
		t.Fatalf("Git findings = %+v", findingPage)
	}
	finding := findingPage.Items[0]
	reviewed := valueOf[gitrepos.GitFinding](t, admin.call("POST", "/api/v1/git/findings/"+finding.ID+"/status",
		map[string]any{"status": "reviewed", "version": finding.Version}, csrf, 200))
	if reviewed.Status != "reviewed" || reviewed.Version != finding.Version+1 {
		t.Fatalf("reviewed finding = %+v", reviewed)
	}
	plan := valueOf[gitrepos.GitPlan](t, admin.call("PUT", "/api/v1/git/findings/"+finding.ID+"/plan",
		map[string]any{"status": "planned", "owner_id": session.UserID, "reason": "upgrade", "version": 0}, csrf, 200))
	if plan.Status != "planned" || plan.Version != 1 || plan.OwnerID != session.UserID {
		t.Fatalf("Git plan = %+v", plan)
	}
	grants := valueOf[gitrepos.GitGrantList](t, admin.call("GET",
		"/api/v1/git/repositories/"+public.ID+"/grants", nil, "", 200))
	if len(grants.Items) != 0 {
		t.Fatalf("Git grants = %+v", grants)
	}
	grants = valueOf[gitrepos.GitGrantList](t, admin.call("PUT",
		"/api/v1/git/repositories/"+public.ID+"/grants", map[string]any{"items": []any{}}, csrf, 200))
	if len(grants.Items) != 0 {
		t.Fatalf("updated Git grants = %+v", grants)
	}
	occurrences := valueOf[gitrepos.GitFindingOccurrenceList](t, admin.call("GET",
		"/api/v1/git/findings/"+finding.ID+"/occurrences?limit=10", nil, "", 200))
	if occurrences.Total < 1 || len(occurrences.Items) != 1 || occurrences.Items[0].Path != "fixture.php" {
		t.Fatalf("Git finding occurrences = %+v", occurrences)
	}
	notices := valueOf[struct {
		Items []gitrepos.GitPlanNotice `json:"items"`
	}](t, admin.call("GET", "/api/v1/git/notifications?limit=10", nil, "", 200))
	if len(notices.Items) != 0 {
		t.Fatalf("Git notifications = %+v", notices)
	}
	reports := valueOf[struct {
		Items []gitrepos.GitPRReportSummary `json:"items"`
	}](t, admin.call("GET", "/api/v1/git/repositories/"+public.ID+"/pr-reports?limit=10", nil, "", 200))
	if len(reports.Items) != 0 {
		t.Fatalf("PR reports = %+v", reports)
	}
	admin.call("POST", "/api/v1/git/repositories/"+public.ID+"/pr-reports/"+scan.ID+"/retry", nil, csrf, 404)
	admin.call("DELETE", "/api/v1/git/repositories/"+public.ID+"/webhook", nil, csrf, 204)
	sendHook(signature, 404)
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
