package gitrepos

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/advisories"
	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestGitReposWithPostgres(t *testing.T) {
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
	service, err := New(pool, bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := service.RequireSchema(ctx); err != nil {
		t.Fatal(err)
	}
	var adminID, agentID string
	if err := pool.QueryRow(ctx, `WITH user_row AS (
		INSERT INTO heemalscan.users(login,password_hash,role_code)
		VALUES('git.admin','fixture','admin') RETURNING id
	), installation AS (
		INSERT INTO heemalscan.installations(public_key) VALUES(decode(repeat('cd',32),'hex')) RETURNING id
	) INSERT INTO heemalscan.agents(installation_id,name,version)
		SELECT id,'git agent','test' FROM installation
		RETURNING (SELECT id::text FROM user_row), id::text`).Scan(&adminID, &agentID); err != nil {
		t.Fatal(err)
	}
	actor := auth.Principal{UserID: adminID, Role: auth.Admin}
	secret := "ghp_fixture_1234567890"
	credential, err := service.CreateCredential(ctx, actor, CreateCredentialRequest{
		Name: "GitHub token", Kind: "token", Username: "x-access-token", Secret: secret,
	}, "00000000-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	if credential.Kind != "token" || credential.Last4 != "7890" || len(credential.Fingerprint) != 64 {
		t.Fatalf("unexpected credential metadata: %+v", credential)
	}
	if _, err := service.CreateCredential(ctx, actor, CreateCredentialRequest{
		Name: "github TOKEN", Kind: "token", Secret: secret,
	}, "00000000-0000-4000-8000-000000000001"); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate credential name error = %v, want ErrConflict", err)
	}
	var ciphertext []byte
	var auditText string
	if err := pool.QueryRow(ctx, `SELECT secret_ciphertext FROM heemalscan.git_credentials WHERE id=$1`, credential.ID).Scan(&ciphertext); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(ciphertext), secret) {
		t.Fatal("stored ciphertext contains plaintext secret")
	}
	if err := pool.QueryRow(ctx, `SELECT redacted_details::text FROM heemalscan.audit_events
		WHERE object_id=$1 AND action='git.credential.created'`, credential.ID).Scan(&auditText); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(auditText, secret) || strings.Contains(auditText, "ghp_fixture") {
		t.Fatalf("audit details contain secret: %s", auditText)
	}
	listed, err := service.ListCredentials(ctx, actor)
	if err != nil || len(listed.Items) != 1 {
		t.Fatalf("ListCredentials = %+v, %v", listed, err)
	}
	rotated, err := service.RotateCredential(ctx, actor, credential.ID, RotateCredentialRequest{Secret: "ghp_rotated_9876543210"}, "00000000-0000-4000-8000-000000000001")
	if err != nil || rotated.Last4 != "3210" || rotated.RotatedAt == nil {
		t.Fatalf("RotateCredential = %+v, %v", rotated, err)
	}
	publicRepo, err := service.CreateRepository(ctx, actor, CreateRepositoryRequest{
		AgentID: agentID, Name: "public", URL: "https://GitHub.com/owner/repo.git/", DefaultBranch: "main",
	}, "00000000-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	if publicRepo.URL != "https://GitHub.com/owner/repo.git/" || publicRepo.CredentialID != "" {
		t.Fatalf("unexpected repository: %+v", publicRepo)
	}
	updatedPublic, err := service.UpdateRepository(ctx, actor, publicRepo.ID, UpdateRepositoryRequest{
		Name: "public-updated", URL: publicRepo.URL, DefaultBranch: "main",
		HistoryCommitLimit: 3, ScanRetentionDays: 7,
	}, "00000000-0000-4000-8000-000000000001")
	if err != nil || updatedPublic.Name != "public-updated" || updatedPublic.HistoryCommitLimit != 3 ||
		updatedPublic.ScanRetentionDays != 7 || updatedPublic.ScanIntervalMin != 0 {
		t.Fatalf("UpdateRepository = %+v, %v", updatedPublic, err)
	}
	for _, invalid := range []UpdateRepositoryRequest{
		{Name: "public", URL: publicRepo.URL, ScanIntervalMin: 1},
		{Name: "public", URL: publicRepo.URL, HistoryCommitLimit: 101},
		{Name: "public", URL: publicRepo.URL, ScanRetentionDays: 3651},
	} {
		if _, err := service.UpdateRepository(ctx, actor, publicRepo.ID, invalid, "00000000-0000-4000-8000-000000000001"); !errors.Is(err, ErrInvalid) {
			t.Fatalf("UpdateRepository(invalid %+v) error = %v, want ErrInvalid", invalid, err)
		}
	}
	if _, err := service.CreateRepository(ctx, actor, CreateRepositoryRequest{
		AgentID: agentID, Name: "private", URL: "https://192.168.1.10/team/repo.git", CredentialID: credential.ID,
	}, "00000000-0000-4000-8000-000000000001"); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("private host without allowlist error = %v, want ErrHostNotAllowed", err)
	}
	allowlist, err := service.SetAllowlist(ctx, actor, agentID, UpdateAllowlistRequest{
		Hosts: []string{"192.168.1.10", "192.168.1.10", "Git.Example.com"},
	}, "00000000-0000-4000-8000-000000000001")
	if err != nil || len(allowlist.Hosts) != 2 {
		t.Fatalf("SetAllowlist = %+v, %v", allowlist, err)
	}
	loaded, err := service.GetAllowlist(ctx, actor, agentID)
	if err != nil || len(loaded.Hosts) != 2 || loaded.Hosts[0] != "192.168.1.10" {
		t.Fatalf("GetAllowlist = %+v, %v", loaded, err)
	}
	privateRepo, err := service.CreateRepository(ctx, actor, CreateRepositoryRequest{
		AgentID: agentID, Name: "private", URL: "https://192.168.1.10/team/repo.git", CredentialID: credential.ID,
	}, "00000000-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateRepository(ctx, actor, CreateRepositoryRequest{
		AgentID: agentID, Name: "compat", URL: "ssh://git@192.168.1.10/team/repo.git", CredentialID: credential.ID,
	}, "00000000-0000-4000-8000-000000000001"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("token credential on ssh URL error = %v, want ErrInvalid", err)
	}
	if err := service.RevokeCredential(ctx, actor, credential.ID, "00000000-0000-4000-8000-000000000001"); !errors.Is(err, ErrConflict) {
		t.Fatalf("revoke in-use credential error = %v, want ErrConflict", err)
	}
	got, err := service.GetRepository(ctx, actor, privateRepo.ID)
	if err != nil || got.ID != privateRepo.ID {
		t.Fatalf("GetRepository = %+v, %v", got, err)
	}
	repos, err := service.ListRepositories(ctx, actor)
	if err != nil || len(repos.Items) != 2 {
		t.Fatalf("ListRepositories = %+v, %v", repos, err)
	}
	if err := service.DisableRepository(ctx, actor, privateRepo.ID, "00000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	if err := service.DisableRepository(ctx, actor, privateRepo.ID, "00000000-0000-4000-8000-000000000001"); !errors.Is(err, ErrConflict) {
		t.Fatalf("disable already disabled repository error = %v, want ErrConflict", err)
	}
	if err := service.RevokeCredential(ctx, actor, credential.ID, "00000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	if listed, err = service.ListCredentials(ctx, actor); err != nil || len(listed.Items) != 0 {
		t.Fatalf("ListCredentials after revoke = %+v, %v", listed, err)
	}
	updated, err := service.SetAllowlist(ctx, actor, agentID, UpdateAllowlistRequest{Hosts: []string{}}, "00000000-0000-4000-8000-000000000001")
	if err != nil || len(updated.Hosts) != 0 {
		t.Fatalf("clear allowlist = %+v, %v", updated, err)
	}

	scan, err := service.CreateScan(ctx, actor, publicRepo.ID, ScanCreateRequest{Ref: "main"}, "00000000-0000-4000-8000-000000000001")
	if err != nil || scan.Status != "queued" || scan.Ref != "main" || scan.IncludeHistory {
		t.Fatalf("CreateScan = %+v, %v", scan, err)
	}
	if _, err := service.ClaimScan(ctx, "bad"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ClaimScan(bad id) error = %v, want ErrInvalid", err)
	}
	if _, err := service.ClaimScan(ctx, adminID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ClaimScan(without assigned repository) error = %v, want ErrNotFound", err)
	}
	lease, err := service.ClaimScan(ctx, agentID)
	if err != nil {
		t.Fatal(err)
	}
	if lease.ScanID != scan.ID || lease.RepositoryID != publicRepo.ID || lease.URL != "https://github.com/owner/repo.git" ||
		lease.Ref != "main" || lease.Attempt != 1 || len(lease.Token) != 64 || lease.CredentialKind != "" {
		t.Fatalf("lease = %+v", lease)
	}
	if _, err := service.ClaimScan(ctx, agentID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second ClaimScan error = %v, want ErrNotFound", err)
	}
	commit := strings.Repeat("a", 40)
	blob := strings.Repeat("b", 64)
	report := ScanReport{
		Attempt: lease.Attempt, Token: lease.Token, Status: "completed", Coverage: "complete",
		ResolvedCommit: commit, FilesProcessed: 1,
		Findings: []ScanFinding{{
			Path: "fixture.php", BlobSHA256: blob, RuleID: "php.dynamic-request",
			RuleVersion: "1.2.0", Category: "backdoor", Severity: "high", Confidence: "medium", Line: 1,
		}},
	}
	if err := service.CompleteScan(ctx, agentID, scan.ID, ScanReport{
		Attempt: 1, Token: strings.Repeat("0", 64), Status: "failed",
	}, "00000000-0000-4000-8000-000000000001"); !errors.Is(err, ErrConflict) {
		t.Fatalf("CompleteScan(wrong token) error = %v, want ErrConflict", err)
	}
	if err := service.CompleteScan(ctx, agentID, scan.ID, report, "00000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	scans, err := service.ListScans(ctx, actor, publicRepo.ID)
	if err != nil || len(scans.Items) != 1 || scans.Items[0].Status != "completed" ||
		scans.Items[0].ResolvedCommit != commit || scans.Items[0].FindingsCount != 1 {
		t.Fatalf("ListScans = %+v, %v", scans, err)
	}
	detail, err := service.GetScan(ctx, actor, publicRepo.ID, scan.ID)
	if err != nil || len(detail.Findings) != 1 || detail.Findings[0].Path != "fixture.php" ||
		detail.Findings[0].CommitSHA != commit || detail.Findings[0].BlobSHA256 != blob {
		t.Fatalf("GetScan = %+v, %v", detail, err)
	}
	historyScan, err := service.CreateScan(ctx, actor, publicRepo.ID, ScanCreateRequest{IncludeHistory: true}, "00000000-0000-4000-8000-000000000001")
	if err != nil || !historyScan.IncludeHistory || historyScan.Status != "queued" {
		t.Fatalf("CreateScan(include history) = %+v, %v", historyScan, err)
	}
	historyLease, err := service.ClaimScan(ctx, agentID)
	if err != nil || !historyLease.IncludeHistory || historyLease.ScanID != historyScan.ID || historyLease.HistoryLimit != 3 {
		t.Fatalf("ClaimScan(history) = %+v, %v", historyLease, err)
	}
	if err := service.CompleteScan(ctx, agentID, historyScan.ID, ScanReport{
		Attempt: historyLease.Attempt, Token: historyLease.Token, Status: "completed",
		Coverage: "complete", ResolvedCommit: commit,
	}, "00000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	detail, err = service.GetScan(ctx, actor, publicRepo.ID, historyScan.ID)
	if err != nil || !detail.IncludeHistory || detail.Status != "completed" {
		t.Fatalf("GetScan(history) = %+v, %v", detail, err)
	}
	summary, err := service.ScanSummary(ctx, actor)
	if err != nil || summary.Completed != 2 || summary.Findings != 1 {
		t.Fatalf("ScanSummary = %+v, %v", summary, err)
	}
	testScan, err := service.TestRepository(ctx, actor, publicRepo.ID, "00000000-0000-4000-8000-000000000001")
	if err != nil || testScan.Status != "queued" || testScan.IncludeHistory {
		t.Fatalf("TestRepository = %+v, %v", testScan, err)
	}
	testLease, err := service.ClaimScan(ctx, agentID)
	if err != nil || testLease.ScanID != testScan.ID || testLease.HistoryLimit != 3 {
		t.Fatalf("ClaimScan(test) = %+v, %v", testLease, err)
	}
	if err := service.CompleteScan(ctx, agentID, testScan.ID, ScanReport{
		Attempt: testLease.Attempt, Token: testLease.Token, Status: "completed",
		Coverage: "complete", ResolvedCommit: commit,
	}, "00000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	scheduledRepo, err := service.CreateRepository(ctx, actor, CreateRepositoryRequest{
		AgentID: agentID, Name: "scheduled", URL: "https://github.com/owner/scheduled.git",
		DefaultBranch: "main", ScanIntervalMin: 5, HistoryCommitLimit: 7, ScanRetentionDays: 3,
	}, "00000000-0000-4000-8000-000000000001")
	if err != nil || scheduledRepo.ScanIntervalMin != 5 || scheduledRepo.HistoryCommitLimit != 7 || scheduledRepo.ScanRetentionDays != 3 {
		t.Fatalf("CreateRepository(scheduled) = %+v, %v", scheduledRepo, err)
	}
	created, err := service.RunScheduledScans(ctx)
	if err != nil || created != 1 {
		t.Fatalf("RunScheduledScans = %d, %v", created, err)
	}
	if created, err := service.RunScheduledScans(ctx); err != nil || created != 0 {
		t.Fatalf("RunScheduledScans(active) = %d, %v", created, err)
	}
	scheduledLease, err := service.ClaimScan(ctx, agentID)
	if err != nil || scheduledLease.RepositoryID != scheduledRepo.ID || scheduledLease.Ref != "main" ||
		scheduledLease.IncludeHistory || scheduledLease.HistoryLimit != 7 {
		t.Fatalf("ClaimScan(scheduled) = %+v, %v", scheduledLease, err)
	}
	if err := service.CompleteScan(ctx, agentID, scheduledLease.ScanID, ScanReport{
		Attempt: scheduledLease.Attempt, Token: scheduledLease.Token, Status: "completed",
		Coverage: "complete", ResolvedCommit: commit,
	}, "00000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	scheduledHistory, err := service.CreateScan(ctx, actor, scheduledRepo.ID, ScanCreateRequest{IncludeHistory: true}, "00000000-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	scheduledHistoryLease, err := service.ClaimScan(ctx, agentID)
	if err != nil || scheduledHistoryLease.ScanID != scheduledHistory.ID || !scheduledHistoryLease.IncludeHistory ||
		scheduledHistoryLease.HistoryLimit != 7 {
		t.Fatalf("ClaimScan(scheduled history) = %+v, %v", scheduledHistoryLease, err)
	}
	if err := service.CompleteScan(ctx, agentID, scheduledHistory.ID, ScanReport{
		Attempt: scheduledHistoryLease.Attempt, Token: scheduledHistoryLease.Token, Status: "completed",
		Coverage: "complete", ResolvedCommit: commit,
	}, "00000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	webhook, err := service.EnableWebhook(ctx, actor, publicRepo.ID, "00000000-0000-4000-8000-000000000001")
	if err != nil || !webhook.Enabled || len(webhook.Secret) < 32 || webhook.Path != "/api/v1/git/webhooks/"+publicRepo.ID {
		t.Fatalf("EnableWebhook = %+v, %v", webhook, err)
	}
	var sealed []byte
	if err := pool.QueryRow(ctx, `SELECT webhook_secret_ciphertext FROM heemalscan.git_repositories WHERE id=$1`, publicRepo.ID).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte(webhook.Secret)) {
		t.Fatal("webhook secret stored without encryption")
	}
	body := []byte(`{"ref":"refs/heads/main","after":"` + commit + `"}`)
	mac := hmac.New(sha256.New, []byte(webhook.Secret))
	mac.Write(body)
	signature := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	webhookRequest := WebhookRequest{Event: "push", Body: body, GitHubSignature: signature, DeliveryID: "delivery-1"}
	wrongRequest := webhookRequest
	wrongRequest.GitHubSignature = "sha256=" + strings.Repeat("0", 64)
	if _, err := service.HandleWebhook(ctx, publicRepo.ID, wrongRequest, "00000000-0000-4000-8000-000000000001"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("HandleWebhook(wrong signature) error = %v, want ErrUnauthorized", err)
	}
	first, err := service.HandleWebhook(ctx, publicRepo.ID, webhookRequest, "00000000-0000-4000-8000-000000000001")
	if err != nil || !first.Queued || first.Duplicate || first.Ref != "main" || first.ScanID == "" {
		t.Fatalf("HandleWebhook = %+v, %v", first, err)
	}
	replay, err := service.HandleWebhook(ctx, publicRepo.ID, webhookRequest, "00000000-0000-4000-8000-000000000001")
	if err != nil || !replay.Replay || replay.Queued || replay.ScanID != "" {
		t.Fatalf("HandleWebhook(replay) = %+v, %v", replay, err)
	}
	duplicateRequest := webhookRequest
	duplicateRequest.DeliveryID = "delivery-2"
	duplicate, err := service.HandleWebhook(ctx, publicRepo.ID, duplicateRequest, "00000000-0000-4000-8000-000000000001")
	if err != nil || !duplicate.Duplicate || duplicate.Queued || duplicate.ScanID != first.ScanID {
		t.Fatalf("HandleWebhook(duplicate) = %+v, %v", duplicate, err)
	}
	ignoredBody := []byte(`{"action":"closed","pull_request":{"head":{"ref":"feature/x"}}}`)
	mac = hmac.New(sha256.New, []byte(webhook.Secret))
	mac.Write(ignoredBody)
	ignoredRequest := WebhookRequest{Event: "pull_request", Body: ignoredBody,
		DeliveryID: "delivery-3", GitHubSignature: "sha256=" + hex.EncodeToString(mac.Sum(nil))}
	ignored, err := service.HandleWebhook(ctx, publicRepo.ID, ignoredRequest, "00000000-0000-4000-8000-000000000001")
	if err != nil || !ignored.Ignored || ignored.Queued {
		t.Fatalf("HandleWebhook(ignored action) = %+v, %v", ignored, err)
	}
	// GitLab token and Bitbucket signature formats, including replay protection.
	gitlabRequest := WebhookRequest{Event: "Merge Request Hook", GitLabToken: webhook.Secret,
		DeliveryID: "delivery-gitlab-1", Body: []byte(`{"object_kind":"merge_request","object_attributes":{"source_branch":"feature/gl","action":"open"}}`)}
	gitlabResult, err := service.HandleWebhook(ctx, publicRepo.ID, gitlabRequest, "00000000-0000-4000-8000-000000000001")
	if err != nil || !gitlabResult.Queued || gitlabResult.Ref != "feature/gl" {
		t.Fatalf("HandleWebhook(gitlab) = %+v, %v", gitlabResult, err)
	}
	bitbucketBody := []byte(`{"push":{"changes":[{"new":{"name":"feature/bb","type":"branch"}}]}}`)
	mac = hmac.New(sha256.New, []byte(webhook.Secret))
	mac.Write(bitbucketBody)
	bitbucketRequest := WebhookRequest{Event: "repo:push", BitbucketSignature: "sha256=" + hex.EncodeToString(mac.Sum(nil)),
		DeliveryID: "delivery-bb-1", Body: bitbucketBody}
	bitbucketResult, err := service.HandleWebhook(ctx, publicRepo.ID, bitbucketRequest, "00000000-0000-4000-8000-000000000001")
	if err != nil || !bitbucketResult.Queued || bitbucketResult.Ref != "feature/bb" {
		t.Fatalf("HandleWebhook(bitbucket) = %+v, %v", bitbucketResult, err)
	}
	// Claim and complete the GitHub webhook scan, then retry it.
	webhookLease, err := service.ClaimScan(ctx, agentID)
	if err != nil || webhookLease.ScanID != first.ScanID || webhookLease.IncludeHistory || webhookLease.Ref != "main" {
		t.Fatalf("ClaimScan(webhook) = %+v, %v", webhookLease, err)
	}
	if err := service.CompleteScan(ctx, agentID, first.ScanID, ScanReport{
		Attempt: webhookLease.Attempt, Token: webhookLease.Token, Status: "failed",
		ErrorCode: "git_clone_failed", Coverage: "failed",
	}, "00000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	retried, err := service.RetryScan(ctx, actor, publicRepo.ID, first.ScanID, "00000000-0000-4000-8000-000000000001")
	if err != nil || retried.Status != "queued" || retried.Ref != "main" || retried.ID == first.ScanID {
		t.Fatalf("RetryScan = %+v, %v", retried, err)
	}
	canceled, err := service.CancelScan(ctx, actor, publicRepo.ID, retried.ID, "00000000-0000-4000-8000-000000000001")
	if err != nil || canceled.Status != "canceled" || canceled.FinishedAt == nil {
		t.Fatalf("CancelScan = %+v, %v", canceled, err)
	}
	if _, err := service.CancelScan(ctx, actor, publicRepo.ID, retried.ID, "00000000-0000-4000-8000-000000000001"); !errors.Is(err, ErrConflict) {
		t.Fatalf("CancelScan(canceled) error = %v, want ErrConflict", err)
	}
	filtered, err := service.ListScansQuery(ctx, actor, publicRepo.ID, ScanListQuery{Status: "canceled", Limit: 1})
	if err != nil || filtered.Total != 1 || len(filtered.Items) != 1 || filtered.Items[0].ID != retried.ID {
		t.Fatalf("ListScansQuery(canceled) = %+v, %v", filtered, err)
	}
	historyOnly := true
	historyList, err := service.ListScansQuery(ctx, actor, publicRepo.ID, ScanListQuery{IncludeHistory: &historyOnly})
	if err != nil || historyList.Total != 1 || len(historyList.Items) != 1 || historyList.Items[0].ID != historyScan.ID {
		t.Fatalf("ListScansQuery(history) = %+v, %v", historyList, err)
	}
	filteredDetail, err := service.GetScanQuery(ctx, actor, publicRepo.ID, scan.ID, FindingQuery{Severity: "high", Limit: 1})
	if err != nil || filteredDetail.TotalFindings != 1 || len(filteredDetail.Findings) != 1 || filteredDetail.Limit != 1 {
		t.Fatalf("GetScanQuery(severity) = %+v, %v", filteredDetail, err)
	}
	emptyDetail, err := service.GetScanQuery(ctx, actor, publicRepo.ID, scan.ID, FindingQuery{Severity: "critical"})
	if err != nil || emptyDetail.TotalFindings != 0 || len(emptyDetail.Findings) != 0 {
		t.Fatalf("GetScanQuery(critical) = %+v, %v", emptyDetail, err)
	}
	knownHosts, err := service.SetKnownHosts(ctx, actor, agentID, UpdateKnownHostsRequest{
		KnownHosts: "[git.example.com]:22 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA\n",
	}, "00000000-0000-4000-8000-000000000001")
	if err != nil || knownHosts.KnownHosts == "" {
		t.Fatalf("SetKnownHosts = %+v, %v", knownHosts, err)
	}
	loadedKnownHosts, err := service.GetKnownHosts(ctx, actor, agentID)
	if err != nil || loadedKnownHosts.KnownHosts != knownHosts.KnownHosts {
		t.Fatalf("GetKnownHosts = %+v, %v", loadedKnownHosts, err)
	}
	hostLease, err := service.ClaimScan(ctx, agentID)
	if err != nil || hostLease.KnownHosts != knownHosts.KnownHosts {
		t.Fatalf("ClaimScan(known hosts) = %+v, %v", hostLease, err)
	}
	deliveries, err := service.ListWebhookDeliveries(ctx, actor, publicRepo.ID, 100)
	if err != nil || len(deliveries) < 4 {
		t.Fatalf("ListWebhookDeliveries = %+v, %v", deliveries, err)
	}
	foundDelivery := false
	for _, delivery := range deliveries {
		if delivery.DeliveryID == "delivery-1" && delivery.Event == "push" && delivery.Ref == "main" && delivery.ScanID == first.ScanID {
			foundDelivery = true
		}
	}
	if !foundDelivery {
		t.Fatalf("webhook delivery log missing delivery-1: %+v", deliveries)
	}
	retriedDelivery, err := service.RetryWebhookDelivery(ctx, actor, publicRepo.ID, "delivery-1", "00000000-0000-4000-8000-000000000001")
	if err != nil || !retriedDelivery.Queued || retriedDelivery.Ref != "main" || retriedDelivery.ScanID == "" {
		t.Fatalf("RetryWebhookDelivery = %+v, %v", retriedDelivery, err)
	}
	if _, err := service.RetryWebhookDelivery(ctx, actor, publicRepo.ID, "missing-delivery", "00000000-0000-4000-8000-000000000001"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RetryWebhookDelivery(missing) error = %v, want ErrNotFound", err)
	}
	deliveries, err = service.ListWebhookDeliveries(ctx, actor, publicRepo.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	foundRetry := false
	for _, delivery := range deliveries {
		if strings.HasPrefix(delivery.DeliveryID, "retry-") && delivery.Outcome == "retried" && delivery.ScanID == retriedDelivery.ScanID {
			foundRetry = true
		}
	}
	if !foundRetry {
		t.Fatalf("retried webhook delivery missing: %+v", deliveries)
	}
	findingList, err := service.ListGitFindings(ctx, actor, GitFindingQuery{Limit: 50})
	if err != nil || findingList.Total != 1 || len(findingList.Items) != 1 || len(findingList.Owners) == 0 {
		t.Fatalf("ListGitFindings = %+v, %v", findingList, err)
	}
	finding := findingList.Items[0]
	if finding.Path != "fixture.php" || finding.RuleID != "php.dynamic-request" ||
		finding.Occurrences != 1 || finding.Status != "new" || finding.Plan != nil {
		t.Fatalf("Git finding = %+v", finding)
	}
	reviewed, err := service.UpdateGitFindingStatus(ctx, actor, finding.ID, "reviewed", finding.Version, "00000000-0000-4000-8000-000000000001")
	if err != nil || reviewed.Status != "reviewed" || reviewed.Version != finding.Version+1 {
		t.Fatalf("UpdateGitFindingStatus = %+v, %v", reviewed, err)
	}
	if _, err := service.UpdateGitFindingStatus(ctx, actor, finding.ID, "ignored", finding.Version, "00000000-0000-4000-8000-000000000001"); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateGitFindingStatus(stale) error = %v, want ErrConflict", err)
	}
	completeNextScan := func(repoID string, report ScanReport) {
		t.Helper()
		scan, createErr := service.CreateScan(ctx, actor, repoID, ScanCreateRequest{Ref: "main"}, "00000000-0000-4000-8000-000000000001")
		if createErr != nil {
			t.Fatalf("CreateScan(auto verification) = %v", createErr)
		}
		for attempt := 0; attempt < 30; attempt++ {
			lease, claimErr := service.ClaimScan(ctx, agentID)
			if claimErr != nil {
				t.Fatalf("ClaimScan(auto verification) = %v", claimErr)
			}
			if lease.ScanID == scan.ID {
				report.Attempt, report.Token = lease.Attempt, lease.Token
				if report.ResolvedCommit == "" {
					report.ResolvedCommit = commit
				}
				if report.Status == "" {
					report.Status, report.Coverage = "completed", "complete"
				}
				if completeErr := service.CompleteScan(ctx, agentID, scan.ID, report, "00000000-0000-4000-8000-000000000001"); completeErr != nil {
					t.Fatalf("CompleteScan(auto verification) = %v", completeErr)
				}
				return
			}
			if completeErr := service.CompleteScan(ctx, agentID, lease.ScanID, ScanReport{
				Attempt: lease.Attempt, Token: lease.Token, Status: "completed",
				Coverage: "complete", ResolvedCommit: commit,
			}, "00000000-0000-4000-8000-000000000001"); completeErr != nil {
				t.Fatalf("CompleteScan(drain) = %v", completeErr)
			}
		}
		t.Fatal("auto verification scan was not claimed")
	}
	due := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	plan, err := service.SaveGitPlan(ctx, actor, finding.ID, GitPlanInput{
		Status: "planned", OwnerID: adminID, Reason: "upgrade dependency", DueAt: &due,
	}, 0, "00000000-0000-4000-8000-000000000001")
	if err != nil || plan.Status != "planned" || plan.Version != 1 || plan.OwnerID != adminID ||
		plan.Owner != "git.admin" || plan.Reason != "upgrade dependency" {
		t.Fatalf("SaveGitPlan(create) = %+v, %v", plan, err)
	}
	if _, err := service.SaveGitPlan(ctx, actor, finding.ID, GitPlanInput{Status: "planned"}, 0, "00000000-0000-4000-8000-000000000001"); !errors.Is(err, ErrConflict) {
		t.Fatalf("SaveGitPlan(existing version 0) error = %v, want ErrConflict", err)
	}
	if _, err := service.SaveGitPlan(ctx, actor, finding.ID, GitPlanInput{Status: "risk_accepted", Reason: "temporary"}, plan.Version, "00000000-0000-4000-8000-000000000001"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("SaveGitPlan(risk without expiry) error = %v, want ErrInvalid", err)
	}
	awaiting, err := service.SaveGitPlan(ctx, actor, finding.ID, GitPlanInput{
		Status: "awaiting_verification", OwnerID: adminID, Reason: "waiting for scan",
	}, plan.Version, "00000000-0000-4000-8000-000000000001")
	if err != nil || awaiting.Status != "awaiting_verification" || awaiting.Version != 2 {
		t.Fatalf("SaveGitPlan(awaiting) = %+v, %v", awaiting, err)
	}
	completeNextScan(publicRepo.ID, ScanReport{})
	verified, err := service.ListGitFindings(ctx, actor, GitFindingQuery{Status: "reviewed", Severity: "high"})
	if err != nil || len(verified.Items) != 1 || verified.Items[0].Plan == nil ||
		verified.Items[0].Plan.Status != "verified_fixed" || verified.Items[0].Plan.VerifiedAt == nil ||
		verified.Items[0].Plan.Version != 3 {
		t.Fatalf("ListGitFindings(auto verified) = %+v, %v", verified, err)
	}
	completeNextScan(publicRepo.ID, ScanReport{
		FilesProcessed: 1,
		Findings: []ScanFinding{{
			CommitSHA: commit, Path: "fixture.php", BlobSHA256: strings.Repeat("b", 64),
			RuleID: "php.dynamic-request", RuleVersion: "1.2.0", Category: "backdoor",
			Severity: "high", Confidence: "medium", Line: 1,
		}},
	})
	reopened, err := service.ListGitFindings(ctx, actor, GitFindingQuery{Status: "reviewed", Severity: "high"})
	if err != nil || len(reopened.Items) != 1 || reopened.Items[0].Plan == nil ||
		reopened.Items[0].Plan.Status != "needs_review" || reopened.Items[0].Plan.VerifiedAt != nil ||
		reopened.Items[0].Plan.Version != 4 {
		t.Fatalf("ListGitFindings(reopened) = %+v, %v", reopened, err)
	}
	noticeList, err := service.ListGitPlanNotices(ctx, actor, 50)
	if err != nil {
		t.Fatal(err)
	}
	hasNotice := func(kind string) bool {
		for _, notice := range noticeList {
			if notice.Kind == kind && notice.FindingID == finding.ID {
				return true
			}
		}
		return false
	}
	for _, kind := range []string{"remediation.deadline_changed", "remediation.verified", "remediation.reopened"} {
		if !hasNotice(kind) {
			t.Fatalf("missing Git plan notification %s in %+v", kind, noticeList)
		}
	}
	if len(noticeList) > 0 {
		if err := service.ReadGitPlanNotice(ctx, actor, noticeList[0].ID); err != nil {
			t.Fatalf("ReadGitPlanNotice = %v", err)
		}
	}
	expiry := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	accepted, err := service.SaveGitPlan(ctx, actor, finding.ID, GitPlanInput{
		Status: "risk_accepted", Reason: "temporary", RiskExpiresAt: &expiry,
	}, reopened.Items[0].Plan.Version, "00000000-0000-4000-8000-000000000001")
	if err != nil || accepted.Status != "risk_accepted" || accepted.Version != 5 || accepted.RiskExpiresAt == nil {
		t.Fatalf("SaveGitPlan(risk accepted) = %+v, %v", accepted, err)
	}
	verifiedManual, err := service.SaveGitPlan(ctx, actor, finding.ID, GitPlanInput{
		Status: "verified_fixed",
	}, accepted.Version, "00000000-0000-4000-8000-000000000001")
	if err != nil || verifiedManual.Status != "verified_fixed" || verifiedManual.VerifiedAt == nil || verifiedManual.Version != 6 {
		t.Fatalf("SaveGitPlan(verified) = %+v, %v", verifiedManual, err)
	}
	if _, err := service.SaveGitPlan(ctx, actor, finding.ID, GitPlanInput{Status: "planned"}, verifiedManual.Version, "00000000-0000-4000-8000-000000000001"); !errors.Is(err, ErrConflict) {
		t.Fatalf("SaveGitPlan(after verified) error = %v, want ErrConflict", err)
	}
	withPlan, err := service.ListGitFindings(ctx, actor, GitFindingQuery{Status: "reviewed", Severity: "high"})
	if err != nil || len(withPlan.Items) != 1 || withPlan.Items[0].Plan == nil || withPlan.Items[0].Plan.Status != "verified_fixed" {
		t.Fatalf("ListGitFindings(with plan) = %+v, %v", withPlan, err)
	}

	// Pull request webhook metadata, lockfile advisory matching, and GitHub status/comment reporting.
	type githubCall struct {
		Method, Path, Auth, Token, Body string
	}
	var callsMu sync.Mutex
	var calls []githubCall
	github := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		callsMu.Lock()
		calls = append(calls, githubCall{r.Method, r.URL.EscapedPath(), r.Header.Get("Authorization"),
			r.Header.Get("PRIVATE-TOKEN"), string(body)})
		callsMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pulls/42"):
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("diff --git a/fixture.php b/fixture.php\n--- a/fixture.php\n+++ b/fixture.php\n@@ -1 +1 @@\n+<?php echo 1;\n" +
				"diff --git a/package-lock.json b/package-lock.json\n--- a/package-lock.json\n+++ b/package-lock.json\n@@ -1 +1 @@\n" +
				`+{"node_modules/@fixture/demo":{"version":"1.0.0"}}` + "\n"))
			return
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/merge_requests/4/changes"):
			_, _ = w.Write([]byte(`{"changes":[{"old_path":"feature.php","new_path":"feature.php","diff":"@@ -1 +1 @@\n+<?php echo 1;"}]}`))
			return
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pullrequests/5/diff"):
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("--- a/feature.php\n+++ b/feature.php\n@@ -1 +1 @@\n+<?php echo 1;\n"))
			return
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pull-requests/9/diff"):
			_, _ = w.Write([]byte(`{"diffs":[{"source":{"toString":"feature.php"},"destination":{"toString":"feature.php"},` +
				`"hunks":[{"segments":[{"type":"ADDED","lines":[{"destination":1}]}]}]}]}`))
			return
		case strings.HasSuffix(r.URL.Path, "/check-runs") && r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`{"id":321}`))
			return
		case r.Method == http.MethodDelete &&
			(strings.HasPrefix(r.URL.Path, "/repos/owner/pr-repo/pulls/comments/") ||
				strings.HasSuffix(r.URL.Path, "/merge_requests/3/notes/778") ||
				strings.HasSuffix(r.URL.Path, "/pullrequests/5/comments/779") ||
				strings.HasSuffix(r.URL.Path, "/pull-requests/9/comments/780")):
			w.WriteHeader(http.StatusNoContent)
			return
		case strings.Contains(r.URL.Path, "/check-runs/321") && r.Method == http.MethodPatch:
			_, _ = w.Write([]byte(`{"id":321}`))
			return
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/comments/"):
			_, _ = w.Write([]byte(`{"id":88,"version":3}`))
			return
		}
		id := int64(0)
		switch {
		case strings.HasSuffix(r.URL.Path, "/pulls/42/comments") && r.Method == http.MethodPost:
			id = 91
		case strings.Contains(r.URL.Path, "/pulls/comments/") && r.Method == http.MethodPatch:
			id = 91
		case strings.HasSuffix(r.URL.Path, "/issues/42/comments") && r.Method == http.MethodPost:
			id = 55
		case strings.Contains(r.URL.Path, "/issues/comments/") && r.Method == http.MethodPatch:
			id = 55
		case strings.HasSuffix(r.URL.Path, "/notes") && r.Method == http.MethodPost:
			id = 66
		case strings.Contains(r.URL.Path, "/pullrequests/") && strings.HasSuffix(r.URL.Path, "/comments") && r.Method == http.MethodPost:
			id = 77
		case strings.Contains(r.URL.Path, "/pull-requests/") && strings.HasSuffix(r.URL.Path, "/comments") && r.Method == http.MethodPost:
			id = 88
			if strings.Contains(string(body), `"anchor"`) {
				id = 92
			}
		}
		if strings.HasSuffix(r.URL.Path, "/discussions") && r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"d1","notes":[{"id":667}]}`))
			return
		}
		if id > 0 {
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"id":%d}`, id)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer github.Close()
	service.githubAPI = github.URL
	service.gitlabAPI = github.URL
	service.bitbucketAPI = github.URL
	importGitTestAdvisory(t, ctx, pool, actor, "osv-npm", "@fixture/demo", "CVE-2026-77777", "1.0.1")
	prCredential, err := service.CreateCredential(ctx, actor, CreateCredentialRequest{
		Name: "PR token", Kind: "token", Username: "x-access-token", Secret: "ghp_pr_report_1234567890",
	}, "00000000-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	prRepo, err := service.CreateRepository(ctx, actor, CreateRepositoryRequest{
		AgentID: agentID, Name: "pr-repo", URL: "https://github.com/owner/pr-repo.git",
		CredentialID: prCredential.ID, DefaultBranch: "main",
	}, "00000000-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	prWebhook, err := service.EnableWebhook(ctx, actor, prRepo.ID, "00000000-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	headCommit := strings.Repeat("b", 40)
	baseCommit := strings.Repeat("c", 40)
	prBody := []byte(fmt.Sprintf(`{"action":"opened","number":42,"pull_request":{"head":{"ref":"feature/pr","sha":"%s"},"base":{"ref":"main","sha":"%s"}}}`, headCommit, baseCommit))
	mac = hmac.New(sha256.New, []byte(prWebhook.Secret))
	mac.Write(prBody)
	prResult, err := service.HandleWebhook(ctx, prRepo.ID, WebhookRequest{
		Event: "pull_request", Body: prBody, DeliveryID: "pr-delivery-1",
		GitHubSignature: "sha256=" + hex.EncodeToString(mac.Sum(nil)),
	}, "00000000-0000-4000-8000-000000000001")
	if err != nil || !prResult.Queued || prResult.Ref != "feature/pr" {
		t.Fatalf("HandleWebhook(PR) = %+v, %v", prResult, err)
	}
	var prLease ScanLease
	for attempt := 0; attempt < 12; attempt++ {
		lease, claimErr := service.ClaimScan(ctx, agentID)
		if claimErr != nil {
			t.Fatalf("ClaimScan(PR drain) = %v", claimErr)
		}
		if lease.ScanID == prResult.ScanID {
			prLease = lease
			break
		}
		if err := service.CompleteScan(ctx, agentID, lease.ScanID, ScanReport{
			Attempt: lease.Attempt, Token: lease.Token, Status: "completed",
			Coverage: "complete", ResolvedCommit: commit,
		}, "00000000-0000-4000-8000-000000000001"); err != nil {
			t.Fatal(err)
		}
	}
	if prLease.ScanID != prResult.ScanID || prLease.BaseSHA != baseCommit || prLease.Ref != headCommit ||
		prLease.PullRequestNumber != 42 {
		t.Fatalf("ClaimScan(PR) = %+v", prLease)
	}
	if err := service.CompleteScan(ctx, agentID, prResult.ScanID, ScanReport{
		Attempt: prLease.Attempt, Token: prLease.Token, Status: "completed", Coverage: "complete",
		ResolvedCommit: headCommit, FilesProcessed: 2,
		Findings: []ScanFinding{{
			CommitSHA: headCommit, Path: "fixture.php", BlobSHA256: strings.Repeat("e", 64),
			RuleID: "php.dynamic-request", RuleVersion: "1.2.0", Category: "backdoor",
			Severity: "high", Confidence: "medium", Line: 1,
		}},
		Components: []agentlink.Component{{
			Ecosystem: "npm", Name: "@fixture/demo", Version: "1.0.0", Source: "declared",
			Location: "package-lock.json", Kind: "direct",
		}},
	}, "00000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	prDetail, err := service.GetScan(ctx, actor, prRepo.ID, prResult.ScanID)
	if err != nil || prDetail.PullRequestNumber != 42 || prDetail.BaseSHA != baseCommit || prDetail.HeadSHA != headCommit ||
		len(prDetail.Components) != 1 || len(prDetail.Vulnerabilities) != 1 ||
		prDetail.Vulnerabilities[0].AdvisoryID != "TEST-IMAGE-1" || prDetail.Vulnerabilities[0].FixedVersion != "1.0.1" {
		t.Fatalf("GetScan(PR) = %+v, %v", prDetail, err)
	}
	prFindings, err := service.ListGitFindings(ctx, actor, GitFindingQuery{RepositoryID: prRepo.ID, Limit: 10})
	if err != nil || prFindings.Total != 2 {
		t.Fatalf("ListGitFindings(PR) = %+v, %v", prFindings, err)
	}
	var vulnerabilityFinding *GitFinding
	for index := range prFindings.Items {
		if prFindings.Items[index].Category == "vulnerability" {
			vulnerabilityFinding = &prFindings.Items[index]
		}
	}
	if vulnerabilityFinding == nil || vulnerabilityFinding.RuleID != "vuln:TEST-IMAGE-1" ||
		vulnerabilityFinding.Details == nil || vulnerabilityFinding.Details.FixedVersion != "1.0.1" ||
		vulnerabilityFinding.Details.Summary == "" || vulnerabilityFinding.Path != "package-lock.json" {
		t.Fatalf("vulnerability Git finding = %+v", vulnerabilityFinding)
	}
	sent, err := service.ProcessGitPRReports(ctx, 5)
	if err != nil || sent != 1 {
		t.Fatalf("ProcessGitPRReports = %d, %v", sent, err)
	}
	callsMu.Lock()
	recorded := append([]githubCall{}, calls...)
	callsMu.Unlock()
	if len(recorded) != 6 {
		t.Fatalf("GitHub API calls = %+v", recorded)
	}
	if recorded[0].Method != http.MethodPost || recorded[0].Path != "/repos/owner/pr-repo/statuses/"+headCommit ||
		recorded[0].Auth != "Bearer ghp_pr_report_1234567890" || !strings.Contains(recorded[0].Body, `"state":"failure"`) ||
		!strings.Contains(recorded[0].Body, `"context":"heemalscan/git-scan"`) {
		t.Fatalf("GitHub status call = %+v", recorded[0])
	}
	if recorded[1].Method != http.MethodPost || recorded[1].Path != "/repos/owner/pr-repo/issues/42/comments" ||
		!strings.Contains(recorded[1].Body, "fixture.php") || !strings.Contains(recorded[1].Body, "vuln:TEST-IMAGE-1") ||
		!strings.Contains(recorded[1].Body, "Suggested fixes") ||
		!strings.Contains(recorded[1].Body, "npm install @fixture/demo@1.0.1") {
		t.Fatalf("GitHub comment call = %+v", recorded[1])
	}
	if recorded[2].Method != http.MethodGet || recorded[2].Path != "/repos/owner/pr-repo/pulls/42" {
		t.Fatalf("GitHub diff call = %+v", recorded[2])
	}
	if recorded[3].Method != http.MethodPost || recorded[3].Path != "/repos/owner/pr-repo/check-runs" ||
		!strings.Contains(recorded[3].Body, `"name":"HeemalScan Git scan"`) ||
		!strings.Contains(recorded[3].Body, `"head_sha":"`+headCommit+`"`) ||
		!strings.Contains(recorded[3].Body, `"conclusion":"failure"`) ||
		!strings.Contains(recorded[3].Body, `"annotations"`) ||
		!strings.Contains(recorded[3].Body, `"path":"fixture.php"`) ||
		!strings.Contains(recorded[3].Body, `"annotation_level":"failure"`) ||
		!strings.Contains(recorded[3].Body, "Suggested fix") || !strings.Contains(recorded[3].Body, "npm install") {
		t.Fatalf("GitHub check run call = %+v", recorded[3])
	}
	if recorded[4].Method != http.MethodPost || recorded[4].Path != "/repos/owner/pr-repo/pulls/42/comments" ||
		!strings.Contains(recorded[4].Body, `"commit_id":"`+headCommit+`"`) ||
		!strings.Contains(recorded[4].Body, `"path":"fixture.php"`) ||
		!strings.Contains(recorded[4].Body, `"line":1`) || !strings.Contains(recorded[4].Body, `"side":"RIGHT"`) {
		t.Fatalf("GitHub inline comment call = %+v", recorded[4])
	}
	if recorded[5].Method != http.MethodPost || recorded[5].Path != "/repos/owner/pr-repo/pulls/42/comments" ||
		!strings.Contains(recorded[5].Body, `"path":"package-lock.json"`) ||
		!strings.Contains(recorded[5].Body, "vuln:TEST-IMAGE-1") ||
		!strings.Contains(recorded[5].Body, "Suggested fix:") ||
		!strings.Contains(recorded[5].Body, "npm install @fixture/demo@1.0.1") ||
		!strings.Contains(recorded[5].Body, "```suggestion") ||
		!strings.Contains(recorded[5].Body, "1.0.1") {
		t.Fatalf("GitHub vulnerability inline comment call = %+v", recorded[5])
	}
	var reportStatus string
	var commentID, checkRunID int64
	if err := pool.QueryRow(ctx, `SELECT status,comment_id,check_run_id FROM heemalscan.git_pr_reports WHERE scan_id=$1`,
		prResult.ScanID).Scan(&reportStatus, &commentID, &checkRunID); err != nil || reportStatus != "sent" || commentID != 55 || checkRunID != 321 {
		t.Fatalf("PR report row = %q, %d, %d, %v", reportStatus, commentID, checkRunID, err)
	}
	var inlineID int64
	if err := pool.QueryRow(ctx, `SELECT comment_id FROM heemalscan.git_pr_inline_comments WHERE repository_id=$1`,
		prRepo.ID).Scan(&inlineID); err != nil || inlineID != 91 {
		t.Fatalf("inline comment row = %d, %v", inlineID, err)
	}
	reportList, err := service.ListGitPRReports(ctx, actor, prRepo.ID, 20)
	if err != nil || len(reportList) != 1 || reportList[0].ScanID != prResult.ScanID || reportList[0].Status != "sent" {
		t.Fatalf("ListGitPRReports = %+v, %v", reportList, err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO heemalscan.git_pr_inline_comments
		(repository_id,pull_request_number,finding_key,comment_id) VALUES($1,42,'stale-key',777)`, prRepo.ID); err != nil {
		t.Fatal(err)
	}
	retriedReport, err := service.RetryGitPRReport(ctx, actor, prRepo.ID, prResult.ScanID, "00000000-0000-4000-8000-000000000001")
	if err != nil || retriedReport.Status != "pending" || retriedReport.Attempts != 0 {
		t.Fatalf("RetryGitPRReport = %+v, %v", retriedReport, err)
	}
	callsMu.Lock()
	calls = calls[:0]
	callsMu.Unlock()
	if sent, err = service.ProcessGitPRReports(ctx, 1); err != nil || sent != 1 {
		t.Fatalf("ProcessGitPRReports(retry) = %d, %v", sent, err)
	}
	callsMu.Lock()
	retriedCalls := append([]githubCall{}, calls...)
	callsMu.Unlock()
	if len(retriedCalls) != 7 || retriedCalls[1].Method != http.MethodPatch ||
		retriedCalls[1].Path != "/repos/owner/pr-repo/issues/comments/55" ||
		retriedCalls[2].Method != http.MethodGet ||
		retriedCalls[3].Method != http.MethodPatch || retriedCalls[3].Path != "/repos/owner/pr-repo/check-runs/321" ||
		retriedCalls[4].Method != http.MethodPatch ||
		retriedCalls[4].Path != "/repos/owner/pr-repo/pulls/comments/91" ||
		retriedCalls[5].Method != http.MethodPatch ||
		retriedCalls[5].Path != "/repos/owner/pr-repo/pulls/comments/91" ||
		retriedCalls[6].Method != http.MethodDelete ||
		retriedCalls[6].Path != "/repos/owner/pr-repo/pulls/comments/777" {
		t.Fatalf("GitHub retry calls = %+v", retriedCalls)
	}
	var staleRows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM heemalscan.git_pr_inline_comments
		WHERE repository_id=$1 AND finding_key='stale-key'`, prRepo.ID).Scan(&staleRows); err != nil || staleRows != 0 {
		t.Fatalf("stale inline comment rows = %d, %v", staleRows, err)
	}

	// GitLab and Bitbucket PR status/comment delivery uses the same report queue.
	glCredential, err := service.CreateCredential(ctx, actor, CreateCredentialRequest{
		Name: "GL token", Kind: "token", Username: "oauth2", Secret: "glpat_fixture_1234567890",
	}, "00000000-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	glRepo, err := service.CreateRepository(ctx, actor, CreateRepositoryRequest{
		AgentID: agentID, Name: "gl-repo", URL: "https://gitlab.com/group/sub/proj.git",
		CredentialID: glCredential.ID, DefaultBranch: "main",
	}, "00000000-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	glWebhook, err := service.EnableWebhook(ctx, actor, glRepo.ID, "00000000-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	glBody := []byte(fmt.Sprintf(`{"object_kind":"merge_request","object_attributes":{"iid":3,"action":"open","source_branch":"feature/gl","target_branch":"main","last_commit":{"id":"%s"},"diff_refs":{"base_sha":"%s","head_sha":"%s"}}}`, headCommit, baseCommit, headCommit))
	glResult, err := service.HandleWebhook(ctx, glRepo.ID, WebhookRequest{
		Event: "Merge Request Hook", Body: glBody, GitLabToken: glWebhook.Secret, DeliveryID: "gl-pr-1",
	}, "00000000-0000-4000-8000-000000000001")
	if err != nil || !glResult.Queued {
		t.Fatalf("HandleWebhook(GitLab PR) = %+v, %v", glResult, err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO heemalscan.git_pr_inline_comments
		(repository_id,pull_request_number,finding_key,comment_id) VALUES($1,3,'stale-gl',778)`, glRepo.ID); err != nil {
		t.Fatal(err)
	}
	glLease := claimSpecificScan(t, service, ctx, agentID, glResult.ScanID, headCommit)
	if glLease.PullRequestNumber != 3 || glLease.BaseSHA != baseCommit {
		t.Fatalf("GitLab PR lease = %+v", glLease)
	}
	if err := service.CompleteScan(ctx, agentID, glResult.ScanID, ScanReport{
		Attempt: glLease.Attempt, Token: glLease.Token, Status: "completed",
		Coverage: "complete", ResolvedCommit: headCommit,
	}, "00000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	callsMu.Lock()
	calls = calls[:0]
	callsMu.Unlock()
	if sent, err = service.ProcessGitPRReports(ctx, 1); err != nil || sent != 1 {
		t.Fatalf("ProcessGitPRReports(GitLab) = %d, %v", sent, err)
	}
	callsMu.Lock()
	glCalls := append([]githubCall{}, calls...)
	callsMu.Unlock()
	if len(glCalls) != 3 ||
		glCalls[0].Path != "/projects/group%2Fsub%2Fproj/statuses/"+headCommit ||
		glCalls[0].Token != "glpat_fixture_1234567890" || !strings.Contains(glCalls[0].Body, `"state":"success"`) ||
		glCalls[1].Path != "/projects/group%2Fsub%2Fproj/merge_requests/3/notes" ||
		!strings.Contains(glCalls[1].Body, "HeemalScan") ||
		glCalls[2].Method != http.MethodDelete ||
		glCalls[2].Path != "/projects/group%2Fsub%2Fproj/merge_requests/3/notes/778" {
		t.Fatalf("GitLab PR calls = %+v", glCalls)
	}

	bbCredential, err := service.CreateCredential(ctx, actor, CreateCredentialRequest{
		Name: "BB token", Kind: "token", Username: "x-token-auth", Secret: "bb_fixture_1234567890",
	}, "00000000-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	bbRepo, err := service.CreateRepository(ctx, actor, CreateRepositoryRequest{
		AgentID: agentID, Name: "bb-repo", URL: "https://bitbucket.org/owner/bb-repo.git",
		CredentialID: bbCredential.ID, DefaultBranch: "main",
	}, "00000000-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	bbWebhook, err := service.EnableWebhook(ctx, actor, bbRepo.ID, "00000000-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	bbBody := []byte(fmt.Sprintf(`{"pullrequest":{"id":5,"source":{"branch":{"name":"feature/bb"},"commit":{"hash":"%s"}},"destination":{"branch":{"name":"main"}}}}`, headCommit))
	bbMac := hmac.New(sha256.New, []byte(bbWebhook.Secret))
	bbMac.Write(bbBody)
	bbResult, err := service.HandleWebhook(ctx, bbRepo.ID, WebhookRequest{
		Event: "pullrequest:created", Body: bbBody, DeliveryID: "bb-pr-1",
		BitbucketSignature: "sha256=" + hex.EncodeToString(bbMac.Sum(nil)),
	}, "00000000-0000-4000-8000-000000000001")
	if err != nil || !bbResult.Queued {
		t.Fatalf("HandleWebhook(Bitbucket PR) = %+v, %v", bbResult, err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO heemalscan.git_pr_inline_comments
		(repository_id,pull_request_number,finding_key,comment_id) VALUES($1,5,'stale-bb',779)`, bbRepo.ID); err != nil {
		t.Fatal(err)
	}
	bbLease := claimSpecificScan(t, service, ctx, agentID, bbResult.ScanID, headCommit)
	if bbLease.PullRequestNumber != 5 {
		t.Fatalf("Bitbucket PR lease = %+v", bbLease)
	}
	if err := service.CompleteScan(ctx, agentID, bbResult.ScanID, ScanReport{
		Attempt: bbLease.Attempt, Token: bbLease.Token, Status: "completed",
		Coverage: "complete", ResolvedCommit: headCommit,
		Findings: []ScanFinding{{
			CommitSHA: headCommit, Path: "feature.php", BlobSHA256: strings.Repeat("e", 64),
			RuleID: "php.dynamic-request", RuleVersion: "1.2.0", Category: "backdoor",
			Severity: "high", Confidence: "medium", Line: 1,
		}},
	}, "00000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	callsMu.Lock()
	calls = calls[:0]
	callsMu.Unlock()
	if sent, err = service.ProcessGitPRReports(ctx, 1); err != nil || sent != 1 {
		t.Fatalf("ProcessGitPRReports(Bitbucket) = %d, %v", sent, err)
	}
	callsMu.Lock()
	bbCalls := append([]githubCall{}, calls...)
	callsMu.Unlock()
	if len(bbCalls) != 5 ||
		bbCalls[0].Path != "/repositories/owner/bb-repo/commit/"+headCommit+"/statuses/build" ||
		bbCalls[0].Auth != "Bearer bb_fixture_1234567890" || !strings.Contains(bbCalls[0].Body, `"state":"FAILED"`) ||
		bbCalls[1].Path != "/repositories/owner/bb-repo/pullrequests/5/comments" ||
		!strings.Contains(bbCalls[1].Body, "feature.php") ||
		bbCalls[2].Method != http.MethodGet || bbCalls[2].Path != "/repositories/owner/bb-repo/pullrequests/5/diff" ||
		bbCalls[3].Path != "/repositories/owner/bb-repo/pullrequests/5/comments" ||
		!strings.Contains(bbCalls[3].Body, `"inline"`) || !strings.Contains(bbCalls[3].Body, `"path":"feature.php"`) ||
		bbCalls[4].Method != http.MethodDelete ||
		bbCalls[4].Path != "/repositories/owner/bb-repo/pullrequests/5/comments/779" {
		t.Fatalf("Bitbucket PR calls = %+v", bbCalls)
	}

	// Self-hosted providers configured per repository.
	selfGLRepo, err := service.CreateRepository(ctx, actor, CreateRepositoryRequest{
		AgentID: agentID, Name: "self-gl", URL: "https://gitlab.example.com/self/proj.git",
		CredentialID: glCredential.ID, DefaultBranch: "main", PRProvider: "gitlab",
	}, "00000000-0000-4000-8000-000000000001")
	if err != nil || selfGLRepo.PRProvider != "gitlab" {
		t.Fatalf("CreateRepository(self-hosted GitLab) = %+v, %v", selfGLRepo, err)
	}
	selfGLWebhook, err := service.EnableWebhook(ctx, actor, selfGLRepo.ID, "00000000-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	selfGLBody := []byte(fmt.Sprintf(`{"object_kind":"merge_request","object_attributes":{"iid":4,"action":"open","source_branch":"feature/self","target_branch":"main","last_commit":{"id":"%s"},"diff_refs":{"base_sha":"%s","head_sha":"%s"}}}`, headCommit, baseCommit, headCommit))
	selfGLResult, err := service.HandleWebhook(ctx, selfGLRepo.ID, WebhookRequest{
		Event: "Merge Request Hook", Body: selfGLBody, GitLabToken: selfGLWebhook.Secret, DeliveryID: "self-gl-pr-1",
	}, "00000000-0000-4000-8000-000000000001")
	if err != nil || !selfGLResult.Queued {
		t.Fatalf("HandleWebhook(self-hosted GitLab) = %+v, %v", selfGLResult, err)
	}
	selfGLLease := claimSpecificScan(t, service, ctx, agentID, selfGLResult.ScanID, headCommit)
	if err := service.CompleteScan(ctx, agentID, selfGLResult.ScanID, ScanReport{
		Attempt: selfGLLease.Attempt, Token: selfGLLease.Token, Status: "completed",
		Coverage: "complete", ResolvedCommit: headCommit, FilesProcessed: 1,
		Findings: []ScanFinding{{
			CommitSHA: headCommit, Path: "feature.php", BlobSHA256: strings.Repeat("e", 64),
			RuleID: "php.dynamic-request", RuleVersion: "1.2.0", Category: "backdoor",
			Severity: "high", Confidence: "medium", Line: 1,
		}},
	}, "00000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	callsMu.Lock()
	calls = calls[:0]
	callsMu.Unlock()
	if sent, err = service.ProcessGitPRReports(ctx, 1); err != nil || sent != 1 {
		t.Fatalf("ProcessGitPRReports(self-hosted GitLab) = %d, %v", sent, err)
	}
	callsMu.Lock()
	selfGLCalls := append([]githubCall{}, calls...)
	callsMu.Unlock()
	if len(selfGLCalls) != 4 ||
		selfGLCalls[0].Path != "/projects/self%2Fproj/statuses/"+headCommit ||
		selfGLCalls[1].Path != "/projects/self%2Fproj/merge_requests/4/notes" ||
		selfGLCalls[2].Method != http.MethodGet || selfGLCalls[2].Path != "/projects/self%2Fproj/merge_requests/4/changes" ||
		selfGLCalls[3].Path != "/projects/self%2Fproj/merge_requests/4/discussions" ||
		!strings.Contains(selfGLCalls[3].Body, `"new_path":"feature.php"`) ||
		!strings.Contains(selfGLCalls[3].Body, `"base_sha":"`+baseCommit+`"`) {
		t.Fatalf("self-hosted GitLab PR calls = %+v", selfGLCalls)
	}

	bbServerRepo, err := service.CreateRepository(ctx, actor, CreateRepositoryRequest{
		AgentID: agentID, Name: "bb-server", URL: "https://bb.example.com/projects/PROJ/repos/repo.git",
		CredentialID: bbCredential.ID, DefaultBranch: "main", PRProvider: "bitbucket_server",
	}, "00000000-0000-4000-8000-000000000001")
	if err != nil || bbServerRepo.PRProvider != "bitbucket_server" {
		t.Fatalf("CreateRepository(Bitbucket Server) = %+v, %v", bbServerRepo, err)
	}
	bbServerWebhook, err := service.EnableWebhook(ctx, actor, bbServerRepo.ID, "00000000-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	bbServerBody := []byte(fmt.Sprintf(`{"pullrequest":{"id":9,"source":{"branch":{"name":"feature/server"},"commit":{"hash":"%s"}},"destination":{"branch":{"name":"main"}}}}`, headCommit))
	bbServerMac := hmac.New(sha256.New, []byte(bbServerWebhook.Secret))
	bbServerMac.Write(bbServerBody)
	bbServerResult, err := service.HandleWebhook(ctx, bbServerRepo.ID, WebhookRequest{
		Event: "pullrequest:created", Body: bbServerBody, DeliveryID: "bb-server-pr-1",
		BitbucketSignature: "sha256=" + hex.EncodeToString(bbServerMac.Sum(nil)),
	}, "00000000-0000-4000-8000-000000000001")
	if err != nil || !bbServerResult.Queued {
		t.Fatalf("HandleWebhook(Bitbucket Server) = %+v, %v", bbServerResult, err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO heemalscan.git_pr_inline_comments
		(repository_id,pull_request_number,finding_key,comment_id) VALUES($1,9,'stale-bbs',780)`, bbServerRepo.ID); err != nil {
		t.Fatal(err)
	}
	bbServerLease := claimSpecificScan(t, service, ctx, agentID, bbServerResult.ScanID, headCommit)
	if err := service.CompleteScan(ctx, agentID, bbServerResult.ScanID, ScanReport{
		Attempt: bbServerLease.Attempt, Token: bbServerLease.Token, Status: "completed",
		Coverage: "complete", ResolvedCommit: headCommit, FilesProcessed: 1,
		Findings: []ScanFinding{{
			CommitSHA: headCommit, Path: "feature.php", BlobSHA256: strings.Repeat("e", 64),
			RuleID: "php.dynamic-request", RuleVersion: "1.2.0", Category: "backdoor",
			Severity: "high", Confidence: "medium", Line: 1,
		}},
	}, "00000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	callsMu.Lock()
	calls = calls[:0]
	callsMu.Unlock()
	if sent, err = service.ProcessGitPRReports(ctx, 1); err != nil || sent != 1 {
		t.Fatalf("ProcessGitPRReports(Bitbucket Server) = %d, %v", sent, err)
	}
	callsMu.Lock()
	bbServerCalls := append([]githubCall{}, calls...)
	callsMu.Unlock()
	if len(bbServerCalls) != 6 ||
		bbServerCalls[0].Path != "/rest/build-status/1.0/commits/"+headCommit ||
		!strings.Contains(bbServerCalls[0].Body, `"state":"FAILED"`) ||
		bbServerCalls[1].Path != "/rest/api/1.0/projects/PROJ/repos/repo/pull-requests/9/comments" ||
		!strings.Contains(bbServerCalls[1].Body, `"text"`) ||
		bbServerCalls[2].Method != http.MethodGet ||
		bbServerCalls[2].Path != "/rest/api/1.0/projects/PROJ/repos/repo/pull-requests/9/diff" ||
		bbServerCalls[3].Path != "/rest/api/1.0/projects/PROJ/repos/repo/pull-requests/9/comments" ||
		!strings.Contains(bbServerCalls[3].Body, `"anchor"`) || !strings.Contains(bbServerCalls[3].Body, `"lineType":"ADDED"`) ||
		bbServerCalls[4].Method != http.MethodGet ||
		bbServerCalls[4].Path != "/rest/api/1.0/projects/PROJ/repos/repo/pull-requests/9/comments/780" ||
		bbServerCalls[5].Method != http.MethodDelete ||
		bbServerCalls[5].Path != "/rest/api/1.0/projects/PROJ/repos/repo/pull-requests/9/comments/780" {
		t.Fatalf("Bitbucket Server PR calls = %+v", bbServerCalls)
	}

	cacheKey := strings.Repeat("a", 40) + "|.php|" + strings.Repeat("f", 64) + "|none|0|test"
	cacheFindings := []agentlink.GitScanFinding{{
		RuleID: "php.dynamic-request", RuleVersion: "1.2.0", Category: "backdoor",
		Severity: "high", Confidence: "medium", Line: 2,
	}}
	if err := service.StoreGitBlobCache(ctx, agentID, []agentlink.GitBlobCacheEntry{{
		Key: cacheKey, SHA256: strings.Repeat("9", 64), Findings: cacheFindings,
	}}); err != nil {
		t.Fatal(err)
	}
	cached, err := service.LookupGitBlobCache(ctx, agentID, []string{cacheKey, cacheKey})
	if err != nil || len(cached) != 1 || cached[0].Key != cacheKey || len(cached[0].Findings) != 1 ||
		cached[0].Findings[0].RuleID != "php.dynamic-request" {
		t.Fatalf("LookupGitBlobCache = %+v, %v", cached, err)
	}
	if _, err := service.LookupGitBlobCache(ctx, agentID, []string{"bad key with spaces"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("LookupGitBlobCache(invalid key) error = %v, want ErrInvalid", err)
	}
	// Bounded load check for the central blob cache: 500 entries in allowed 100-item batches.
	loadStart := time.Now()
	for batch := 0; batch < 5; batch++ {
		entries := make([]agentlink.GitBlobCacheEntry, 0, 100)
		for item := 0; item < 100; item++ {
			key := fmt.Sprintf("load-%03d-%03d|.php|%s|none|0|test", batch, item, strings.Repeat("f", 64))
			entries = append(entries, agentlink.GitBlobCacheEntry{
				Key: key, SHA256: strings.Repeat("9", 64), Findings: cacheFindings,
			})
		}
		if err := service.StoreGitBlobCache(ctx, agentID, entries); err != nil {
			t.Fatalf("StoreGitBlobCache(load batch %d) = %v", batch, err)
		}
	}
	loadLookups := 0
	for batch := 0; batch < 5; batch++ {
		keys := make([]string, 0, 100)
		for item := 0; item < 100; item++ {
			keys = append(keys, fmt.Sprintf("load-%03d-%03d|.php|%s|none|0|test", batch, item, strings.Repeat("f", 64)))
		}
		found, err := service.LookupGitBlobCache(ctx, agentID, keys)
		if err != nil || len(found) != 100 {
			t.Fatalf("LookupGitBlobCache(load batch %d) = %d, %v", batch, len(found), err)
		}
		loadLookups += len(found)
	}
	t.Logf("central blob cache load: stored 500 entries, looked up %d entries in %s", loadLookups, time.Since(loadStart))
	if _, err := pool.Exec(ctx, `INSERT INTO heemalscan.git_blob_cache(cache_key,sha256,findings,updated_at)
		VALUES('expired-cache-key',repeat('8',64),'[]'::jsonb,clock_timestamp()-interval '31 days')`); err != nil {
		t.Fatal(err)
	}
	if err := service.pruneGitBlobCache(ctx); err != nil {
		t.Fatalf("pruneGitBlobCache = %v", err)
	}
	var expiredCount, freshCount int
	if err := pool.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE cache_key='expired-cache-key'),
		count(*) FILTER (WHERE cache_key=$1) FROM heemalscan.git_blob_cache`, cacheKey).
		Scan(&expiredCount, &freshCount); err != nil || expiredCount != 0 || freshCount != 1 {
		t.Fatalf("cache retention expired=%d fresh=%d err=%v", expiredCount, freshCount, err)
	}
	cacheSummary, err := service.ScanSummary(ctx, actor)
	if err != nil || cacheSummary.CacheEntries < 501 || cacheSummary.CacheBytes <= 0 || cacheSummary.CacheStaleEntries != 0 {
		t.Fatalf("ScanSummary(cache) = %+v, %v", cacheSummary, err)
	}

	// Operator grants limit Git finding access and occurrence history.
	var operatorID string
	if err := pool.QueryRow(ctx, `INSERT INTO heemalscan.users(login,password_hash,role_code)
		VALUES('git.operator','fixture','operator') RETURNING id::text`).Scan(&operatorID); err != nil {
		t.Fatal(err)
	}
	operator := auth.Principal{UserID: operatorID, Role: auth.Operator}
	if operatorFindings, err := service.ListGitFindings(ctx, operator, GitFindingQuery{Limit: 50}); err != nil ||
		operatorFindings.Total != 0 || len(operatorFindings.Items) != 0 {
		t.Fatalf("ListGitFindings(operator before grant) = %+v, %v", operatorFindings, err)
	}
	grants, err := service.ListGitGrants(ctx, actor, publicRepo.ID)
	if err != nil || len(grants.Items) != 1 || grants.Items[0].UserID != operatorID || grants.Items[0].Capability != "" {
		t.Fatalf("ListGitGrants = %+v, %v", grants, err)
	}
	if _, err := service.SetGitGrants(ctx, actor, publicRepo.ID, UpdateGitGrantsRequest{
		Items: []GitGrantInput{{UserID: operatorID, Capability: "read"}},
	}, "00000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	operatorFindings, err := service.ListGitFindings(ctx, operator, GitFindingQuery{Limit: 50})
	if err != nil || operatorFindings.Total != 1 || len(operatorFindings.Items) != 1 ||
		operatorFindings.Items[0].Path != "fixture.php" {
		t.Fatalf("ListGitFindings(operator read) = %+v, %v", operatorFindings, err)
	}
	occurrences, err := service.ListGitFindingOccurrences(ctx, operator, operatorFindings.Items[0].ID, 20, 0)
	if err != nil || occurrences.Total < 1 || len(occurrences.Items) < 1 ||
		occurrences.Items[0].ScanID == "" || occurrences.Items[0].Path != "fixture.php" {
		t.Fatalf("ListGitFindingOccurrences(operator) = %+v, %v", occurrences, err)
	}
	if _, err := service.UpdateGitFindingStatus(ctx, operator, operatorFindings.Items[0].ID,
		"ignored", operatorFindings.Items[0].Version, "00000000-0000-4000-8000-000000000001"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("UpdateGitFindingStatus(read-only operator) error = %v, want ErrForbidden", err)
	}
	if _, err := service.SaveGitPlan(ctx, operator, operatorFindings.Items[0].ID,
		GitPlanInput{Status: "planned", Reason: "operator read only"},
		operatorFindings.Items[0].Plan.Version, "00000000-0000-4000-8000-000000000001"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("SaveGitPlan(read-only operator) error = %v, want ErrForbidden", err)
	}
	if _, err := service.SetGitGrants(ctx, actor, publicRepo.ID, UpdateGitGrantsRequest{
		Items: []GitGrantInput{{UserID: operatorID, Capability: "triage"}},
	}, "00000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	triaged, err := service.UpdateGitFindingStatus(ctx, operator, operatorFindings.Items[0].ID,
		"new", operatorFindings.Items[0].Version, "00000000-0000-4000-8000-000000000001")
	if err != nil || triaged.Status != "new" || triaged.Version != operatorFindings.Items[0].Version+1 {
		t.Fatalf("UpdateGitFindingStatus(triage operator) = %+v, %v", triaged, err)
	}
	if _, err := service.SetGitGrants(ctx, actor, publicRepo.ID, UpdateGitGrantsRequest{
		Items: []GitGrantInput{},
	}, "00000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	if operatorFindings, err = service.ListGitFindings(ctx, operator, GitFindingQuery{Limit: 50}); err != nil || operatorFindings.Total != 0 {
		t.Fatalf("ListGitFindings(operator after revoke) = %+v, %v", operatorFindings, err)
	}
	if err := service.DisableWebhook(ctx, actor, publicRepo.ID, "00000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.HandleWebhook(ctx, publicRepo.ID, webhookRequest, "00000000-0000-4000-8000-000000000001"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("HandleWebhook(disabled) error = %v, want ErrNotFound", err)
	}

	// Scale check: 1,000 findings queried through the API and 60 scans claimed concurrently.
	scaleRepoID := "55555555-5555-4555-8555-555555555555"
	if _, err := pool.Exec(ctx, `INSERT INTO heemalscan.git_repositories
		(id,agent_id,name,url,normalized_url,default_branch) VALUES($1,$2,'scale-repo',
		'https://github.com/example/scale.git','https://github.com/example/scale.git','main')`,
		scaleRepoID, agentID); err != nil {
		t.Fatal(err)
	}
	scaleCommit := strings.Repeat("e", 40)
	if _, err := pool.Exec(ctx, `INSERT INTO heemalscan.git_repository_findings
		(repository_id,fingerprint,path,rule_id,rule_version,category,severity,confidence,
		 first_commit_sha,last_commit_sha,status,version)
		SELECT $1, decode(md5(i::text)||md5((i+100000)::text),'hex'), 'scale/file-'||i||'.php',
		       'scale.rule','1.3.0','malware','low','high',$2,$2,'new',1
		FROM generate_series(1,1000) i`, scaleRepoID, scaleCommit); err != nil {
		t.Fatal(err)
	}
	scaleStart := time.Now()
	scalePage, err := service.ListGitFindings(ctx, actor, GitFindingQuery{
		RepositoryID: scaleRepoID, Severity: "low", Limit: 100, Offset: 900,
	})
	if err != nil || scalePage.Total != 1000 || len(scalePage.Items) != 100 {
		t.Fatalf("ListGitFindings(scale) total=%d items=%d err=%v", scalePage.Total, len(scalePage.Items), err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO heemalscan.git_repository_scans(repository_id,ref,status)
		SELECT $1,'scale','queued' FROM generate_series(1,60)`, scaleRepoID); err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	var claimed atomic.Int64
	claimErrors := make(chan error, 8)
	for worker := 0; worker < 6; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for {
				lease, err := service.ClaimScan(ctx, agentID)
				if errors.Is(err, ErrNotFound) {
					return
				}
				if err != nil {
					claimErrors <- err
					return
				}
				claimed.Add(1)
				if err := service.CompleteScan(ctx, agentID, lease.ScanID, ScanReport{
					Attempt: lease.Attempt, Token: lease.Token, Status: "completed",
					Coverage: "complete", ResolvedCommit: scaleCommit,
				}, "00000000-0000-4000-8000-000000000001"); err != nil {
					claimErrors <- err
					return
				}
			}
		}()
	}
	workers.Wait()
	close(claimErrors)
	for err := range claimErrors {
		t.Fatalf("concurrent ClaimScan/CompleteScan: %v", err)
	}
	var completedScans int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM heemalscan.git_repository_scans
		WHERE repository_id=$1 AND status='completed'`, scaleRepoID).Scan(&completedScans); err != nil || completedScans != 60 {
		t.Fatalf("scale scans completed=%d err=%v", completedScans, err)
	}
	t.Logf("Git scale check: 1000 findings page + 60 concurrent scan leases (claimed %d) in %s",
		claimed.Load(), time.Since(scaleStart))
}

func claimSpecificScan(t *testing.T, service *Service, ctx context.Context, agentID, scanID, commit string) ScanLease {
	t.Helper()
	for attempt := 0; attempt < 30; attempt++ {
		lease, err := service.ClaimScan(ctx, agentID)
		if err != nil {
			t.Fatalf("ClaimScan(drain) = %v", err)
		}
		if lease.ScanID == scanID {
			return lease
		}
		if err := service.CompleteScan(ctx, agentID, lease.ScanID, ScanReport{
			Attempt: lease.Attempt, Token: lease.Token, Status: "completed",
			Coverage: "complete", ResolvedCommit: commit,
		}, "00000000-0000-4000-8000-000000000001"); err != nil {
			t.Fatalf("CompleteScan(drain) = %v", err)
		}
	}
	t.Fatalf("scan %s was not claimed", scanID)
	return ScanLease{}
}

func importGitTestAdvisory(t *testing.T, ctx context.Context, pool *pgxpool.Pool, actor auth.Principal, source, pkg, alias, fixed string) {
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
	if _, err := fmt.Fprintf(file, `{"id":"TEST-IMAGE-1","modified":%q,"aliases":[%q],"summary":"Fixture advisory",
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
	if err := updater.Import(ctx, actor, "00000000-0000-4000-8000-000000000001", &signed); err != nil {
		t.Fatal(err)
	}
}
