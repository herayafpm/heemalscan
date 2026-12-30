package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentclient"
	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/agents"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/config"
	"github.com/herayafpm/heemalscan/internal/containment"
	"github.com/herayafpm/heemalscan/internal/filepipe"
	"github.com/herayafpm/heemalscan/internal/jobs"
	"github.com/herayafpm/heemalscan/internal/targets"
	"github.com/herayafpm/heemalscan/internal/updatepkg"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestAgentIdentityOverHTTPSWithPostgres(t *testing.T) {
	dsn := os.Getenv("HEEMALSCAN_TEST_DATABASE_URL")
	if dsn == "" || runtime.GOOS != "linux" {
		t.Skip("requires Linux and a disposable migrated PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal("cannot open test database")
	}
	defer pool.Close()
	var existing bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.users) OR EXISTS(SELECT 1 FROM heemalscan.installations)`).Scan(&existing); err != nil || existing {
		t.Fatal("agent integration needs an empty migrated database")
	}
	authentication, err := auth.New(pool, bytes.Repeat([]byte{53}, 32))
	if err != nil {
		t.Fatal(err)
	}

	work := t.TempDir()
	pki := filepath.Join(work, "pki")
	if err := agents.GeneratePKI(pki); err != nil {
		t.Fatal(err)
	}
	t.Run("private PKI permissions", func(t *testing.T) {
		for _, name := range []string{"ca.key", "installation.key"} {
			path := filepath.Join(pki, name)
			if err := os.Chmod(path, 0640); err != nil {
				t.Fatal(err)
			}
			_, loadErr := agents.LoadAuthority(pki)
			if err := os.Chmod(path, 0600); err != nil {
				t.Fatal(err)
			}
			if loadErr == nil || strings.Contains(loadErr.Error(), "PRIVATE KEY-----") {
				t.Fatalf("authority did not safely reject readable %s", name)
			}
		}
	})
	authority, err := agents.LoadAuthority(pki)
	if err != nil {
		t.Fatal(err)
	}
	license := newLicenseFixture(t, ctx, pool, work, pki)
	publisher, updateSigner, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	updateKeys := map[string]ed25519.PublicKey{"update": publisher}
	packages, err := updatepkg.NewService(ctx, pool, "0.1.0-dev", updateKeys, license.customer, nil)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := config.New(pool)
	if err != nil {
		t.Fatal(err)
	}
	service, err := agents.New(ctx, pool, authority, license.customer,
		agents.WithHeartbeatPolicy(settings.HeartbeatSeconds),
		agents.WithSpoolQuotaPolicy(settings.SpoolQuotaMiB),
		agents.WithScanConcurrencyPolicy(settings.ScanConcurrency))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agents.New(ctx, pool, authority, license.customer); err != nil {
		t.Fatal("installation identity did not survive server reopen")
	}
	otherPKI := filepath.Join(work, "other-pki")
	if err := agents.GeneratePKI(otherPKI); err != nil {
		t.Fatal(err)
	}
	other, err := agents.LoadAuthority(otherPKI)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agents.New(ctx, pool, other, license.customer); err == nil {
		t.Fatal("unexpected PKI substitution")
	}

	queue := jobs.New(pool, jobs.WithRetryPolicy(func(ctx context.Context, agent string) (jobs.RetryPolicy, error) {
		initial, maximum, attempts, err := settings.RetryPolicy(ctx, agent)
		if err != nil {
			return jobs.RetryPolicy{}, err
		}
		return jobs.RetryPolicy{Initial: initial, Max: maximum, MaxAttempts: attempts}, nil
	}), jobs.WithScanConcurrencyPolicy(func(ctx context.Context, agent string) (int, error) {
		full, _, err := settings.ScanConcurrency(ctx, agent)
		return full, err
	}))
	if err := queue.RequireSchema(ctx); err != nil {
		t.Fatal(err)
	}
	scope := targets.New(pool, settings)
	if err := scope.RequireSchema(ctx); err != nil {
		t.Fatal(err)
	}
	lifecycle := containment.New(pool)
	if err := lifecycle.RequireSchema(ctx); err != nil {
		t.Fatal(err)
	}
	dashboard := httptest.NewTLSServer(New(fstest.MapFS{"index.html": {Data: []byte("<title>HeemalScan</title>")}}, Dependencies{
		Auth: authentication, Configuration: settings, Agents: service, Jobs: queue, Targets: scope,
		Containment: lifecycle, Licenses: license.customer, Packages: packages,
	}))
	defer dashboard.Close()
	admin := fixtureClient(t, dashboard)
	bootstrap, err := authentication.IssueBootstrap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, codes, _ := setupAccount(t, admin, "agent.admin", bootstrap.Token)
	session := valueOf[auth.Session](t, verifyFixture(admin, passwordChallenge(t, admin, "agent.admin"), "recovery_code", codes[0], 200))
	viewer := enrollFixture(t, admin, session.CSRFToken, "agent.viewer", auth.Viewer)
	viewerSession := valueOf[auth.Session](t, viewer.call("GET", apiAuth+"session", nil, "", 200))
	viewer.call("POST", "/api/v1/agent-enrollment-tokens", map[string]any{}, viewerSession.CSRFToken, 403)
	admin.call("POST", "/api/v1/agent-enrollment-tokens", map[string]any{}, "", 403)
	admin.call("POST", "/api/v1/agent-enrollment-tokens", map[string]any{}, session.CSRFToken, 403)
	license.seed(t, ctx, admin, viewer, session.CSRFToken)

	handler := NewUpdateAgentHandler(authentication, service, queue, scope, lifecycle, packages)
	var reached atomic.Int64
	var dropResponse atomic.Bool
	listener := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agent-enrollments" {
			reached.Add(1)
		}
		if r.URL.Path == "/agent/v1/events:batch" && dropResponse.CompareAndSwap(true, false) {
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, r)
			if recorder.Code != 200 {
				w.WriteHeader(recorder.Code)
				return
			}
			w.WriteHeader(503)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	listener.Config.ErrorLog = dashboard.Config.ErrorLog
	listener.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: authority.ClientRoots(), MinVersion: tls.VersionTLS12}
	listener.StartTLS()
	defer listener.Close()
	serverCA := agentlink.PEM("CERTIFICATE", listener.Certificate().Raw)
	plain := fixtureClient(t, listener)
	plain.call("GET", "/", nil, "", 404)
	plain.call("POST", apiAuth+"login", nil, "", 404)
	admin.call("POST", "/api/v1/agent-enrollments", nil, "", 404)
	plain.call("POST", "/agent/v1/heartbeat", nil, "", 401)

	createToken := func() agents.Token {
		return valueOf[agents.Token](t, admin.call("POST", "/api/v1/agent-enrollment-tokens", map[string]any{}, session.CSRFToken, 201))
	}
	first := createToken()
	if _, err := agentclient.Enroll(ctx, listener.URL, "", "agent-a", "test", first.Token, license.keys); err == nil || reached.Load() != 0 {
		t.Fatal("enrollment token reached a server without verified TLS")
	}
	plain.call("POST", "/api/v1/agent-enrollments", agentlink.Enrollment{
		Token: first.Token, Name: "agent-a", Version: "test", CSR: "invalid-request",
	}, "", 400)
	a, err := agentclient.Enroll(ctx, listener.URL, serverCA, "agent-a", "test", first.Token, license.keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agentclient.Enroll(ctx, listener.URL, serverCA, "replay", "test", first.Token, license.keys); !httpStatus(err, 401) {
		t.Fatal("used token was not rejected")
	}
	expired := createToken()
	hash := sha256.Sum256([]byte(expired.Token))
	if _, err := pool.Exec(ctx, `UPDATE heemalscan.agent_enrollment_tokens
		SET created_at=clock_timestamp()-interval '2 minutes', expires_at=clock_timestamp()-interval '1 minute'
		WHERE token_hash=$1`, hash[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := agentclient.Enroll(ctx, listener.URL, serverCA, "expired", "test", expired.Token, license.keys); !httpStatus(err, 401) {
		t.Fatal("expired token was not rejected")
	}
	b := enrollSecondAgent(t, ctx, work, listener.URL, serverCA, createToken().Token, license.keys, license.publicPath)
	if a.AgentID == b.AgentID {
		t.Fatal("distinct enrollments share identity")
	}

	store, err := agentclient.OpenStore(filepath.Join(work, "state"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Write(a); err != nil {
		t.Fatal(err)
	}
	if err := agentclient.Heartbeat(ctx, store, &a, "test"); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(work, "state", "identity.json")); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("identity file is not private")
	}
	if second, err := agentclient.OpenStore(filepath.Join(work, "state"), false); err == nil {
		second.Close()
		t.Fatal("a concurrent agent could overwrite identity")
	}

	target := func(state agentclient.State, root string) string {
		var id string
		if err := pool.QueryRow(ctx, `INSERT INTO heemalscan.targets(agent_id,name,kind,root_path,status)
			VALUES ($1,'Agent fixture','directory',$2,'active') RETURNING id::text`, state.AgentID, root).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	targetA, targetB := target(a, "/srv/a"), target(b, "/srv/b")
	clientA := withAgentCertificate(t, listener, a)
	clientA.call("GET", "/agent/v1/targets/"+targetA, nil, "", 200)
	clientA.call("GET", "/agent/v1/targets/"+targetB, nil, "", 404)
	clientA.call("POST", "/agent/v1/heartbeat", map[string]any{"sequence": a.Sequence, "version": "test", "health": "online"}, "", 409)

	expiredState := a
	expiredState.Cert = fixtureAgentCertificate(t, pki, a, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	stale := withAgentCertificate(t, listener, expiredState)
	response, err := stale.client.Get(listener.URL + "/agent/v1/targets/" + targetA)
	if err == nil {
		response.Body.Close()
		t.Fatal("TLS accepted an expired certificate")
	}

	// Model a certificate already in the renewal window without waiting 20 days.
	original, err := agentlink.ParseCertificate(a.Cert)
	if err != nil {
		t.Fatal(err)
	}
	a.Cert = fixtureAgentCertificate(t, pki, a, time.Now().Add(-20*24*time.Hour), time.Now().Add(6*24*time.Hour))
	due, err := agentlink.ParseCertificate(a.Cert)
	if err != nil {
		t.Fatal(err)
	}
	oldHash, dueHash := sha256.Sum256(original.Raw), sha256.Sum256(due.Raw)
	if _, err := pool.Exec(ctx, `UPDATE heemalscan.agent_certificates SET fingerprint=$2,certificate_der=$3,valid_from=$4,expires_at=$5
		WHERE fingerprint=$1`, oldHash[:], dueHash[:], due.Raw, due.NotBefore, due.NotAfter); err != nil {
		t.Fatal(err)
	}
	previous := withAgentCertificate(t, listener, a)

	_, pending, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pendingDER, err := x509.MarshalPKCS8PrivateKey(pending)
	if err != nil {
		t.Fatal(err)
	}
	a.Pending = agentlink.PEM("PRIVATE KEY", pendingDER)
	if err := store.Write(a); err != nil {
		t.Fatal(err)
	}
	csr, err := agentlink.CSR(pending)
	if err != nil {
		t.Fatal(err)
	}
	issued := valueOf[agentlink.Certificate](t, previous.call("POST", "/agent/v1/certificates/renew", agentlink.Renewal{CSR: csr}, "", 200))
	// The first successful response was not applied. Replay the pending key from disk.
	reloaded, err := store.Read()
	if err != nil {
		t.Fatal(err)
	}
	if rotated, err := agentclient.Renew(ctx, store, &reloaded); err != nil || !rotated {
		t.Fatalf("renewal retry did not recover: %v", err)
	}
	saved, err := store.Read()
	if err != nil || saved.AgentID != a.AgentID || saved.Sequence != a.Sequence || saved.Pending != "" || saved.Cert != issued.PEM || saved.Key == a.Key {
		t.Fatal("renewal did not preserve local state or did not commit the replacement key")
	}
	if err := agentclient.Heartbeat(ctx, store, &saved, "test"); err != nil {
		t.Fatal(err)
	}
	active := withAgentCertificate(t, listener, saved)
	active.call("GET", "/agent/v1/targets/"+targetA, nil, "", 200)
	t.Run("quarantine lifecycle and scoped whitelist", func(t *testing.T) {
		admin, viewer, active := admin, viewer, active
		admin.test, viewer.test, active.test = t, t, t
		exerciseContainment(t, ctx, pool, admin, viewer, active, withAgentCertificate(t, listener, b),
			session.CSRFToken, viewerSession.CSRFToken, targetA, targetB)
	})
	t.Run("agent inventory and quarantine command bridge", func(t *testing.T) {
		admin := admin
		admin.test = t
		exerciseAgentQuarantineBridge(t, ctx, pool, saved, admin, session.CSRFToken, targetA)
	})
	t.Run("scoped findings and agent health", func(t *testing.T) {
		admin, viewer, active, plain := admin, viewer, active, plain
		admin.test, viewer.test, active.test, plain.test = t, t, t, t
		exerciseOperations(t, ctx, pool, admin, viewer, active, plain, withAgentCertificate(t, listener, b), saved, targetA)
	})
	t.Run("scoped component inventory", func(t *testing.T) {
		admin, viewer, active, plain := admin, viewer, active, plain
		admin.test, viewer.test, active.test, plain.test = t, t, t, t
		exerciseComponentInventory(t, ctx, pool, admin, viewer, active, plain, withAgentCertificate(t, listener, b), targetA)
	})
	t.Run("durable jobs and offline schedules", func(t *testing.T) {
		admin.test = t
		viewer.test = t
		active.test = t
		exerciseJobs(t, ctx, pool, &dropResponse, work, saved, admin, viewer, active, withAgentCertificate(t, listener, b), session, targetA, targetB)
	})
	if binary := os.Getenv("HEEMALSCAN_TEST_AGENT_BIN"); binary != "" {
		job := valueOf[agentlink.Job](t, admin.callKey("POST", "/api/v1/scans", map[string]string{
			"target_id": targetB, "profile": "quick",
		}, session.CSRFToken, "cli-job-fixture-0001", 202))
		directory := filepath.Join(work, "cli-state")
		dropResponse.Store(true)
		if err := exec.CommandContext(ctx, binary, "sync", "--state-dir", directory).Run(); err == nil {
			t.Fatal("first agent process should fail after the response is lost")
		}
		if err := exec.CommandContext(ctx, binary, "sync", "--state-dir", directory).Run(); err != nil {
			t.Fatalf("agent sync command failed: %v", err)
		}
		var status, code string
		if err := pool.QueryRow(ctx, "SELECT status,error_code FROM heemalscan.jobs WHERE id=$1", job.ID).Scan(&status, &code); err != nil ||
			status != "failed" || code != "scanner_unavailable" {
			t.Fatal("CLI sync did not deliver the real queue outcome")
		}
	}
	t.Run("target approval and revocation", func(t *testing.T) {
		admin, viewer, active, plain := admin, viewer, active, plain
		admin.test, viewer.test, active.test, plain.test = t, t, t, t
		other := withAgentCertificate(t, listener, b)
		exerciseTargets(t, ctx, pool, work, saved, admin, viewer, active, other, plain, session.CSRFToken, viewerSession.CSRFToken)
	})
	admin.call("POST", "/api/v1/agents/"+a.AgentID+"/revoke", nil, session.CSRFToken, 204)
	active.call("GET", "/agent/v1/targets/"+targetA, nil, "", 401)
	previous.call("GET", "/agent/v1/targets/"+targetA, nil, "", 401)
	withAgentCertificate(t, listener, b).call("GET", "/agent/v1/targets/"+targetB, nil, "", 200)
	list := valueOf[agents.Page](t, admin.call("GET", "/api/v1/agents", nil, "", 200))
	if len(list.Items) != 2 {
		t.Fatal("agent listing did not match enrolled agents")
	}
	var marked bool
	for _, entry := range list.Items {
		if entry.ID == a.AgentID {
			marked = entry.RevokedAt != nil && entry.LastHeartbeat != nil
		}
	}
	if !marked {
		t.Fatal("agent inventory did not record heartbeat and revocation")
	}
	replacementIdentity, err := agentclient.Enroll(ctx, listener.URL, serverCA, "agent-a", "test", createToken().Token, license.keys)
	if err != nil || replacementIdentity.AgentID == a.AgentID {
		t.Fatal("new enrollment did not create a separate identity for a revoked agent")
	}
	var cleanAudit bool
	if err := pool.QueryRow(ctx, `SELECT NOT EXISTS (
		SELECT 1 FROM heemalscan.audit_events WHERE action LIKE 'agent.%'
		AND (redacted_details::text LIKE '%' || $1 || '%' OR redacted_details <> '{}'::jsonb)
	)`, first.Token).Scan(&cleanAudit); err != nil || !cleanAudit {
		t.Fatal("agent audit recorded sensitive request data")
	}
	t.Run("signed rules delivery and cache", func(t *testing.T) {
		b.UpdateKeys = updateKeys
		exerciseDeliveredRules(t, ctx, work, admin, session.CSRFToken, b, updateSigner)
	})
	t.Run("signed signature catalog delivery", func(t *testing.T) {
		exerciseDeliveredSignatures(t, ctx, work, admin, session.CSRFToken, b, updateSigner)
	})
	t.Run("license lifecycle and quota", func(t *testing.T) {
		license.exercise(t, ctx, pool, admin, session.CSRFToken, listener, serverCA, b, targetB, createToken)
	})
}

func exerciseTargets(t *testing.T, ctx context.Context, pool *pgxpool.Pool, work string, state agentclient.State,
	admin, viewer, agent, other, plain apiFixture, csrf, viewerCSRF string) {
	t.Helper()
	root := filepath.Join(work, "approved-root")
	if err := os.Mkdir(root, 0755); err != nil {
		t.Fatal(err)
	}
	const key = "target-approval-fixture-v1"
	const path = "/api/v1/targets"
	request := targets.CreateRequest{Name: "sandbox-project", Kind: "project", AgentID: state.AgentID, Root: root}
	bad := request
	bad.Root = root + "/../state"
	admin.callKey("POST", path, bad, csrf, key, 400)
	admin.callKey("POST", path, request, "", key, 403)
	viewer.callKey("POST", path, request, viewerCSRF, key, 403)
	proposed := valueOf[auth.Target](t, admin.callKey("POST", path, request, csrf, key, 201))
	replayed := valueOf[auth.Target](t, admin.callKey("POST", path, request, csrf, key, 201))
	if proposed.ID != replayed.ID || proposed.Status != "pending" || proposed.Version != 1 {
		t.Fatal("proposal did not remain pending or idempotent")
	}
	changed := request
	changed.Root += "-changed"
	admin.callKey("POST", path, changed, csrf, key, 409)
	admin.callKey("POST", path, request, csrf, "duplicate-root-fixture-v1", 409)
	remote := "/agent/v1/targets/" + proposed.ID
	other.call("GET", remote, nil, "", 404)
	plain.call("GET", remote, nil, "", 401)
	scan := map[string]string{"target_id": proposed.ID, "profile": "quick"}
	admin.callKey("POST", "/api/v1/scans", scan, csrf, "target-pending-scan-v1", 409)
	scope := valueOf[agentlink.ScopedTarget](t, agent.call("GET", remote, nil, "", 200))
	if scope.RootPath != root || scope.Limits.CPUPercent < 10 || scope.Limits.MemoryMiB < 128 || scope.Version != 1 {
		t.Fatal("agent did not receive the assigned path and policy")
	}
	report := agentlink.TargetValidation{Version: scope.Version, Accepted: true}
	other.call("POST", remote+"/validation", report, "", 404)
	agent.call("POST", remote+"/validation", agentlink.TargetValidation{Version: 2, Accepted: true}, "", 409)
	agent.call("POST", remote+"/validation", agentlink.TargetValidation{Version: 1, Reason: "path_unavailable"}, "", 204)
	result := valueOf[auth.Target](t, admin.call("GET", path+"/"+proposed.ID, nil, "", 200))
	if result.Status != "pending" || result.ValidationReason != "path_unavailable" || result.ValidatedAt == nil {
		t.Fatal("dashboard did not receive the bounded rejection")
	}

	agentBin, workerBin := os.Getenv("HEEMALSCAN_TEST_AGENT_BIN"), os.Getenv("HEEMALSCAN_TEST_WORKER_BIN")
	group := os.Getenv("HEEMALSCAN_TEST_CGROUP_PARENT")
	if agentBin != "" && workerBin != "" && group != "" {
		directory := filepath.Join(work, "queue-state")
		store, err := agentclient.OpenStore(directory, true)
		if err != nil {
			t.Fatal(err)
		}
		err = store.Write(state)
		store.Close()
		if err != nil {
			t.Fatal(err)
		}
		flags := []string{"--state-dir", directory, "--worker-bin", workerBin, "--worker-cgroup", group,
			"--worker-uid", "65534", "--worker-gid", "65534", "--minimum-disk-percent", "1"}
		command := func(mode string, args ...string) *exec.Cmd {
			all := append([]string{mode}, flags...)
			return exec.CommandContext(ctx, agentBin, append(all, args...)...)
		}
		run := func(mode string, args ...string) ([]byte, error) {
			return command(mode, args...).CombinedOutput()
		}
		if output, err := run("approve-target", "--target", proposed.ID, "--root", root+"-wrong"); err == nil {
			t.Fatalf("CLI approved a different path: %s", output)
		}
		if output, err := run("approve-target", "--target", proposed.ID, "--root", root); err != nil {
			t.Fatalf("CLI approval: %v: %s", err, output)
		}
		checkInventoryWorker(t, root, proposed.ID, admin, run)
		checkInspection(t, root, proposed.ID, run)
		checkAutoScan(t, ctx, work, root, directory, proposed.ID, admin, command)
		allowed := valueOf[agentlink.Job](t, admin.callKey("POST", "/api/v1/scans", scan, csrf, "target-approved-scan-v1", 202))
		if output, err := run("sync"); err != nil {
			t.Fatalf("CLI sync for approved target: %v: %s", err, output)
		}
		var outcome string
		if err := pool.QueryRow(ctx, "SELECT error_code FROM heemalscan.jobs WHERE id=$1", allowed.ID).Scan(&outcome); err != nil || outcome != "scan_incomplete" {
			t.Fatalf("manual scan did not report partial directory coverage: %q (%v)", outcome, err)
		}
		list := valueOf[agentlink.JobPage](t, admin.call("GET", "/api/v1/jobs?limit=100", nil, "", 200))
		var counted bool
		for _, item := range list.Items {
			if item.ID == allowed.ID {
				counted = item.Status == "partial" && item.FilesProcessed >= 2
			}
		}
		if !counted {
			t.Fatal("manual scan count did not reach dashboard")
		}
		schedule := exec.CommandContext(ctx, agentBin, "schedule", "--state-dir", directory,
			"--target", proposed.ID, "--profile", "quick", "--every-minutes", "1")
		if output, err := schedule.CombinedOutput(); err != nil {
			t.Fatalf("configure schedule: %v: %s", err, output)
		}
		if output, err := run("sync"); err != nil {
			t.Fatalf("run scheduled scan: %v: %s", err, output)
		}
		var scheduledFiles int
		if err := pool.QueryRow(ctx, `SELECT files_processed FROM heemalscan.agent_scheduled_results
			WHERE target_id=$1 AND status='partial'`, proposed.ID).Scan(&scheduledFiles); err != nil || scheduledFiles < 2 {
			t.Fatalf("scheduled scan did not preserve observed coverage: count %d (%v)", scheduledFiles, err)
		}
		job := valueOf[agentlink.Job](t, admin.callKey("POST", "/api/v1/scans", scan, csrf, "target-replaced-scan-v1", 202))
		if err := os.Rename(root, root+"-before"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(root, 0755); err != nil {
			t.Fatal(err)
		}
		if output, err := run("sync"); err != nil {
			t.Fatalf("CLI sync: %v: %s", err, output)
		}
		if err := pool.QueryRow(ctx, "SELECT error_code FROM heemalscan.jobs WHERE id=$1", job.ID).Scan(&outcome); err != nil || outcome != "target_scope_invalid" {
			t.Fatalf("replaced inode was not rejected: %q (%v)", outcome, err)
		}
	} else {
		agent.call("POST", remote+"/validation", report, "", 204)
	}
	agent.call("POST", remote+"/validation", report, "", 204)
	result = valueOf[auth.Target](t, admin.call("GET", path+"/"+proposed.ID, nil, "", 200))
	if result.Status != "active" || result.ValidationReason != "" || result.ValidatedAt == nil {
		t.Fatal("confirmed target did not activate")
	}
	job := valueOf[agentlink.Job](t, admin.callKey("POST", "/api/v1/scans", scan, csrf, "target-disabled-scan-v1", 202))
	viewer.call("POST", path+"/"+proposed.ID+"/disable", nil, viewerCSRF, 403)
	admin.call("POST", path+"/"+proposed.ID+"/disable", nil, csrf, 204)
	admin.call("POST", path+"/"+proposed.ID+"/disable", nil, csrf, 204)
	agent.call("POST", remote+"/validation", report, "", 409)
	result = valueOf[auth.Target](t, admin.call("GET", path+"/"+proposed.ID, nil, "", 200))
	var cancelRequested bool
	if err := pool.QueryRow(ctx, "SELECT cancel_requested_at IS NOT NULL FROM heemalscan.jobs WHERE id=$1", job.ID).Scan(&cancelRequested); err != nil ||
		!cancelRequested || result.Status != "disabled" || result.Version != 2 {
		t.Fatal("disable did not invalidate the version and cancel existing work")
	}
	admin.callKey("POST", path, request, csrf, "replacement-target-fixture-v1", 201)
}

func checkAutoScan(t *testing.T, ctx context.Context, work, root, directory, id string, admin apiFixture, command func(string, ...string) *exec.Cmd) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(directory, "queue.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	read := func(path string) (filepipe.Result, error) {
		var raw []byte
		if err := db.QueryRowContext(ctx, "SELECT payload FROM file_observations WHERE target_id=? AND path=?", id, path).Scan(&raw); err != nil {
			return filepipe.Result{}, err
		}
		var result filepipe.Result
		return result, json.Unmarshal(raw, &result)
	}
	await := func(path string, expected []byte) {
		t.Helper()
		for deadline := time.Now().Add(12 * time.Second); time.Now().Before(deadline); {
			result, err := read(path)
			if expected == nil {
				if err == nil && result.Status == "missing" && result.SHA256 == "" {
					return
				}
			} else {
				sum := sha256.Sum256(expected)
				if err == nil && result.SHA256 == hex.EncodeToString(sum[:]) && result.Analysis != nil {
					return
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("autoscan did not reconcile fixture path %s", path)
	}
	var agent *exec.Cmd
	var output bytes.Buffer
	start := func() {
		t.Helper()
		agent = command("run")
		output.Reset()
		agent.Stderr = &output
		if err := agent.Start(); err != nil {
			t.Fatal(err)
		}
	}
	stop := func() {
		if agent == nil {
			return
		}
		_ = agent.Process.Signal(os.Interrupt)
		if err := agent.Wait(); err != nil && !t.Failed() {
			t.Errorf("agent run: %v (%s)", err, output.Bytes())
		}
		agent = nil
	}
	defer stop()
	original, err := os.ReadFile(filepath.Join(root, "sample.php"))
	if err != nil {
		t.Fatal(err)
	}
	start()
	await("sample.php", original)
	nested := filepath.Join(root, "upload")
	if err := os.Mkdir(nested, 0755); err != nil {
		t.Fatal(err)
	}
	const marker = "fixture marker"
	if err := os.WriteFile(filepath.Join(nested, "marker.txt"), []byte(marker), 0644); err != nil {
		t.Fatal(err)
	}
	await("upload/marker.txt", []byte(marker))
	upload, err := os.Create(filepath.Join(nested, "staged.php"))
	if err != nil {
		t.Fatal(err)
	}
	defer upload.Close()
	if _, err := upload.WriteString("<?php\n"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2300 * time.Millisecond)
	if _, err := read("upload/staged.php"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("open upload was processed before close: %v", err)
	}
	if _, err := upload.WriteString("echo 'completed';\n"); err != nil {
		t.Fatal(err)
	}
	if err := upload.Close(); err != nil {
		t.Fatal(err)
	}
	await("upload/staged.php", []byte("<?php\necho 'completed';\n"))
	staged := filepath.Join(work, "prepared.js")
	if err := os.WriteFile(staged, []byte("const fixture = 1;\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(staged, filepath.Join(root, "arrived.js")); err != nil {
		t.Fatal(err)
	}
	await("arrived.js", []byte("const fixture = 1;\n"))
	if err := os.Remove(filepath.Join(root, "arrived.js")); err != nil {
		t.Fatal(err)
	}
	await("arrived.js", nil)
	stop()
	updated := []byte("<?php echo 'written during agent downtime';\n")
	if err := os.WriteFile(filepath.Join(root, "sample.php"), updated, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(nested, "marker.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "requirements.txt"), []byte("Fixture_Python==2.3.1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	start()
	await("sample.php", updated)
	await("upload/marker.txt", nil)
	for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); {
		report := valueOf[agentlink.InventoryPage](t, admin.call("GET", "/api/v1/targets/"+id+"/inventory", nil, "", 200))
		for _, item := range report.Items {
			if item.Name == "fixture-python" && item.Version == "2.3.1" && item.Source == "declared" {
				return
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatal("autoscan did not publish updated dependency inventory after restart")
}

func checkInspection(t *testing.T, root, id string, run func(string, ...string) ([]byte, error)) {
	t.Helper()
	const fixtureSecret = "fixture-value-for-redaction"
	const archiveName = "internal-fixture-entry.php"
	source := []byte("<?php\nassert('sample'); isset($_GET);\n$api_key = \"" + fixtureSecret + "\";\n")
	if err := os.WriteFile(filepath.Join(root, "sample.php"), source, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	entry, err := zw.Create(archiveName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write(source); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sample.zip"), archive.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		path, status, reason string
		data                 []byte
		entries              int
	}{
		{"sample.php", "inspected", "", source, 0},
		{"sample.zip", "inspected", "", archive.Bytes(), 1},
		{"alias", "unsupported", "unsafe_file", nil, 0},
		{"../outside", "failed", "invalid_path", nil, 0},
	} {
		var result filepipe.Result
		output, err := run("inspect-file", "--target", id, "--path", test.path)
		if err != nil || json.Unmarshal(output, &result) != nil || result.Status != test.status ||
			result.Reason != test.reason || result.Entries != test.entries {
			t.Fatalf("inspection %s: %s (%v)", test.path, output, err)
		}
		want := sha256.Sum256(test.data)
		if test.data != nil && result.SHA256 != hex.EncodeToString(want[:]) {
			t.Fatalf("inspection %s: inconsistent hash", test.path)
		}
		if test.data == nil {
			if result.Analysis != nil {
				t.Fatal("unsafe path reported analysis")
			}
			continue
		}
		analysis := result.Analysis
		if analysis == nil || analysis.Status != "analyzed" || analysis.RuleSetVersion != "1.3.0" ||
			len(analysis.Findings) != 2 {
			t.Fatalf("inspection %s: missing rule analysis", test.path)
		}
		if bytes.Contains(output, []byte(fixtureSecret)) || bytes.Contains(output, []byte(archiveName)) {
			t.Fatal("inspection leaked a fixture secret or archive entry name")
		}
		if analysis.Findings[0].RuleID != "php.assert-request" || analysis.Findings[0].Evidence.Line != 2 ||
			analysis.Findings[0].Evidence.Member != test.entries || analysis.Findings[0].Action != "review" ||
			analysis.Findings[1].RuleID != "secret.literal-credential" || !analysis.Findings[1].Evidence.Redacted {
			t.Fatalf("inspection %s: unexpected findings", test.path)
		}
		if repeated, err := run("inspect-file", "--target", id, "--path", test.path); err != nil || !bytes.Equal(repeated, output) {
			t.Fatalf("inspection %s: output changed on repeat (%v)", test.path, err)
		}
	}
	for _, item := range []struct{ format, variable string }{{"docker_save", "HEEMALSCAN_TEST_DOCKER_SAVE"}, {"oci_layout", "HEEMALSCAN_TEST_OCI_ARCHIVE"}} {
		image := imageArchiveFixture(t, item.format)
		name := item.format + ".tar"
		if err := os.WriteFile(filepath.Join(root, name), image, 0644); err != nil {
			t.Fatal(err)
		}
		reply, err := run("inspect-file", "--target", id, "--path", name)
		var result filepipe.Result
		if err != nil || json.Unmarshal(reply, &result) != nil || result.SHA256 != fmt.Sprintf("%x", sha256.Sum256(image)) {
			t.Fatalf("%s inspection failed: %v", item.format, err)
		}
		assertImageInspection(t, item.format, &result, reply)
		inventory := result.ImageArchive.Images[0].Inventory
		if inventory == nil || (os.Getenv(item.variable) == "" && (inventory.Coverage != "complete" || len(inventory.Packages) != 2)) {
			t.Fatalf("%s agent did not return the expected image inventory: %+v", item.format, inventory)
		}
	}
}

func httpStatus(err error, status int) bool {
	var failure agentclient.HTTPError
	return errors.As(err, &failure) && failure.Status == status
}

func enrollSecondAgent(t *testing.T, ctx context.Context, work, server, serverCA, token string, keys map[string]ed25519.PublicKey, publicPath string) agentclient.State {
	t.Helper()
	binary := os.Getenv("HEEMALSCAN_TEST_AGENT_BIN")
	if binary == "" {
		state, err := agentclient.Enroll(ctx, server, serverCA, "agent-b", "test", token, keys)
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	caPath := filepath.Join(work, "server.crt")
	if err := os.WriteFile(caPath, []byte(serverCA), 0600); err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(work, "cli-state")
	command := exec.CommandContext(ctx, binary, "enroll", "--server", server, "--server-ca", caPath, "--name", "agent-b", "--state-dir", directory,
		"--license-trust", "fixture="+publicPath)
	command.Stdin = strings.NewReader(token + "\n")
	agentID, err := command.Output()
	if err != nil {
		t.Fatalf("agent enrollment command failed: %v", err)
	}
	if err := exec.CommandContext(ctx, binary, "heartbeat", "--state-dir", directory).Run(); err != nil {
		t.Fatalf("agent heartbeat command failed: %v", err)
	}
	store, err := agentclient.OpenStore(directory, false)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	state, err := store.Read()
	if err != nil || strings.TrimSpace(string(agentID)) != state.AgentID || state.Sequence != 1 {
		t.Fatal("CLI identity or heartbeat state did not persist")
	}
	return state
}

func withAgentCertificate(t *testing.T, listener *httptest.Server, state agentclient.State) apiFixture {
	t.Helper()
	pair, err := tls.X509KeyPair([]byte(state.Cert), []byte(state.Key))
	if err != nil {
		t.Fatal(err)
	}
	transport := listener.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &pair, nil }
	t.Cleanup(transport.CloseIdleConnections)
	return apiFixture{test: t, base: listener.URL, client: &http.Client{Transport: transport, Timeout: 10 * time.Second}}
}

func fixtureAgentCertificate(t *testing.T, pki string, state agentclient.State, notBefore, notAfter time.Time) string {
	t.Helper()
	certPEM, err := os.ReadFile(filepath.Join(pki, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(pki, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	parent, err := agentlink.ParseCertificate(string(certPEM))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := agentlink.ParseKey(string(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	key, err := agentlink.ParseKey(state.Key)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{Subject: pkix.Name{CommonName: state.AgentID}, NotBefore: notBefore, NotAfter: notAfter,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	// The fixture CA was generated now, so keep the test leaf within its validity interval
	// unless this is the separate expired-certificate handshake case.
	if template.NotAfter.After(time.Now()) && template.NotBefore.Before(parent.NotBefore) {
		template.NotBefore = parent.NotBefore
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), ca)
	if err != nil {
		t.Fatal(err)
	}
	return agentlink.PEM("CERTIFICATE", der)
}
