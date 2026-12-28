package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentclient"
	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/agents"
	"github.com/herayafpm/heemalscan/internal/licensing"
	"github.com/herayafpm/heemalscan/internal/licensing/issuer"
	"github.com/jackc/pgx/v5/pgxpool"
)

type licenseFixture struct {
	customer              *licensing.Customer
	registry              *issuer.Registry
	signing, installation ed25519.PrivateKey
	keys                  map[string]ed25519.PublicKey
	verifier              *licensing.Verifier
	publicPath, binding   string
	outage                atomic.Bool
	event                 issuer.Event
}

func newLicenseFixture(t *testing.T, ctx context.Context, db *pgxpool.Pool, work, pki string) *licenseFixture {
	t.Helper()
	f := &licenseFixture{}
	var err error
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f.keys, f.signing = map[string]ed25519.PublicKey{"fixture": pub}, key
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	f.publicPath = filepath.Join(work, "issuer.pub.pem")
	if err = os.WriteFile(f.publicPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	f.installation, err = agents.InstallationSigner(pki)
	if err != nil {
		t.Fatal(err)
	}
	f.binding, err = licensing.InstallationBinding(f.installation.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	f.registry, err = issuer.Open(ctx, filepath.Join(work, "seller.db"), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.registry.Close() })
	handler := issuer.Handler(f.registry)
	seller := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.outage.Load() {
			w.WriteHeader(503)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(seller.Close)
	remote, err := licensing.NewOnlineClient(seller.URL, []byte(agentlink.PEM("CERTIFICATE", seller.Certificate().Raw)))
	if err != nil {
		t.Fatal(err)
	}
	f.verifier, err = licensing.NewVerifier(f.keys)
	if err != nil {
		t.Fatal(err)
	}
	f.customer, err = licensing.NewCustomer(ctx, db, f.installation, f.verifier, remote)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func uploadLicense(t *testing.T, client apiFixture, path, csrf string, data []byte, want int) licensing.CustomerStatus {
	t.Helper()
	req, err := http.NewRequest("POST", client.base+path, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-CSRF-Token", csrf)
	req.Header.Set("Origin", client.base)
	res, err := client.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != want {
		t.Fatalf("%s got %d, want %d: %s", path, res.StatusCode, want, body)
	}
	return valueOf[licensing.CustomerStatus](t, apiResult{body: body})
}

func (f *licenseFixture) seed(t *testing.T, ctx context.Context, admin, viewer apiFixture, csrf string) {
	t.Helper()
	const path = "/api/v1/licenses"
	viewer.call("GET", path, nil, "", 403)
	if status := valueOf[licensing.CustomerStatus](t, admin.call("GET", path, nil, "", 200)); status.Status != licensing.Unlicensed || status.CanEnroll {
		t.Fatalf("unlicensed state: %+v", status)
	}
	var err error
	f.event, err = f.registry.Apply(ctx, issuer.Change{Kind: "issue", Binding: f.binding, CustomerID: "fixture", Plan: licensing.Trial,
		KeyID: "fixture", Features: []string{"paid_rules"}}, f.signing, time.Now().Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	uploadLicense(t, admin, path+"/import", "", f.event.License, 403)
	f.outage.Store(true)
	status := uploadLicense(t, admin, path+"/import", csrf, f.event.License, 201)
	if status.Status != licensing.Active || len(status.Reminders) != 1 || status.Reminders[0].Days != 30 {
		t.Fatalf("offline activation failed: %+v", status)
	}
	if err := f.customer.Refresh(ctx); !errors.Is(err, licensing.ErrRemote) {
		t.Fatalf("outage status: %v", err)
	}
	status = valueOf[licensing.CustomerStatus](t, admin.call("GET", path, nil, "", 200))
	if !status.RemoteFailed || status.Status != licensing.Active || !status.CanEnroll {
		t.Fatalf("outage changed entitlement: %+v", status)
	}
	f.outage.Store(false)
	code, err := f.registry.CreateCode(ctx, f.event.LicenseID, f.event.Revision, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got := valueOf[licensing.CustomerStatus](t, admin.call("POST", path+"/activate", map[string]string{"code": code}, csrf, 201))
		if got.Claims == nil || got.Claims.LicenseID != f.event.LicenseID || len(got.Reminders) != 1 {
			t.Fatalf("retry did not return same entitlement: %+v", got)
		}
	}
}

func (f *licenseFixture) exercise(t *testing.T, ctx context.Context, pool *pgxpool.Pool, admin apiFixture, csrf string, listener *httptest.Server,
	serverCA string, b agentclient.State, target string, createToken func() agents.Token) {
	t.Helper()
	admin.test = t
	const path = "/api/v1/licenses"
	const tokenPath = "/api/v1/agent-enrollment-tokens"
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM heemalscan.licenses`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("license retry created additional rows: %d %v", count, err)
	}
	if b.Entitlement == nil || !b.AllowsPaidUpdate("paid_rules", time.Now(), time.Now()) {
		t.Fatal("agent did not retain verified entitlement")
	}
	tokens := []agents.Token{createToken(), createToken()}
	results := make(chan error, 2)
	for _, token := range tokens {
		go func() {
			_, err := agentclient.Enroll(ctx, listener.URL, serverCA, "last-seat", "test", token.Token, f.keys)
			results <- err
		}()
	}
	successes := 0
	for range tokens {
		switch err := <-results; {
		case err == nil:
			successes++
		case !httpStatus(err, 403):
			t.Fatalf("wrong quota failure: %v", err)
		}
	}
	if successes != 1 {
		t.Fatalf("quota race reserved %d final slots", successes)
	}
	admin.call("POST", tokenPath, map[string]any{}, csrf, 403)

	paid := licensing.Subscription
	limit := 1
	expiry := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	end := expiry.Format(time.RFC3339)
	next, err := f.registry.Apply(ctx, issuer.Change{Kind: "renew", ExpectedRevision: 1, LicenseID: f.event.LicenseID, Plan: paid,
		MaxAgents: &limit, ExpiresAt: &end, UpdatesUntil: end, KeyID: "fixture"}, f.signing, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got := uploadLicense(t, admin, path+"/import", csrf, next.License, 201)
	if !got.OverLimit || got.AgentCount != 3 || got.CanEnroll {
		t.Fatalf("quota downgrade unexpectedly changed roster: %+v", got)
	}
	uploadLicense(t, admin, path+"/import", csrf, f.event.License, 409)
	modified := bytes.Replace(next.License, []byte(`"max_agents":1`), []byte(`"max_agents":9`), 1)
	uploadLicense(t, admin, path+"/import", csrf, modified, 400)
	if err = f.customer.AuthorizeUpdate(ctx, "paid_rules", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err = f.customer.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	got = valueOf[licensing.CustomerStatus](t, admin.call("GET", path, nil, "", 200))
	if got.RemoteSuccess == nil || got.RemoteFailed {
		t.Fatalf("successful check not recorded: %+v", got)
	}
	var savedSignature []byte
	if err = pool.QueryRow(ctx, `SELECT l.signature FROM heemalscan.installation_license_state s
		JOIN heemalscan.licenses l ON l.id=s.license_id`).Scan(&savedSignature); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `UPDATE heemalscan.licenses SET signature=$1 WHERE id=(SELECT license_id FROM heemalscan.installation_license_state)`,
		bytes.Repeat([]byte{7}, ed25519.SignatureSize)); err != nil {
		t.Fatal(err)
	}
	got = valueOf[licensing.CustomerStatus](t, admin.call("GET", path, nil, "", 200))
	if got.Status != licensing.Invalid || got.CanEnroll || got.AgentCount != 3 {
		t.Fatalf("corrupt stored data gained rights: %+v", got)
	}
	admin.call("POST", tokenPath, map[string]any{}, csrf, 403)
	if _, err = pool.Exec(ctx, `UPDATE heemalscan.licenses SET signature=$1 WHERE id=(SELECT license_id FROM heemalscan.installation_license_state)`,
		savedSignature); err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	otherBinding, err := licensing.InstallationBinding(other)
	if err != nil {
		t.Fatal(err)
	}
	moved, err := f.registry.Apply(ctx, issuer.Change{Kind: "transfer", ExpectedRevision: 2, LicenseID: f.event.LicenseID,
		Binding: otherBinding, KeyID: "fixture"}, f.signing, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	uploadLicense(t, admin, path+"/import", csrf, moved.License, 400)
	if _, err = pool.Exec(ctx, `UPDATE heemalscan.installation_license_state SET remote_attempt_at=clock_timestamp()-interval '25 hours'`); err != nil {
		t.Fatal(err)
	}
	if err = f.customer.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	got = valueOf[licensing.CustomerStatus](t, admin.call("GET", path, nil, "", 200))
	if got.Status != licensing.Revoked || got.RemoteFailed || got.AgentCount != 3 {
		t.Fatalf("online transfer revocation: %+v", got)
	}
	admin.call("POST", tokenPath, map[string]any{}, csrf, 403)
	returned, err := f.registry.Apply(ctx, issuer.Change{Kind: "transfer", ExpectedRevision: 3, LicenseID: f.event.LicenseID,
		Binding: f.binding, KeyID: "fixture"}, f.signing, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got = uploadLicense(t, admin, path+"/import", csrf, returned.License, 201)
	if got.Status != licensing.Active || got.Claims.Revision != 4 {
		t.Fatalf("transfer back was not activated: %+v", got)
	}

	if _, err = pool.Exec(ctx, `UPDATE heemalscan.installation_license_state SET max_clock=$1`, expiry.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	restarted, err := licensing.NewCustomer(ctx, pool, f.installation, f.verifier, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err = restarted.Summary(ctx, "")
	if err != nil || got.Status != licensing.Expired || !got.ClockAnomaly || got.AgentCount != 3 {
		t.Fatalf("expiry was reset on restart: %+v %v", got, err)
	}
	if err = restarted.AuthorizeUpdate(ctx, "paid_rules", time.Now()); !errors.Is(err, licensing.ErrDenied) {
		t.Fatalf("expired update gate: %v", err)
	}
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM heemalscan.license_events WHERE kind='clock_rollback'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("clock rollback should be recorded once: %d %v", count, err)
	}
	admin.call("POST", tokenPath, map[string]any{}, csrf, 403)
	withAgentCertificate(t, listener, b).call("GET", "/agent/v1/targets/"+target, nil, "", 200)

	sequence := int64(10000)
	ack := valueOf[agentlink.HeartbeatAck](t, withAgentCertificate(t, listener, b).call("POST", "/agent/v1/heartbeat",
		agentlink.Heartbeat{Version: "test", Sequence: &sequence, Health: "online"}, "", 200))
	entitlement, err := f.verifier.VerifyAssignment(b.AgentID, ack.Entitlement, time.Now())
	if err != nil || entitlement.Status() != licensing.Expired {
		t.Fatalf("agent did not receive effective expiry: %s %v", entitlement.Status(), err)
	}
	if _, err = f.verifier.VerifyAssignment("11111111-1111-4111-8111-111111111111", ack.Entitlement, time.Now()); !errors.Is(err, licensing.ErrSignature) {
		t.Fatalf("assignment was usable by a different agent: %v", err)
	}

	revoked, err := f.registry.Apply(ctx, issuer.Change{Kind: "revoke", ExpectedRevision: 4, LicenseID: f.event.LicenseID, KeyID: "fixture"}, f.signing, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got = uploadLicense(t, admin, path+"/revocations", csrf, revoked.Revocation, 201)
	if got.Status != licensing.Revoked || got.AgentCount != 3 {
		t.Fatalf("revocation changed authorized agents: %+v", got)
	}
	if err = f.customer.AuthorizeUpdate(ctx, "paid_rules", time.Now()); !errors.Is(err, licensing.ErrDenied) {
		t.Fatalf("revoked update gate: %v", err)
	}
	admin.call("POST", tokenPath, map[string]any{}, csrf, 403)
	withAgentCertificate(t, listener, b).call("GET", "/agent/v1/targets/"+target, nil, "", 200)
	exerciseAgentQuarantineBridge(t, ctx, pool, b, admin, csrf, target)
	admin.callKey("POST", "/api/v1/scans", map[string]string{"target_id": target, "profile": "quick"}, csrf, "revoked-license-scan-fixture", 202)
}
