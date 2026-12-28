package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/herayafpm/heemalscan/internal/advisories"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/config"
	"github.com/jackc/pgx/v5/pgxpool"
)

const fixturePassword = "fixture-only passphrase 26"
const apiAuth = "/api/v1/auth/"

type apiFixture struct {
	test   *testing.T
	client *http.Client
	base   string
}

type apiResult struct {
	body    []byte
	cookies []*http.Cookie
	headers http.Header
}

func fixtureClient(t *testing.T, backend *httptest.Server) apiFixture {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return apiFixture{test: t, base: backend.URL, client: &http.Client{Jar: jar, Transport: backend.Client().Transport, Timeout: 10 * time.Second}}
}

func (f apiFixture) call(method, path string, body any, csrf string, status int) apiResult {
	f.test.Helper()
	return f.callFrom(method, path, body, csrf, f.base, status)
}

func (f apiFixture) callFrom(method, path string, body any, csrf, origin string, status int) apiResult {
	return f.callHeaders(method, path, body, csrf, origin, "", status)
}

func (f apiFixture) callKey(method, path string, body any, csrf, key string, status int) apiResult {
	f.test.Helper()
	return f.callHeaders(method, path, body, csrf, f.base, key, status)
}

func (f apiFixture) callHeaders(method, path string, body any, csrf, origin, key string, status int) apiResult {
	f.test.Helper()
	var data []byte
	if body != nil {
		var err error
		data, err = json.Marshal(body)
		if err != nil {
			f.test.Fatal(err)
		}
	}
	req, err := http.NewRequest(method, f.base+path, bytes.NewReader(data))
	if err != nil {
		f.test.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", origin)
	}
	req.Header.Set("X-CSRF-Token", csrf)
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		f.test.Fatal(err)
	}
	defer resp.Body.Close()
	response, err := io.ReadAll(resp.Body)
	if err != nil {
		f.test.Fatal(err)
	}
	if resp.StatusCode != status {
		var code struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(response, &code)
		f.test.Fatalf("%s %s got %d (%s), want %d", method, path, resp.StatusCode, code.Code, status)
	}
	return apiResult{body: response, cookies: resp.Cookies(), headers: resp.Header}
}

func valueOf[T any](t *testing.T, result apiResult) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(result.body, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func authenticatorCode(t *testing.T, secret string, counter int64) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], uint64(counter))
	h := hmac.New(sha1.New, key)
	h.Write(message[:])
	sum := h.Sum(nil)
	offset := int(sum[len(sum)-1] & 0xf)
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[offset:offset+4])&0x7fffffff)%1000000)
}

func setupAccount(t *testing.T, client apiFixture, name, token string) (string, []string, int64) {
	t.Helper()
	setup := valueOf[map[string]string](t, client.call("POST", apiAuth+"setup/start", map[string]string{"token": token}, "", 200))
	counter := time.Now().Unix() / 30
	response := client.call("POST", apiAuth+"setup/finish", map[string]string{
		"login": name, "token": token, "password": fixturePassword, "code": authenticatorCode(t, setup["totp_secret"], counter),
	}, "", 201)
	codes := valueOf[map[string][]string](t, response)["recovery_codes"]
	if len(codes) != 8 || len(response.cookies) != 0 {
		t.Fatal("setup did not return one-time recovery codes without issuing a session")
	}
	return setup["totp_secret"], codes, counter
}

func passwordChallenge(t *testing.T, client apiFixture, login string) string {
	t.Helper()
	response := client.call("POST", apiAuth+"login", map[string]string{"login": login, "password": fixturePassword}, "", 202)
	if len(response.cookies) != 0 {
		t.Fatal("password verification created a session before MFA")
	}
	return valueOf[map[string]string](t, response)["challenge_token"]
}

func verifyFixture(client apiFixture, challenge, method, code string, status int) apiResult {
	return client.call("POST", apiAuth+"mfa/verify", map[string]string{"challenge_token": challenge, "method": method, "code": code}, "", status)
}

func TestAuthOverHTTPSWithPostgres(t *testing.T) {
	dsn := os.Getenv("HEEMALSCAN_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("integration test requires a disposable migrated PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal("cannot open test database")
	}
	defer pool.Close()
	var existing bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.users) OR EXISTS(SELECT 1 FROM heemalscan.targets)`).Scan(&existing); err != nil || existing {
		t.Fatal("authentication integration test needs an empty migrated database")
	}
	service, err := auth.New(pool, bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := service.RequireSchema(ctx); err != nil {
		t.Fatalf("migration missing: %v", err)
	}
	token, err := service.IssueBootstrap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	configuration, err := config.New(pool)
	if err != nil {
		t.Fatal(err)
	}
	if err := configuration.RequireSchema(ctx); err != nil {
		t.Fatalf("configuration migration missing: %v", err)
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	updates := advisories.New(pool, func(context.Context) (advisories.Settings, error) {
		return advisories.Settings{Interval: time.Hour, StaleAfter: 24 * time.Hour}, nil
	}, false, public)
	handler := New(fstest.MapFS{"index.html": {Data: []byte(`<meta name="heemalscan-timezone" content="__HEEMALSCAN_TIMEZONE__"><title>HeemalScan</title>`)}}, Dependencies{
		Auth: service, Configuration: configuration, Advisories: updates,
	})
	tlsServer := httptest.NewTLSServer(handler)
	defer tlsServer.Close()
	httpServer := httptest.NewServer(handler)
	defer httpServer.Close()
	fixtureClient(t, httpServer).call("POST", apiAuth+"setup/start", map[string]string{"token": token.Token}, "", 403)
	admin := fixtureClient(t, tlsServer)
	admin.callFrom("POST", apiAuth+"setup/start", map[string]string{"token": token.Token}, "", "https://other.invalid", 403)
	admin.call("GET", "/masuk", nil, "", 200)
	admin.call("GET", "/siapkan", nil, "", 200)
	admin.call("GET", apiAuth+"session", nil, "", 401)
	seed, codes, counter := setupAccount(t, admin, "admin.fixt", token.Token)
	admin.call("POST", apiAuth+"setup/start", map[string]string{"token": token.Token}, "", 401)
	if _, err := service.IssueBootstrap(ctx); err != auth.ErrConflict {
		t.Fatal("bootstrap still available after admin setup")
	}

	challenge := passwordChallenge(t, admin, "admin.fixt")
	admin.call("GET", apiAuth+"session", nil, "", 401)
	verifyFixture(admin, challenge, "totp", authenticatorCode(t, seed, counter), 401)
	verified := verifyFixture(admin, challenge, "totp", authenticatorCode(t, seed, time.Now().Unix()/30+1), 200)
	if len(verified.cookies) != 1 || !verified.cookies[0].Secure || !verified.cookies[0].HttpOnly ||
		verified.cookies[0].SameSite != http.SameSiteStrictMode || verified.cookies[0].Path != "/" ||
		verified.cookies[0].Domain != "" || strings.Contains(string(verified.body), verified.cookies[0].Value) {
		t.Fatal("session cookie protection or response separation missing")
	}
	adminSession := valueOf[auth.Session](t, verified)
	verifyFixture(admin, challenge, "recovery_code", codes[0], 401)
	admin.call("POST", apiAuth+"logout", nil, "", 403)
	admin.callFrom("POST", apiAuth+"logout", nil, adminSession.CSRFToken, "https://other.invalid", 403)

	backupLogin := fixtureClient(t, tlsServer)
	next := passwordChallenge(t, backupLogin, "admin.fixt")
	verifyFixture(backupLogin, next, "recovery_code", codes[0], 200)
	replay := passwordChallenge(t, backupLogin, "admin.fixt")
	verifyFixture(backupLogin, replay, "recovery_code", codes[0], 401)
	for range 5 {
		verifyFixture(backupLogin, replay, "recovery_code", codes[0], 401)
	}
	verifyFixture(backupLogin, replay, "recovery_code", codes[1], 401)

	viewer := enrollFixture(t, admin, adminSession.CSRFToken, "viewer.fixt", auth.Viewer)
	operator := enrollFixture(t, admin, adminSession.CSRFToken, "operator.fixt", auth.Operator)
	targets := []string{}
	for _, name := range []string{"Target Alpha", "Target Beta"} {
		var id string
		if err := pool.QueryRow(ctx, `INSERT INTO heemalscan.targets(name,kind) VALUES($1,'dashboard_upload') RETURNING id::text`, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		targets = append(targets, id)
	}
	viewerSession := valueOf[auth.Session](t, viewer.call("GET", apiAuth+"session", nil, "", 200))
	operatorSession := valueOf[auth.Session](t, operator.call("GET", apiAuth+"session", nil, "", 200))
	t.Run("signed advisory packages and rollback", func(t *testing.T) {
		admin, viewer := admin, viewer
		admin.test, viewer.test = t, t
		exerciseAdvisoryAPI(t, ctx, admin, viewer, adminSession.CSRFToken, viewerSession.CSRFToken, private)
	})
	firstGrant := apiAuth + "users/" + viewerSession.UserID + "/targets/" + targets[0] + "/grants"
	otherGrant := apiAuth + "users/" + operatorSession.UserID + "/targets/" + targets[1] + "/grants"
	admin.call("PUT", firstGrant, map[string][]string{"capabilities": {"read", "restore"}}, adminSession.CSRFToken, 400)
	admin.call("PUT", firstGrant, map[string][]string{"capabilities": {"read"}}, adminSession.CSRFToken, 204)
	admin.call("PUT", otherGrant, map[string][]string{"capabilities": {"read", "restore"}}, adminSession.CSRFToken, 204)
	viewer.call("PUT", otherGrant, map[string][]string{"capabilities": {"read"}}, viewerSession.CSRFToken, 403)

	visible := valueOf[auth.TargetPage](t, viewer.call("GET", "/api/v1/targets", nil, "", 200))
	if len(visible.Items) != 1 || visible.Items[0].ID != targets[0] {
		t.Fatal("target list escaped viewer scope")
	}
	viewer.call("GET", "/api/v1/targets/"+targets[0], nil, "", 200)
	viewer.call("GET", "/api/v1/targets/"+targets[1], nil, "", 404)
	operator.call("GET", "/api/v1/targets/"+targets[0], nil, "", 404)
	operator.call("GET", "/api/v1/targets/"+targets[1], nil, "", 200)
	if err := service.RequireTarget(ctx, operatorSession.Principal, targets[1], auth.Restore); err != nil {
		t.Fatal("explicit restore grant denied")
	}
	if err := service.RequireTarget(ctx, operatorSession.Principal, targets[1], auth.Whitelist); err != auth.ErrNotFound {
		t.Fatal("restore grant leaked into whitelist permission")
	}
	if err := service.RequireTarget(ctx, viewerSession.Principal, targets[0], auth.Restore); err != auth.ErrForbidden {
		t.Fatal("viewer obtained restore permission")
	}
	admin.call("PUT", firstGrant, map[string][]string{"capabilities": {}}, adminSession.CSRFToken, 204)
	viewer.call("GET", "/api/v1/targets/"+targets[0], nil, "", 404)

	t.Run("configuration and audit", func(t *testing.T) {
		admin.test = t
		viewer.test = t
		exerciseConfiguration(t, ctx, pool, *configuration, admin, viewer, adminSession)
	})

	admin.call("POST", apiAuth+"logout", nil, adminSession.CSRFToken, 204)
	staleReq, err := http.NewRequest("GET", tlsServer.URL+apiAuth+"session", nil)
	if err != nil {
		t.Fatal(err)
	}
	staleReq.AddCookie(verified.cookies[0])
	stale, err := tlsServer.Client().Do(staleReq)
	if err != nil {
		t.Fatal(err)
	}
	stale.Body.Close()
	if stale.StatusCode != 401 {
		t.Fatal("revoked cookie still authorizes")
	}

	for range 12 {
		if err := service.Limit(ctx, "fixture-limiter", 12); err != nil {
			t.Fatal(err)
		}
	}
	if err := service.Limit(ctx, "fixture-limiter", 12); err != auth.ErrLimited {
		t.Fatal("persistent rate limit not enforced")
	}
}

func enrollFixture(t *testing.T, admin apiFixture, csrf, login string, role auth.Role) apiFixture {
	t.Helper()
	token := valueOf[auth.ExpiringToken](t, admin.call("POST", apiAuth+"invitations", map[string]any{"login": login, "role": role}, csrf, 201))
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	user := apiFixture{test: t, base: admin.base, client: &http.Client{Jar: jar, Transport: admin.client.Transport, Timeout: 10 * time.Second}}
	_, codes, _ := setupAccount(t, user, login, token.Token)
	verifyFixture(user, passwordChallenge(t, user, login), "recovery_code", codes[0], 200)
	return user
}
