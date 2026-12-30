package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/notify"
	"github.com/jackc/pgx/v5/pgxpool"
)

type receivedHook struct {
	header http.Header
	body   []byte
}

func TestOutboundNotificationsOverHTTPSWithPostgres(t *testing.T) {
	dsn := os.Getenv("HEEMALSCAN_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires a disposable migrated database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	key := bytes.Repeat([]byte{61}, 32)
	account, err := auth.New(pool, key)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var hooks []receivedHook
	status := http.StatusOK
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		hooks = append(hooks, receivedHook{header: r.Header.Clone(), body: body})
		w.WriteHeader(status)
	}))
	defer receiver.Close()
	roots := x509.NewCertPool()
	roots.AddCert(receiver.Certificate())
	service, err := notify.New(ctx, pool, key, notify.Options{RootCAs: roots})
	if err != nil {
		t.Fatal(err)
	}
	dashboard := httptest.NewTLSServer(New(fstest.MapFS{"index.html": {Data: []byte("<title>HeemalScan</title>")}},
		Dependencies{Auth: account, Notifications: service}))
	defer dashboard.Close()
	admin := fixtureClient(t, dashboard)
	token, err := account.IssueBootstrap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, codes, _ := setupAccount(t, admin, "notify.admin", token.Token)
	session := valueOf[auth.Session](t, verifyFixture(admin, passwordChallenge(t, admin, "notify.admin"), "recovery_code", codes[0], 200))
	csrf := session.CSRFToken
	viewer := enrollFixture(t, admin, csrf, "notify.viewer", auth.Viewer)
	const base = "/api/v1/notification-channels"
	viewer.call("GET", base, nil, "", 403)

	webhook := notify.Input{Kind: "webhook", Name: "Tim keamanan", Enabled: true, MinSeverity: "high",
		Events:   []string{"finding", "quarantine", "agent", "vulnerability", "license", "git"},
		Settings: notify.Settings{URL: receiver.URL + "/hook", LinkBase: "https://dash.example.test"}}
	invalid := webhook
	invalid.Settings.URL = "http://insecure.example.test/hook"
	admin.call("POST", base+"/create", invalid, csrf, 400)
	created := valueOf[struct {
		Channel notify.Channel `json:"channel"`
		Secret  string         `json:"secret"`
	}](t, admin.call("POST", base+"/create", webhook, csrf, 201))
	if created.Secret == "" || created.Channel.Version != 1 || created.Channel.IncludePaths {
		t.Fatalf("saluran baru salah: %+v", created)
	}
	email := notify.Input{Kind: "email", Name: "Email admin", Enabled: false, MinSeverity: "critical", Events: []string{"agent"},
		Settings: notify.Settings{Host: "smtp.example.test", Port: 587, Security: "starttls", Username: "notifier",
			From: "heemalscan@example.test", To: []string{"admin@example.test"}}, Password: "sandi-smtp-uji"}
	mail := valueOf[struct {
		Channel notify.Channel `json:"channel"`
		Secret  string         `json:"secret"`
	}](t, admin.call("POST", base+"/create", email, csrf, 201))
	if mail.Secret != "" {
		t.Fatal("kata sandi SMTP tidak boleh dikembalikan")
	}
	listed := admin.call("GET", base, nil, "", 200)
	if bytes.Contains(listed.body, []byte("sandi-smtp-uji")) || bytes.Contains(listed.body, []byte(created.Secret)) {
		t.Fatal("daftar saluran memuat rahasia")
	}
	var leaked bool
	if err := pool.QueryRow(ctx, `SELECT bool_or(position($1::bytea in secret)>0 OR position($2::bytea in secret)>0)
		FROM heemalscan.notification_channels`, []byte("sandi-smtp-uji"), []byte(created.Secret)).Scan(&leaked); err != nil || leaked {
		t.Fatalf("rahasia tersimpan tanpa enkripsi: %v", err)
	}

	// Peristiwa ditanam setelah saluran dibuat agar memenuhi batas waktu saluran.
	time.Sleep(20 * time.Millisecond)
	var target, agent string
	if _, err := pool.Exec(ctx, `INSERT INTO heemalscan.installations(public_key) VALUES (decode(repeat('ab',32),'hex'))
		ON CONFLICT DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	err = pool.QueryRow(ctx, `WITH a AS (INSERT INTO heemalscan.agents(installation_id,name,version,last_heartbeat_at)
			SELECT id,'agent-web','0.1.0',now()-interval '20 minutes' FROM heemalscan.installations LIMIT 1 RETURNING id),
		t AS (INSERT INTO heemalscan.targets(agent_id,name,kind,root_path,status) SELECT id,'web','directory','/srv/web','active' FROM a RETURNING id)
		SELECT t.id::text,a.id::text FROM t,a`).Scan(&target, &agent)
	if err != nil {
		t.Fatal(err)
	}
	seed := []string{
		`INSERT INTO heemalscan.agent_scan_observations(target_id,relative_path,observed_at,coverage,findings,findings_at)
		VALUES ($1,'public/shell.php',now(),'complete','[{"rule_id":"php.dynamic-request","rule_version":"1.2.0","category":"backdoor","severity":"high","confidence":"medium","line":3},{"rule_id":"secret.github-token","rule_version":"1.2.0","category":"secret","severity":"high","confidence":"high","line":9}]',now())`,
		`INSERT INTO heemalscan.agent_scan_observations(target_id,relative_path,observed_at,coverage,findings,findings_at)
		VALUES ($1,'public/low.js',now(),'complete','[{"rule_id":"generic.escaped-bytes","rule_version":"1.2.0","category":"obfuscation","severity":"low","confidence":"low"}]',now())`,
		`INSERT INTO heemalscan.quarantine_items(target_id,object_id,original_relative_path,sha256,size_bytes,status)
		VALUES ($1,gen_random_uuid(),'public/shell.php',decode(repeat('cd',32),'hex'),42,'quarantined')`,
		`INSERT INTO heemalscan.findings(target_id,fingerprint,category,severity,confidence)
		VALUES ($1,decode(repeat('01',32),'hex'),'vulnerability','critical','high'),($1,decode(repeat('02',32),'hex'),'vulnerability','high','high')`,
	}
	for _, statement := range seed {
		if _, err := pool.Exec(ctx, statement, target); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO heemalscan.git_repositories(agent_id,name,url,normalized_url)
		VALUES ($1,'Notify git','https://example.invalid/notify.git','https://example.invalid/notify.git')`, agent); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO heemalscan.git_repository_scans(repository_id,ref,status,error_code,finished_at)
		SELECT id,'main','failed','git_clone_failed',now() FROM heemalscan.git_repositories WHERE name='Notify git'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO heemalscan.git_pr_reports
			(scan_id,repository_id,pull_request_number,status,attempts,last_error,updated_at)
		SELECT s.id,s.repository_id,1,'failed',5,'pr_api_status_500',now()
		FROM heemalscan.git_repository_scans s JOIN heemalscan.git_repositories r ON r.id=s.repository_id
		WHERE r.name='Notify git' LIMIT 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO heemalscan.git_repository_findings
			(repository_id,fingerprint,path,rule_id,rule_version,category,severity,confidence,last_commit_sha,last_seen_at)
		SELECT id,decode(repeat('33',32),'hex'),'fixture.php','php.dynamic-request','1.2.0',
			'backdoor','high','medium',repeat('a',40),now()
		FROM heemalscan.git_repositories WHERE name='Notify git'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO heemalscan.notifications(user_id,dedup_key,kind) VALUES ($1,'license|7|fixture','license.expiry.7')`,
		session.UserID); err != nil {
		t.Fatal(err)
	}
	if err := service.Collect(ctx); err != nil {
		t.Fatal(err)
	}
	if err := service.Collect(ctx); err != nil {
		t.Fatal(err)
	}
	if sent, err := service.Dispatch(ctx); err != nil || sent != 8 {
		t.Fatalf("pengiriman awal = %d, %v", sent, err)
	}
	mu.Lock()
	events := map[string]map[string]any{}
	var gitFinding map[string]any
	for _, hook := range hooks {
		timestamp := hook.header.Get("X-HeemalScan-Timestamp")
		if !verifyHook(created.Secret, timestamp, hook.body, hook.header.Get("X-HeemalScan-Signature")) {
			t.Fatalf("tanda tangan webhook tidak valid untuk %s", hook.header.Get("X-HeemalScan-Event"))
		}
		var payload map[string]any
		if err := json.Unmarshal(hook.body, &payload); err != nil {
			t.Fatal(err)
		}
		if payload["event"] == "finding.detected" {
			if _, ok := payload["repository"].(map[string]any); ok {
				gitFinding = payload
				continue
			}
		}
		events[payload["event"].(string)] = payload
	}
	hooks = nil
	mu.Unlock()
	for _, event := range []string{"finding.detected", "quarantine.contained", "agent.late", "vulnerability.detected", "license.expiry.7", "git.scan_failed", "git.pr_report_failed"} {
		if events[event] == nil {
			t.Fatalf("peristiwa %s tidak terkirim: %v", event, events)
		}
	}
	if gitFinding == nil || gitFinding["link"] != "https://dash.example.test/temuan" ||
		gitFinding["details"].(map[string]any)["rule_id"] != "php.dynamic-request" {
		t.Fatalf("payload temuan Git salah: %v", gitFinding)
	}
	if gitDetails := gitFinding["details"].(map[string]any); gitDetails["path"] != nil {
		t.Fatalf("jalur temuan Git bocor tanpa include_paths: %v", gitFinding)
	}
	if failed := events["git.scan_failed"]; failed["link"] != "https://dash.example.test/git" ||
		failed["details"].(map[string]any)["error_code"] != "git_clone_failed" {
		t.Fatalf("payload kegagalan scan Git salah: %v", failed)
	}
	if failedPR := events["git.pr_report_failed"]; failedPR["link"] != "https://dash.example.test/git" ||
		failedPR["details"].(map[string]any)["last_error"] != "pr_api_status_500" {
		t.Fatalf("payload kegagalan laporan PR salah: %v", failedPR)
	}
	finding := events["finding.detected"]
	details := finding["details"].(map[string]any)
	if finding["severity"] != "high" || details["count"] != float64(2) || details["path"] != nil ||
		finding["link"] != "https://dash.example.test/temuan" {
		t.Fatalf("payload temuan salah: %v", finding)
	}
	if vulnerability := events["vulnerability.detected"]; vulnerability["severity"] != "critical" ||
		vulnerability["details"].(map[string]any)["count"] != float64(2) {
		t.Fatalf("ringkasan kerentanan salah: %v", vulnerability)
	}
	if err := service.Collect(ctx); err != nil {
		t.Fatal(err)
	}
	if sent, err := service.Dispatch(ctx); err != nil || sent != 0 {
		t.Fatalf("peristiwa terkirim ulang: %d %v", sent, err)
	}

	// Kegagalan server penerima dicatat dan dijadwalkan ulang tanpa menandai terkirim.
	mu.Lock()
	status = http.StatusBadGateway
	mu.Unlock()
	if _, err := pool.Exec(ctx, `INSERT INTO heemalscan.quarantine_items(target_id,object_id,original_relative_path,sha256,size_bytes,status)
		VALUES ($1,gen_random_uuid(),'public/second.php',decode(repeat('ef',32),'hex'),7,'quarantined')`, target); err != nil {
		t.Fatal(err)
	}
	if err := service.Collect(ctx); err != nil {
		t.Fatal(err)
	}
	if sent, err := service.Dispatch(ctx); err != nil || sent != 1 {
		t.Fatalf("pengiriman gagal tidak diproses: %d %v", sent, err)
	}
	var state, lastError string
	var attempts int
	var later bool
	if err := pool.QueryRow(ctx, `SELECT status,attempts,last_error,next_attempt_at>clock_timestamp()+interval '30 seconds'
		FROM heemalscan.notification_deliveries WHERE event='quarantine.contained' ORDER BY created_at DESC LIMIT 1`).
		Scan(&state, &attempts, &lastError, &later); err != nil || state != "pending" || attempts != 1 || lastError != "http_502" || !later {
		t.Fatalf("percobaan ulang salah: %s %d %s %t %v", state, attempts, lastError, later, err)
	}
	mu.Lock()
	status = http.StatusOK
	hooks = nil
	mu.Unlock()

	result := valueOf[map[string]string](t, admin.call("POST", base+"/"+created.Channel.ID+"/test", map[string]any{}, csrf, 200))
	if result["result"] != "sent" {
		t.Fatalf("uji kirim gagal: %v", result)
	}
	mu.Lock()
	if len(hooks) != 1 || hooks[0].header.Get("X-HeemalScan-Event") != "notification.test" {
		t.Fatal("uji kirim tidak sampai ke webhook")
	}
	mu.Unlock()

	update := webhook
	update.IncludePaths, update.MinSeverity, update.ExpectedVersion = true, "critical", 1
	admin.call("POST", base+"/"+created.Channel.ID+"/update", update, csrf, 200)
	admin.call("POST", base+"/"+created.Channel.ID+"/update", update, csrf, 409)
	rotated := valueOf[struct {
		Channel notify.Channel `json:"channel"`
		Secret  string         `json:"secret"`
	}](t, admin.call("POST", base+"/"+created.Channel.ID+"/rotate-secret", map[string]int{"expected_version": 2}, csrf, 200))
	if rotated.Secret == "" || rotated.Secret == created.Secret || rotated.Channel.Version != 3 {
		t.Fatalf("rotasi kunci salah: %+v", rotated.Channel)
	}
	admin.call("POST", base+"/"+mail.Channel.ID+"/rotate-secret", map[string]int{"expected_version": 1}, csrf, 400)
	var auditLeak bool
	var actions []string
	if err := pool.QueryRow(ctx, `SELECT bool_or(redacted_details::text LIKE '%'||$1||'%' OR redacted_details::text LIKE '%sandi-smtp-uji%'),
		array_agg(DISTINCT action ORDER BY action) FROM heemalscan.audit_events WHERE object_type='notification_channel'`,
		created.Secret).Scan(&auditLeak, &actions); err != nil || auditLeak {
		t.Fatalf("audit memuat rahasia: %v", err)
	}
	for _, action := range []string{"notification.channel_created", "notification.channel_updated", "notification.secret_rotated", "notification.test_sent"} {
		if !slices.Contains(actions, action) {
			t.Fatalf("audit %s tidak tercatat: %v", action, actions)
		}
	}
	admin.call("POST", base+"/"+created.Channel.ID+"/delete", map[string]int{"expected_version": 1}, csrf, 409)
	admin.call("POST", base+"/"+created.Channel.ID+"/delete", map[string]int{"expected_version": 3}, csrf, 204)
	var remaining int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM heemalscan.notification_deliveries WHERE channel_id=$1`, created.Channel.ID).
		Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("riwayat pengiriman tidak ikut terhapus: %d %v", remaining, err)
	}
	admin.call("POST", base+"/"+created.Channel.ID+"/test", map[string]any{}, csrf, 404)
	if strings.Contains(string(admin.call("GET", base, nil, "", 200).body), created.Channel.ID) {
		t.Fatal("saluran yang dihapus masih tercantum")
	}
}

func verifyHook(secret, timestamp string, body []byte, signature string) bool {
	return notify.Signature([]byte(secret), timestamp, body) == signature
}
