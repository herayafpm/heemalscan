package upgrade

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/herayafpm/heemalscan/internal/schemaplan"
)

func TestForRoleAndHostPaths(t *testing.T) {
	t.Setenv("HEEMALSCAN_DATABASE_URL", "postgresql://db/heemal")
	t.Setenv("HEEMALSCAN_LISTEN", "127.0.0.1:8443")
	t.Setenv("HEEMALSCAN_UPGRADE_TLS_NAME", "dash.example.test")
	t.Setenv("HEEMALSCAN_BACKUP_DIR", "/srv/backup")
	t.Setenv("HEEMALSCAN_BACKUP_RECIPIENTS", "age1a age1b  age1c")
	var log bytes.Buffer
	host := ForRole("server", &log)
	if host.Role != "server" || host.State != "/var/lib/heemalscan-server" || host.Config != "/etc/heemalscan-server" ||
		host.DB != "postgresql://db/heemal" || host.Listen != "127.0.0.1:8443" ||
		host.TLSName != "dash.example.test" || host.Repository != "/srv/backup" {
		t.Fatalf("ForRole() = %#v", host)
	}
	if !slices.Equal(host.Recipients, []string{"age1a", "age1b", "age1c"}) {
		t.Fatalf("Recipients = %#v", host.Recipients)
	}
	if host.Timeout != 3*time.Minute || host.Log != &log {
		t.Fatalf("Timeout/Log = %v, %v", host.Timeout, host.Log)
	}
	if host.packageName() != "heemalscan-server" || host.unit() != "heemalscan-server.service" ||
		host.timer() != "heemalscan-server-backup.timer" {
		t.Fatalf("unit names = %q, %q, %q", host.packageName(), host.unit(), host.timer())
	}
	if host.marker() != filepath.Join(host.State, ".maintenance") ||
		host.blocked() != filepath.Join(host.State, ".upgrade-blocked") ||
		host.dir() != filepath.Join(host.State, ".upgrade") {
		t.Fatal("host state paths are not under state directory")
	}
	t.Setenv("HEEMALSCAN_BACKUP_RECIPIENTS", "   ")
	agent := ForRole("agent", &log)
	if agent.Role != "agent" || agent.State != "/var/lib/heemalscan-agent" || agent.Config != "/etc/heemalscan-agent" {
		t.Fatalf("ForRole(agent) = %#v", agent)
	}
	if len(agent.Recipients) != 0 {
		t.Fatalf("blank recipients = %#v", agent.Recipients)
	}
}

func TestTLSNameAndProbe(t *testing.T) {
	for _, name := range []string{"dash.example.test", "127.0.0.1", "::1", "host_name-1"} {
		if !tlsName.MatchString(name) {
			t.Errorf("tlsName rejected %q", name)
		}
	}
	for _, name := range []string{"", "bad name", "host/name", strings.Repeat("a", 254)} {
		if tlsName.MatchString(name) {
			t.Errorf("tlsName accepted %q", name)
		}
	}
	if _, _, err := (Host{Listen: "0.0.0.0:8080"}).probe(); err == nil {
		t.Fatal("probe accepted non-loopback listener")
	}
	if _, _, err := (Host{Listen: "not-an-address"}).probe(); err == nil {
		t.Fatal("probe accepted malformed listener")
	}
	config := t.TempDir()
	if _, _, err := (Host{Listen: "127.0.0.1:8443", Config: config}).probe(); err == nil {
		t.Fatal("probe accepted missing TLS certificate")
	}
	if err := os.MkdirAll(filepath.Join(config, "tls"), 0700); err != nil {
		t.Fatal(err)
	}
	certPEM := selfSignedCertificate(t)
	if err := os.WriteFile(filepath.Join(config, "tls", "server.crt"), certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := (Host{Listen: "127.0.0.1:8443", Config: config, TLSName: "bad name"}).probe(); err == nil {
		t.Fatal("probe accepted invalid TLS name")
	}
	client, origin, err := (Host{Listen: "127.0.0.1:8443", Config: config, TLSName: "dash.example.test"}).probe()
	if err != nil {
		t.Fatalf("probe() error = %v", err)
	}
	if origin != "https://dash.example.test:8443" || client == nil || client.Timeout != 8*time.Second {
		t.Fatalf("probe() = %v, %q", client, origin)
	}
	if err := client.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("CheckRedirect() error = %v", err)
	}
	_, ipv6Origin, err := (Host{Listen: "[::1]:8443", Config: config}).probe()
	if err != nil {
		t.Fatalf("probe(ipv6) error = %v", err)
	}
	if ipv6Origin != "https://[::1]:8443" {
		t.Fatalf("probe(ipv6) origin = %q", ipv6Origin)
	}
}

func selfSignedCertificate(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "dash.example.test"},
		DNSNames:     []string{"dash.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestGetJSONAndWait(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ready"}`))
		case "/error":
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			_, _ = w.Write([]byte("not-json"))
		}
	}))
	defer server.Close()
	var out struct{ Status string }
	if err := getJSON(context.Background(), server.Client(), server.URL+"/ok", &out); err != nil {
		t.Fatalf("getJSON(ok) error = %v", err)
	}
	if out.Status != "ready" {
		t.Fatalf("getJSON(ok) = %#v", out)
	}
	if err := getJSON(context.Background(), server.Client(), server.URL+"/error", &out); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("getJSON(error) error = %v", err)
	}
	if err := getJSON(context.Background(), server.Client(), server.URL+"/invalid", &out); err == nil {
		t.Fatal("getJSON accepted invalid JSON")
	}
	if err := getJSON(context.Background(), server.Client(), "://bad", &out); err == nil {
		t.Fatal("getJSON accepted invalid URL")
	}

	calls := 0
	if err := wait(context.Background(), time.Second, func(context.Context) error {
		calls++
		return nil
	}); err != nil || calls != 1 {
		t.Fatalf("wait(success) = %v, calls = %d", err, calls)
	}
	boom := errors.New("not ready")
	start := time.Now()
	err := wait(context.Background(), 30*time.Millisecond, func(context.Context) error { return boom })
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, boom) {
		t.Fatalf("wait(timeout) error = %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("wait(timeout) took too long: %v", time.Since(start))
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := wait(canceled, time.Second, func(context.Context) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("wait(canceled) error = %v", err)
	}
}

func TestAtomicFileAndJournal(t *testing.T) {
	state := t.TempDir()
	path := filepath.Join(state, "file")
	if err := atomicFile(path, []byte("first"), 0600); err != nil {
		t.Fatalf("atomicFile() error = %v", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("atomicFile() mode = %v, %v", info, err)
	}
	if err := atomicFile(path, []byte("second"), 0644); err != nil {
		t.Fatalf("atomicFile(overwrite) error = %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "second" {
		t.Fatalf("atomicFile() content = %q, %v", data, err)
	}
	if err := atomicFile(filepath.Join(state, "missing", "file"), []byte("x"), 0600); err == nil {
		t.Fatal("atomicFile accepted missing directory")
	}
	if err := syncDir(state); err != nil {
		t.Fatalf("syncDir() error = %v", err)
	}
	if err := syncDir(filepath.Join(state, "missing")); err == nil {
		t.Fatal("syncDir accepted missing directory")
	}

	host := Host{Role: "server", State: state}
	if _, err := host.Status(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Status(missing) error = %v", err)
	}
	if err := os.MkdirAll(host.dir(), 0700); err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(host.dir(), "current.json")
	write := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(journalPath, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write([]byte("not-json"))
	if _, err := host.Status(); err == nil {
		t.Fatal("Status accepted invalid JSON")
	}
	write([]byte(`{"id":"bad","role":"server","phase":"prepared"}`))
	if _, err := host.Status(); err == nil {
		t.Fatal("Status accepted invalid journal id")
	}
	valid := Journal{ID: "00000000-0000-4000-8000-000000000001", Role: "server", Phase: prepared}
	encoded, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	write(encoded)
	if got, err := host.Status(); err != nil || got.ID != valid.ID || got.Phase != prepared {
		t.Fatalf("Status() = %#v, %v", got, err)
	}
	valid.Role = "agent"
	encoded, _ = json.Marshal(valid)
	write(encoded)
	if _, err := host.Status(); err == nil {
		t.Fatal("Status accepted journal for another role")
	}
	write(bytes.Repeat([]byte(" "), 4<<20+1))
	if _, err := host.Status(); err == nil {
		t.Fatal("Status accepted oversized journal")
	}

	j := Journal{ID: valid.ID, Role: "server", Phase: prepared}
	if err := host.save(&j, capturing); err != nil {
		t.Fatalf("save() error = %v", err)
	}
	if j.Phase != capturing {
		t.Fatalf("save() phase = %q", j.Phase)
	}
	if got, err := host.Status(); err != nil || got.Phase != capturing {
		t.Fatalf("Status(after save) = %#v, %v", got, err)
	}
	broken := Host{Role: "server", State: filepath.Join(state, "missing")}
	failed := Journal{ID: valid.ID, Role: "server", Phase: prepared}
	if err := broken.save(&failed, capturing); err == nil {
		t.Fatal("save() succeeded with missing directory")
	}
	if failed.Phase != prepared {
		t.Fatalf("save() did not restore phase after failure: %q", failed.Phase)
	}
}

func TestRecipients(t *testing.T) {
	if _, err := (Host{}).recipients(); err == nil {
		t.Fatal("recipients accepted empty list")
	}
	if _, err := (Host{Recipients: make([]string, 17)}).recipients(); err == nil {
		t.Fatal("recipients accepted more than 16 keys")
	}
	if _, err := (Host{Recipients: []string{"not-a-key"}}).recipients(); err == nil {
		t.Fatal("recipients accepted invalid key")
	}
	first, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	second, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	recipients, err := (Host{Recipients: []string{first.Recipient().String(), second.Recipient().String()}}).recipients()
	if err != nil || len(recipients) != 2 {
		t.Fatalf("recipients() = %v, %v", recipients, err)
	}
}

func TestKeyFilesVerifyDebAndSamePlan(t *testing.T) {
	directory := t.TempDir()
	keys, err := keyFiles(directory)
	if err != nil || len(keys) != 0 {
		t.Fatalf("keyFiles(empty) = %v, %v", keys, err)
	}
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(directory, "update.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	keys, err = keyFiles(directory)
	if err != nil || len(keys) != 1 || !keys["update"].Equal(public) {
		t.Fatalf("keyFiles() = %v, %v", keys, err)
	}
	if err := os.Chmod(keyPath, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := keyFiles(directory); err == nil {
		t.Fatal("keyFiles accepted world-writable key file")
	}
	if err := os.Chmod(keyPath, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := keyFiles(directory); err == nil {
		t.Fatal("keyFiles accepted invalid PEM")
	}

	debPath := filepath.Join(directory, "package.deb")
	payload := []byte("package payload")
	if err := os.WriteFile(debPath, payload, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	if err := verifyDeb(debPath, hex.EncodeToString(sum[:])); err != nil {
		t.Fatalf("verifyDeb() error = %v", err)
	}
	if err := verifyDeb(debPath, strings.Repeat("0", 64)); err == nil {
		t.Fatal("verifyDeb accepted wrong checksum")
	}
	if err := verifyDeb(filepath.Join(directory, "missing.deb"), hex.EncodeToString(sum[:])); err == nil {
		t.Fatal("verifyDeb accepted missing file")
	}

	plan := schemaplan.Plan{{Version: 1, Name: "0001_init.sql", Checksum: strings.Repeat("a", 64)}}
	if !samePlan(plan, slices.Clone(plan)) {
		t.Fatal("samePlan rejected equal plans")
	}
	if samePlan(plan, nil) || samePlan(plan, schemaplan.Plan{{Version: 2, Name: "0002_next.sql", Checksum: strings.Repeat("b", 64)}}) {
		t.Fatal("samePlan accepted different plans")
	}
}
