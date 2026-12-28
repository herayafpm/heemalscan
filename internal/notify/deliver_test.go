package notify

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func fixedNow() time.Time { return time.Date(2026, 12, 1, 3, 4, 5, 0, time.UTC) }

func TestInputValidation(t *testing.T) {
	webhook := func() Input {
		return Input{Kind: "webhook", Name: "Tim keamanan", Enabled: true, Events: []string{"quarantine", "finding"},
			MinSeverity: "high", Settings: Settings{URL: "https://hooks.example.test/heemalscan"}}
	}
	email := func() Input {
		return Input{Kind: "email", Name: "Email admin", Enabled: true, Events: []string{"agent"}, MinSeverity: "critical",
			Settings: Settings{Host: "smtp.example.test", Port: 587, Security: "starttls", Username: "notifier",
				From: "heemalscan@example.test", To: []string{"admin@example.test"}}, Password: "sandi-uji"}
	}
	good := webhook()
	if err := good.normalize(); err != nil || good.Events[0] != "finding" {
		t.Fatalf("webhook valid ditolak atau peristiwa tidak diurutkan: %v %v", err, good.Events)
	}
	if in := email(); in.normalize() != nil {
		t.Fatal("email valid ditolak")
	}
	invalid := map[string]func() Input{
		"url http":             func() Input { in := webhook(); in.Settings.URL = "http://hooks.example.test/x"; return in },
		"url kredensial":       func() Input { in := webhook(); in.Settings.URL = "https://u:p@hooks.example.test/x"; return in },
		"webhook dengan sandi": func() Input { in := webhook(); in.Password = "x"; return in },
		"peristiwa asing":      func() Input { in := webhook(); in.Events = []string{"unknown"}; return in },
		"peristiwa ganda":      func() Input { in := webhook(); in.Events = []string{"agent", "agent"}; return in },
		"severity rendah":      func() Input { in := webhook(); in.MinSeverity = "low"; return in },
		"nama baris baru":      func() Input { in := webhook(); in.Name = "a\nb"; return in },
		"tautan http":          func() Input { in := webhook(); in.Settings.LinkBase = "http://dash.example.test"; return in },
		"email tanpa tujuan":   func() Input { in := email(); in.Settings.To = nil; return in },
		"email header injeksi": func() Input {
			in := email()
			in.Settings.To = []string{"a@example.test\r\nBcc: x@example.test"}
			return in
		},
		"email keamanan asing":   func() Input { in := email(); in.Settings.Security = "none"; return in },
		"email host berisi port": func() Input { in := email(); in.Settings.Host = "smtp.example.test:25"; return in },
		"jenis asing":            func() Input { in := webhook(); in.Kind = "sms"; return in },
	}
	for name, build := range invalid {
		in := build()
		if err := in.normalize(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: masukan tidak valid diterima", name)
		}
	}
}

func TestBlockedAddresses(t *testing.T) {
	for _, address := range []string{"169.254.169.254", "fe80::1", "0.0.0.0", "224.0.0.1"} {
		if !blockedAddress(net.ParseIP(address)) {
			t.Errorf("%s harus diblokir", address)
		}
	}
	for _, address := range []string{"127.0.0.1", "10.0.0.5", "203.0.113.7"} {
		if blockedAddress(net.ParseIP(address)) {
			t.Errorf("%s tidak boleh diblokir", address)
		}
	}
}

func testMessage() message {
	return message{ID: "11111111-1111-4111-8111-111111111111", Event: "finding.detected", Severity: "high",
		Payload: map[string]any{"title": "Temuan high pada target web\r\nBcc: x@example.test", "occurred_at": "2026-12-01T03:04:05Z",
			"target": map[string]any{"id": "t1", "name": "web"}, "link_path": "/temuan",
			"details": map[string]any{"count": 2, "rules": []any{"php.dynamic-request"}}}}
}

func TestWebhookSignsAndClassifies(t *testing.T) {
	var mu sync.Mutex
	var got *http.Request
	var gotBody []byte
	status := http.StatusNoContent
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		got = r.Clone(r.Context())
		gotBody, _ = io.ReadAll(r.Body)
		if status == http.StatusFound {
			http.Redirect(w, r, "https://elsewhere.example.test/", status)
			return
		}
		w.WriteHeader(status)
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	s := &Service{options: Options{RootCAs: roots, Now: fixedNow}}
	secret := []byte("kunci-hmac-uji")
	tgt := target{Kind: "webhook", Settings: Settings{URL: server.URL + "/hook", LinkBase: "https://dash.example.test/"}, Secret: secret}
	if err := s.send(t.Context(), tgt, testMessage()); err != nil {
		t.Fatalf("webhook gagal: %v", err)
	}
	mu.Lock()
	timestamp := got.Header.Get("X-HeemalScan-Timestamp")
	if timestamp != strconv.FormatInt(fixedNow().Unix(), 10) || got.Header.Get("X-HeemalScan-Event") != "finding.detected" ||
		got.Header.Get("X-HeemalScan-Signature") != sign(secret, timestamp, gotBody) {
		t.Fatalf("header atau tanda tangan salah: %v", got.Header)
	}
	var payload map[string]any
	if err := json.Unmarshal(gotBody, &payload); err != nil || payload["link"] != "https://dash.example.test/temuan" ||
		payload["link_path"] != nil || payload["id"] != testMessage().ID {
		t.Fatalf("payload salah: %s", gotBody)
	}
	mu.Unlock()
	for code, want := range map[int]sendError{
		http.StatusInternalServerError: {"http_500", false},
		http.StatusTooManyRequests:     {"http_429", false},
		http.StatusBadRequest:          {"http_400", true},
		http.StatusFound:               {"http_302", true},
	} {
		mu.Lock()
		status = code
		mu.Unlock()
		if err := s.send(t.Context(), tgt, testMessage()); classify(err) != want {
			t.Errorf("status %d diklasifikasikan %v, ingin %v", code, classify(err), want)
		}
	}
	blocked := tgt
	blocked.Settings.URL = "https://169.254.169.254/latest"
	if err := s.send(t.Context(), blocked, testMessage()); classify(err) != (sendError{"blocked_address", true}) {
		t.Fatalf("alamat metadata tidak diblokir: %v", err)
	}
	untrusted := &Service{options: Options{Now: fixedNow}}
	if err := untrusted.send(t.Context(), tgt, testMessage()); classify(err).code != "tls" {
		t.Fatalf("sertifikat tidak tepercaya harus gagal TLS: %v", err)
	}
}

func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

type smtpRecord struct {
	auth, from string
	to         []string
	data       string
}

// fakeSMTP melayani satu sesi SMTP minimal dengan STARTTLS atau TLS langsung.
func fakeSMTP(t *testing.T, cert tls.Certificate, implicit bool, record *smtpRecord, done chan<- error) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	config := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	go func() {
		defer listener.Close()
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		if implicit {
			conn = tls.Server(conn, config)
		}
		reader, writer := bufio.NewReader(conn), conn
		reply := func(line string) { _, _ = io.WriteString(writer, line+"\r\n") }
		reply("220 fixture")
		secure := implicit
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				done <- err
				return
			}
			line = strings.TrimRight(line, "\r\n")
			upper := strings.ToUpper(line)
			switch {
			case strings.HasPrefix(upper, "EHLO"):
				if secure {
					reply("250-fixture")
					reply("250 AUTH PLAIN")
				} else {
					reply("250-fixture")
					reply("250 STARTTLS")
				}
			case upper == "STARTTLS":
				reply("220 go ahead")
				server := tls.Server(conn, config)
				if err := server.Handshake(); err != nil {
					done <- err
					return
				}
				conn, reader, writer, secure = server, bufio.NewReader(server), server, true
			case strings.HasPrefix(upper, "AUTH PLAIN"):
				if !secure {
					done <- errors.New("AUTH sebelum TLS")
					return
				}
				raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(line[len("AUTH PLAIN"):]))
				record.auth = string(raw)
				reply("235 ok")
			case strings.HasPrefix(upper, "MAIL FROM:"):
				record.from = line[len("MAIL FROM:"):]
				reply("250 ok")
			case strings.HasPrefix(upper, "RCPT TO:"):
				record.to = append(record.to, line[len("RCPT TO:"):])
				reply("250 ok")
			case upper == "DATA":
				reply("354 send")
				var data strings.Builder
				for {
					part, err := reader.ReadString('\n')
					if err != nil {
						done <- err
						return
					}
					if part == ".\r\n" {
						break
					}
					data.WriteString(part)
				}
				record.data = data.String()
				reply("250 queued")
			case upper == "QUIT":
				reply("221 bye")
				done <- nil
				return
			default:
				reply("502 unknown")
			}
		}
	}()
	return listener.Addr().String()
}

func TestEmailOverStartTLSAndImplicitTLS(t *testing.T) {
	cert, roots := selfSigned(t)
	for _, security := range []string{"starttls", "tls"} {
		t.Run(security, func(t *testing.T) {
			var record smtpRecord
			done := make(chan error, 1)
			address := fakeSMTP(t, cert, security == "tls", &record, done)
			host, port, _ := net.SplitHostPort(address)
			number, _ := strconv.Atoi(port)
			s := &Service{options: Options{RootCAs: roots, Now: fixedNow}}
			tgt := target{Kind: "email", Secret: []byte("sandi-uji"), Settings: Settings{Host: host, Port: number, Security: security,
				Username: "notifier", From: "heemalscan@example.test", To: []string{"admin@example.test", "soc@example.test"},
				LinkBase: "https://dash.example.test"}}
			if err := s.send(t.Context(), tgt, testMessage()); err != nil {
				t.Fatalf("email gagal: %v", err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if record.auth != "\x00notifier\x00sandi-uji" || record.from != "<heemalscan@example.test>" || len(record.to) != 2 {
				t.Fatalf("sesi SMTP salah: %+v", record)
			}
			// Judul berisi CR/LF tetap satu baris Subject sehingga tidak dapat menyisipkan header Bcc.
			if !strings.Contains(record.data, "Subject: [HeemalScan] Temuan high pada target web") ||
				strings.Contains(record.data, "\r\nBcc:") ||
				!strings.Contains(record.data, "Buka dashboard: https://dash.example.test/temuan") ||
				!strings.Contains(record.data, "01 Dec 2026 10.04 WIB") {
				t.Fatalf("isi email salah:\n%s", record.data)
			}
		})
	}
}

func TestEmailMessageFollowsConfiguredTimezone(t *testing.T) {
	data := string(emailMessage(testMessage(), Settings{From: "heemalscan@example.test", To: []string{"admin@example.test"}}, fixedNow(), time.UTC))
	if !strings.Contains(data, "01 Dec 2026 03.04 UTC") || strings.Contains(data, "WIB") {
		t.Fatalf("email UTC tidak sesuai:\n%s", data)
	}
	defaultZone := string(emailMessage(testMessage(), Settings{From: "heemalscan@example.test", To: []string{"admin@example.test"}}, fixedNow(), jakarta))
	if !strings.Contains(defaultZone, "01 Dec 2026 10.04 WIB") {
		t.Fatalf("email Asia/Jakarta tidak sesuai:\n%s", defaultZone)
	}
}

func TestEmailRequiresStartTLS(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		_, _ = io.WriteString(conn, "220 plain\r\n")
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(strings.ToUpper(line), "EHLO") {
				_, _ = io.WriteString(conn, "250 plain-only\r\n")
			} else {
				_, _ = io.WriteString(conn, "221 bye\r\n")
				return
			}
		}
	}()
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	number, _ := strconv.Atoi(port)
	s := &Service{options: Options{Now: fixedNow}}
	tgt := target{Kind: "email", Settings: Settings{Host: host, Port: number, Security: "starttls",
		From: "heemalscan@example.test", To: []string{"admin@example.test"}}}
	if err := s.send(t.Context(), tgt, testMessage()); classify(err) != (sendError{"starttls_unavailable", true}) {
		t.Fatalf("server tanpa STARTTLS harus ditolak: %v", err)
	}
}

func TestSealBindsChannel(t *testing.T) {
	s := &Service{}
	key := make([]byte, 32)
	derived, err := newAEAD(key)
	if err != nil {
		t.Fatal(err)
	}
	s.aead = derived
	sealed := s.seal([]byte("rahasia"), "a")
	if plain, err := s.open(sealed, "a"); err != nil || string(plain) != "rahasia" {
		t.Fatal("rahasia tidak terbuka untuk saluran yang sama")
	}
	if _, err := s.open(sealed, "b"); err == nil {
		t.Fatal("rahasia dapat dipindah ke saluran lain")
	}
}
