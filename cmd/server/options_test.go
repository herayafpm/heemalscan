package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/agents"
	"github.com/herayafpm/heemalscan/internal/buildinfo"
	"github.com/herayafpm/heemalscan/internal/licensing"
	"github.com/herayafpm/heemalscan/internal/uploads"
	"github.com/herayafpm/heemalscan/internal/workerbox"
)

func TestPrepareRejectsIncompleteConfiguration(t *testing.T) {
	cases := []struct {
		name       string
		database   string
		configure  func(*options)
		wantErrMsg string
	}{
		{
			name:       "update trust requires database and PKI",
			configure:  func(o *options) { o.updateTrust = licensing.TrustFiles{"test": "key.pem"} },
			wantErrMsg: "pembaruan bertanda tangan",
		},
		{
			name:       "license trust requires database and PKI",
			configure:  func(o *options) { o.localLicense.trust = licensing.TrustFiles{"test": "key.pem"} },
			wantErrMsg: "konfigurasi lisensi",
		},
		{
			name:     "license CA requires origin",
			database: "postgresql://127.0.0.1:5432/heemal?sslmode=disable",
			configure: func(o *options) {
				o.agentPKI = "pki"
				o.licenseCA = "ca.pem"
			},
			wantErrMsg: "--license-ca memerlukan --license-origin",
		},
		{
			name:       "advisory online requires database",
			configure:  func(o *options) { o.advisoryOnline = true },
			wantErrMsg: "pembaruan advisori",
		},
		{
			name:     "advisory online rejected during bootstrap",
			database: "postgresql://127.0.0.1:5432/heemal?sslmode=disable",
			configure: func(o *options) {
				o.issueBootstrap = true
				o.advisoryOnline = true
			},
			wantErrMsg: "pembaruan advisori",
		},
		{
			name:     "invalid advisory public key",
			database: "postgresql://127.0.0.1:5432/heemal?sslmode=disable",
			configure: func(o *options) {
				o.tlsCert = "cert.pem"
				o.tlsKey = "key.pem"
				o.advisoryPublicKey = filepath.Join(t.TempDir(), "missing.pem")
			},
			wantErrMsg: "kunci publik paket advisori tidak dapat dimuat",
		},
		{
			name:       "upload requires database",
			configure:  func(o *options) { o.uploadOptions.Staging = "staging" },
			wantErrMsg: "upload dashboard",
		},
		{
			name:     "upload rejects reserved UID",
			database: "postgresql://127.0.0.1:5432/heemal?sslmode=disable",
			configure: func(o *options) {
				o.uploadOptions.Staging = "staging"
				o.uploadUID = math.MaxUint32
			},
			wantErrMsg: "upload dashboard",
		},
		{
			name:       "agent listener requires PKI",
			configure:  func(o *options) { o.agentListen = "127.0.0.1:8443" },
			wantErrMsg: "listener agent",
		},
		{
			name:       "agent PKI requires database",
			configure:  func(o *options) { o.agentPKI = "pki" },
			wantErrMsg: "listener agent",
		},
		{
			name:     "agent listener requires IP address",
			database: "postgresql://127.0.0.1:5432/heemal?sslmode=disable",
			configure: func(o *options) {
				o.agentPKI = "pki"
				o.agentListen = "localhost:8443"
			},
			wantErrMsg: "alamat listener agent",
		},
		{
			name:       "bootstrap requires database",
			configure:  func(o *options) { o.issueBootstrap = true },
			wantErrMsg: "tetapkan HEEMALSCAN_DATABASE_URL",
		},
		{
			name:       "TLS certificate requires key",
			configure:  func(o *options) { o.tlsCert = "cert.pem" },
			wantErrMsg: "konfigurasikan --tls-cert",
		},
		{
			name:       "database requires TLS",
			database:   "postgresql://127.0.0.1:5432/heemal?sslmode=disable",
			wantErrMsg: "konfigurasikan --tls-cert",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HEEMALSCAN_DATABASE_URL", tc.database)
			opts := &options{}
			if tc.configure != nil {
				tc.configure(opts)
			}
			prepared, err := opts.prepare()
			if err == nil || !strings.Contains(err.Error(), tc.wantErrMsg) {
				t.Fatalf("prepare() error = %v, want message containing %q", err, tc.wantErrMsg)
			}
			if prepared != nil {
				t.Fatalf("prepare() returned %#v with error", prepared)
			}
		})
	}
}

func TestPrepareBuildsValidDependencies(t *testing.T) {
	t.Run("minimal foundation mode", func(t *testing.T) {
		t.Setenv("HEEMALSCAN_DATABASE_URL", "")
		prepared, err := (&options{}).prepare()
		if err != nil {
			t.Fatalf("prepare() error = %v", err)
		}
		if prepared.databaseURL != "" || prepared.advisoryKey != nil || prepared.authority != nil || prepared.uploadEnabled {
			t.Fatalf("unexpected foundation prepared state: %+v", prepared)
		}
	})

	t.Run("advisory public key and TLS", func(t *testing.T) {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		keyPath := filepath.Join(t.TempDir(), "advisory.pem")
		if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
		const database = "postgresql://127.0.0.1:5432/heemal?sslmode=disable"
		t.Setenv("HEEMALSCAN_DATABASE_URL", database)
		opts := &options{tlsCert: "cert.pem", tlsKey: "key.pem", advisoryPublicKey: keyPath}
		prepared, err := opts.prepare()
		if err != nil {
			t.Fatalf("prepare() error = %v", err)
		}
		if prepared.databaseURL != database || !bytes.Equal(prepared.advisoryKey, pub) {
			t.Fatalf("prepared = %+v", prepared)
		}
		if prepared.options != opts {
			t.Fatal("prepared options are not the parsed options")
		}
	})

	t.Run("upload worker options", func(t *testing.T) {
		t.Setenv("HEEMALSCAN_DATABASE_URL", "postgresql://127.0.0.1:5432/heemal?sslmode=disable")
		opts := &options{
			tlsCert: "cert.pem",
			tlsKey:  "key.pem",
			uploadOptions: uploads.Options{
				Staging: "staging",
				Worker:  workerbox.Options{Binary: "/srv/worker", Cgroup: "/sys/fs/cgroup/worker"},
			},
			uploadUID: 1001,
			uploadGID: 1002,
		}
		prepared, err := opts.prepare()
		if err != nil {
			t.Fatalf("prepare() error = %v", err)
		}
		worker := prepared.options.uploadOptions.Worker
		if !prepared.uploadEnabled || worker.Binary != "/srv/worker" || worker.Cgroup != "/sys/fs/cgroup/worker" ||
			worker.UID != 1001 || worker.GID != 1002 || worker.CPUPercent != 50 || worker.MemoryMiB != 512 ||
			worker.Timeout != 60*time.Second || worker.DiskGiB != 1 || worker.DiskPercent != 10 {
			t.Fatalf("upload worker options = %+v", worker)
		}
	})

	t.Run("agent listener with generated PKI", func(t *testing.T) {
		directory := filepath.Join(t.TempDir(), "pki")
		if err := agents.GeneratePKI(directory); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HEEMALSCAN_DATABASE_URL", "postgresql://127.0.0.1:5432/heemal?sslmode=disable")
		opts := &options{tlsCert: "cert.pem", tlsKey: "key.pem", agentPKI: directory, agentListen: "127.0.0.1:8443"}
		prepared, err := opts.prepare()
		if err != nil {
			t.Fatalf("prepare() error = %v", err)
		}
		if prepared.authority == nil {
			t.Fatal("agent listener did not load the installation authority")
		}
	})
}

func TestNewAuthServiceRejectsUnsafeConfiguration(t *testing.T) {
	cases := []struct {
		name       string
		database   string
		service    string
		authKey    string
		wantErrMsg string
	}{
		{"unsupported scheme", "mysql://127.0.0.1/db", "", "", "HEEMALSCAN_DATABASE_URL"},
		{"missing host", "postgresql:///db", "", "", "HEEMALSCAN_DATABASE_URL"},
		{"remote without verify-full", "postgresql://db.example.test/db?sslmode=disable", "", "", "verify-full"},
		{"remote missing sslmode", "postgresql://db.example.test/db", "", "", "verify-full"},
		{"remote verify-full reaches key check", "postgresql://db.example.test/db?sslmode=verify-full", "", "", "HEEMALSCAN_AUTH_KEY"},
		{"connection host override", "postgresql://127.0.0.1/db?host=%2Ftmp&sslmode=disable", "", "", "alamat PostgreSQL"},
		{"connection service override", "postgresql://127.0.0.1/db?service=other&sslmode=disable", "", "", "alamat PostgreSQL"},
		{"service environment", "postgresql://127.0.0.1/db?sslmode=disable", "fixture", "", "PGSERVICE"},
		{"missing auth key", "postgresql://127.0.0.1/db?sslmode=disable", "", "", "HEEMALSCAN_AUTH_KEY"},
		{"short auth key", "postgresql://127.0.0.1/db?sslmode=disable", "", "c2hvcnQ=", "HEEMALSCAN_AUTH_KEY"},
		{"non-base64 auth key", "postgresql://127.0.0.1/db?sslmode=disable", "", "not base64!", "HEEMALSCAN_AUTH_KEY"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PGSERVICE", tc.service)
			t.Setenv("HEEMALSCAN_AUTH_KEY", tc.authKey)
			service, pool, key, err := newAuthService(context.Background(), tc.database)
			if err == nil || !strings.Contains(err.Error(), tc.wantErrMsg) {
				t.Fatalf("newAuthService() error = %v, want message containing %q", err, tc.wantErrMsg)
			}
			if service != nil || pool != nil || key != nil {
				t.Fatalf("newAuthService() returned handles with error")
			}
		})
	}
}

func TestGenerateAuthKey(t *testing.T) {
	first := generateAuthKey()
	decoded, err := base64.StdEncoding.Strict().DecodeString(first)
	if err != nil || len(decoded) != 32 {
		t.Fatalf("generateAuthKey() = %q, decoded length %d, error %v", first, len(decoded), err)
	}
	if second := generateAuthKey(); second == first {
		t.Fatal("generateAuthKey() repeated a key")
	}
}

func TestEarlyCommands(t *testing.T) {
	t.Run("version", func(t *testing.T) {
		var out bytes.Buffer
		handled, err := (&options{version: true}).early(&out)
		if !handled || err != nil {
			t.Fatalf("early() = %v, %v", handled, err)
		}
		var info buildinfo.Info
		if err := json.Unmarshal(out.Bytes(), &info); err != nil {
			t.Fatal(err)
		}
		if info != buildinfo.Current() {
			t.Fatalf("version output = %+v, want %+v", info, buildinfo.Current())
		}
	})

	t.Run("protocol version", func(t *testing.T) {
		var out bytes.Buffer
		handled, err := (&options{protocol: true}).early(&out)
		if !handled || err != nil {
			t.Fatalf("early() = %v, %v", handled, err)
		}
		if got, want := out.String(), agentlink.ProtocolVersion+"\n"; got != want {
			t.Fatalf("protocol output = %q, want %q", got, want)
		}
	})

	t.Run("auth key generation", func(t *testing.T) {
		var out bytes.Buffer
		handled, err := (&options{keygen: true}).early(&out)
		if !handled || err != nil {
			t.Fatalf("early() = %v, %v", handled, err)
		}
		decoded, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSuffix(out.String(), "\n"))
		if err != nil || len(decoded) != 32 {
			t.Fatalf("generated key length %d, error %v", len(decoded), err)
		}
	})

	t.Run("offline license conflicts with key generation", func(t *testing.T) {
		handled, err := (&options{keygen: true, localLicense: offlineLicense{binding: true}}).early(io.Discard)
		if !handled || err == nil || !strings.Contains(err.Error(), "perintah lisensi offline") {
			t.Fatalf("early() = %v, %v", handled, err)
		}
	})

	t.Run("offline license requires PKI directory", func(t *testing.T) {
		handled, err := (&options{localLicense: offlineLicense{binding: true}}).early(io.Discard)
		if !handled || err == nil || !strings.Contains(err.Error(), "memerlukan --agent-pki-dir") {
			t.Fatalf("early() = %v, %v", handled, err)
		}
	})

	t.Run("normal server continues", func(t *testing.T) {
		handled, err := (&options{}).early(io.Discard)
		if handled || err != nil {
			t.Fatalf("early() = %v, %v", handled, err)
		}
	})
}

func TestVerifyListenerAddressesRejectsInvalidInput(t *testing.T) {
	for _, address := range []string{"", "localhost:8080", "127.0.0.1:0", "127.0.0.1:99999", "127.0.0.1"} {
		if err := verifyListenerAddresses(address); err == nil {
			t.Errorf("verifyListenerAddresses(%q) accepted invalid listener", address)
		}
	}
}
