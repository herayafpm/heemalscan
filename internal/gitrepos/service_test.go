package gitrepos

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"github.com/herayafpm/heemalscan/internal/auth"
)

func testService(t *testing.T) *Service {
	t.Helper()
	key := make([]byte, 32)
	for index := range key {
		key[index] = byte(index + 1)
	}
	service, err := New(nil, key)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func TestParseRepositoryURL(t *testing.T) {
	valid := []struct {
		raw        string
		normalized string
		scheme     string
		host       string
		allowlist  bool
	}{
		{"https://github.com/owner/repo.git", "https://github.com/owner/repo.git", "https", "github.com", false},
		{"HTTPS://GitHub.com:443/owner/repo.git/", "https://github.com/owner/repo.git", "https", "github.com", false},
		{"ssh://git@GitHub.com:22/owner/repo.git", "ssh://git@github.com/owner/repo.git", "ssh", "github.com", false},
		{"https://8.8.8.8/owner/repo", "https://8.8.8.8/owner/repo", "https", "8.8.8.8", false},
		{"https://localhost/owner/repo", "https://localhost/owner/repo", "https", "localhost", true},
		{"https://192.168.1.10/owner/repo", "https://192.168.1.10/owner/repo", "https", "192.168.1.10", true},
		{"https://169.254.169.254/latest/meta-data", "https://169.254.169.254/latest/meta-data", "https", "169.254.169.254", true},
		{"https://10.0.0.5/repo", "https://10.0.0.5/repo", "https", "10.0.0.5", true},
		{"https://100.64.1.2/repo", "https://100.64.1.2/repo", "https", "100.64.1.2", true},
		{"https://[fd00::1]/repo", "https://[fd00::1]/repo", "https", "fd00::1", true},
		{"https://git/repo", "https://git/repo", "https", "git", true},
		{"https://metadata.google.internal/computeMetadata/v1", "https://metadata.google.internal/computeMetadata/v1", "https", "metadata.google.internal", true},
		{"ssh://git@git.example.com:2222/team/repo.git", "ssh://git@git.example.com:2222/team/repo.git", "ssh", "git.example.com", false},
	}
	for _, tc := range valid {
		parsed, err := ParseRepositoryURL(tc.raw)
		if err != nil {
			t.Errorf("ParseRepositoryURL(%q) error = %v", tc.raw, err)
			continue
		}
		if parsed.NormalizedURL != tc.normalized || parsed.Scheme != tc.scheme || parsed.Host != tc.host ||
			parsed.RequiresAllowlist != tc.allowlist {
			t.Errorf("ParseRepositoryURL(%q) = %+v", tc.raw, parsed)
		}
	}
	invalid := []string{
		"",
		" https://github.com/owner/repo",
		"http://github.com/owner/repo",
		"git://github.com/owner/repo",
		"file:///etc/passwd",
		"ext::sh -c id",
		"https://user:pass@github.com/owner/repo",
		"https://token@github.com/owner/repo",
		"git@github.com:owner/repo.git",
		"https://github.com/",
		"https://github.com",
		"https://github.com/owner/../repo",
		"https://github.com/owner//repo",
		"https://github.com/owner/repo?token=x",
		"https://github.com/owner/repo#fragment",
		"https://github.com:0/owner/repo",
		"https://github.com:70000/owner/repo",
		"https://github..com/owner/repo",
		"https://bad_host/owner/repo",
		"https://github.com/owner/repo\n",
		"ssh://bad user@github.com/owner/repo",
		"ssh:///owner/repo",
		"https://github.com/owner/repo/" + strings.Repeat("a", 2100),
	}
	for _, raw := range invalid {
		if _, err := ParseRepositoryURL(raw); !errors.Is(err, ErrInvalid) {
			t.Errorf("ParseRepositoryURL(%q) error = %v, want ErrInvalid", raw, err)
		}
	}
}

func TestNormalizeAllowlistHost(t *testing.T) {
	for input, want := range map[string]string{
		"GitHub.com":   "github.com",
		"192.168.1.10": "192.168.1.10",
		"[fd00::1]":    "fd00::1",
	} {
		got, ok := NormalizeAllowlistHost(input)
		if !ok || got != want {
			t.Errorf("NormalizeAllowlistHost(%q) = %q, %v; want %q", input, got, ok, want)
		}
	}
	for _, input := range []string{"", "*", "*.example.com", "https://example.com", "example.com:22", "bad host", "example.com/path", "bad\nhost"} {
		if _, ok := NormalizeAllowlistHost(input); ok {
			t.Errorf("NormalizeAllowlistHost(%q) accepted", input)
		}
	}
}

func TestCredentialSealOpen(t *testing.T) {
	service := testService(t)
	secret := "ghp_1234567890abcdef"
	ciphertext, err := service.seal("token", secret)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(ciphertext), secret) || len(ciphertext) <= len(secret) {
		t.Fatal("ciphertext exposes or does not expand secret")
	}
	opened, err := service.open("token", ciphertext)
	if err != nil || opened != secret {
		t.Fatalf("open() = %q, %v", opened, err)
	}
	if _, err := service.open("ssh_key", ciphertext); !errors.Is(err, ErrInvalid) {
		t.Fatalf("open with wrong kind error = %v, want ErrInvalid", err)
	}
	ciphertext[len(ciphertext)-1] ^= 0xff
	if _, err := service.open("token", ciphertext); !errors.Is(err, ErrInvalid) {
		t.Fatalf("open tampered ciphertext error = %v, want ErrInvalid", err)
	}
	if _, err := New(nil, []byte("short")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("New with short key error = %v, want ErrInvalid", err)
	}
}

func TestValidSecret(t *testing.T) {
	if !validSecret("token", "ghp_1234567890") {
		t.Fatal("valid token rejected")
	}
	for _, secret := range []string{"short", "has space in token", "line\nbreak-token", strings.Repeat("a", 4097)} {
		if validSecret("token", secret) {
			t.Errorf("invalid token accepted: %q", secret)
		}
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if !validSecret("ssh_key", pemKey) {
		t.Fatal("valid ssh key rejected")
	}
	if validSecret("ssh_key", "not a private key "+strings.Repeat("x", 80)) {
		t.Fatal("invalid ssh key accepted")
	}
	if validSecret("unknown", "ghp_1234567890") {
		t.Fatal("unknown kind accepted")
	}
	_ = public
}

func TestCreateValidationBeforeDatabase(t *testing.T) {
	service := testService(t)
	actor := auth.Principal{UserID: "00000000-0000-4000-8000-000000000001", Role: auth.Admin}
	ctx := context.Background()
	if _, err := service.CreateCredential(ctx, actor, CreateCredentialRequest{Name: "", Kind: "token", Secret: "ghp_1234567890"}, "corr"); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty credential name error = %v, want ErrInvalid", err)
	}
	if _, err := service.CreateCredential(ctx, auth.Principal{UserID: actor.UserID, Role: auth.Viewer}, CreateCredentialRequest{Name: "x", Kind: "token", Secret: "ghp_1234567890"}, "corr"); !errors.Is(err, ErrForbidden) {
		t.Errorf("viewer credential create error = %v, want ErrForbidden", err)
	}
	if _, err := service.CreateRepository(ctx, actor, CreateRepositoryRequest{AgentID: "bad", Name: "repo", URL: "https://github.com/o/r"}, "corr"); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid agent error = %v, want ErrInvalid", err)
	}
	if _, err := service.CreateRepository(ctx, actor, CreateRepositoryRequest{AgentID: actor.UserID, Name: "repo", URL: "http://github.com/o/r"}, "corr"); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid url error = %v, want ErrInvalid", err)
	}
	if _, err := service.CreateRepository(ctx, actor, CreateRepositoryRequest{AgentID: actor.UserID, Name: "repo", URL: "https://github.com/o/r", DefaultBranch: "bad..branch"}, "corr"); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid branch error = %v, want ErrInvalid", err)
	}
	if err := service.RevokeCredential(ctx, actor, "bad", "corr"); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid credential id error = %v, want ErrInvalid", err)
	}
	if err := service.DisableRepository(ctx, actor, "bad", "corr"); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid repository id error = %v, want ErrInvalid", err)
	}
	if _, err := service.SetAllowlist(ctx, actor, "bad", UpdateAllowlistRequest{Hosts: []string{"example.com"}}, "corr"); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid allowlist agent error = %v, want ErrInvalid", err)
	}
	hosts := make([]string, maxAllowlistHosts+1)
	for index := range hosts {
		hosts[index] = "host" + strings.Repeat("a", index+1) + ".example.com"
	}
	if _, err := service.SetAllowlist(ctx, actor, actor.UserID, UpdateAllowlistRequest{Hosts: hosts}, "corr"); !errors.Is(err, ErrInvalid) {
		t.Errorf("oversized allowlist error = %v, want ErrInvalid", err)
	}
}
