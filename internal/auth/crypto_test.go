package auth

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTokenAndDigest(t *testing.T) {
	value := token()
	if !validToken(value) || len(value) != 43 {
		t.Fatalf("token() = %q, validToken = %v", value, validToken(value))
	}
	if other := token(); other == value {
		t.Fatal("token() returned duplicate values")
	}
	if validToken("") || validToken(value[:42]) || validToken(value+"=") || validToken(value[:42]+"!") {
		t.Fatal("validToken accepted an invalid token")
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != 32 {
		t.Fatalf("token decoded to %d bytes, %v", len(decoded), err)
	}
	sum := sha256.Sum256([]byte("abc"))
	if got := digest("abc"); !bytes.Equal(got, sum[:]) {
		t.Fatalf("digest() = %x, want %x", got, sum)
	}
}

func TestPasswordHashAndMatch(t *testing.T) {
	stored := passwordHash("correct horse battery staple")
	if !strings.HasPrefix(stored, passwordPrefix) {
		t.Fatalf("passwordHash() = %q missing prefix", stored)
	}
	if !passwordMatches("correct horse battery staple", stored) {
		t.Fatal("passwordMatches() rejected correct password")
	}
	if passwordMatches("wrong password", stored) {
		t.Fatal("passwordMatches() accepted wrong password")
	}
	parts := strings.Split(strings.TrimPrefix(stored, passwordPrefix), "$")
	if len(parts) != 2 {
		t.Fatalf("unexpected stored format: %q", stored)
	}
	malformed := []string{
		"",
		"$argon2id$v=19$m=65536,t=3,p=2$",
		"$argon2id$v=19$m=65536,t=3,p=2$onlysalt",
		"$argon2id$v=19$m=65536,t=3,p=2$!!!$" + parts[1],
		"$argon2id$v=19$m=65536,t=3,p=2$" + parts[0] + "$!!!",
		"$argon2id$v=19$m=65536,t=3,p=2$" + base64.RawStdEncoding.EncodeToString([]byte("short")) + "$" + parts[1],
		"$argon2id$v=19$m=65536,t=3,p=2$" + parts[0] + "$" + base64.RawStdEncoding.EncodeToString([]byte("short")),
		"$2a$10$" + parts[0] + "$" + parts[1],
	}
	for _, value := range malformed {
		if passwordMatches("correct horse battery staple", value) {
			t.Errorf("passwordMatches accepted malformed hash %q", value)
		}
	}
}

func TestTOTP(t *testing.T) {
	// RFC 6238 SHA-1 test secret at T=59 seconds (counter 1), truncated to six digits.
	seed := []byte("12345678901234567890")
	if code := totpCode(seed, 1); code != "287082" {
		t.Fatalf("totpCode(counter=1) = %q, want 287082", code)
	}
	now := time.Unix(59, 0)
	current := totpCode(seed, 1)
	if counter, ok := verifyTOTP(seed, current, now, -1); !ok || counter != 1 {
		t.Fatalf("verifyTOTP(current) = %d, %v", counter, ok)
	}
	if counter, ok := verifyTOTP(seed, totpCode(seed, 0), now, -1); !ok || counter != 0 {
		t.Fatalf("verifyTOTP(previous) = %d, %v", counter, ok)
	}
	if counter, ok := verifyTOTP(seed, totpCode(seed, 2), now, -1); !ok || counter != 2 {
		t.Fatalf("verifyTOTP(next) = %d, %v", counter, ok)
	}
	if _, ok := verifyTOTP(seed, current, now, 1); ok {
		t.Fatal("verifyTOTP accepted replayed counter")
	}
	if _, ok := verifyTOTP(seed, totpCode(seed, 0), now, 1); ok {
		t.Fatal("verifyTOTP accepted older counter after replay marker")
	}
	if _, ok := verifyTOTP(seed, totpCode(seed, 1), time.Unix(150, 0), -1); ok {
		t.Fatal("verifyTOTP accepted counter outside window")
	}
	for _, code := range []string{"", "28708", "2870820", "abcdef"} {
		if _, ok := verifyTOTP(seed, code, now, -1); ok {
			t.Errorf("verifyTOTP accepted invalid code %q", code)
		}
	}
}

func TestLoginPasswordAndPermissions(t *testing.T) {
	loginCases := []struct {
		input string
		want  string
		valid bool
	}{
		{"  Admin.User@Example.COM ", "admin.user@example.com", true},
		{"abc", "abc", true},
		{strings.Repeat("a", 64), strings.Repeat("a", 64), true},
		{"ab", "ab", false},
		{strings.Repeat("a", 65), strings.Repeat("a", 65), false},
		{"bad login", "bad login", false},
		{"user/name", "user/name", false},
		{"", "", false},
	}
	for _, tc := range loginCases {
		got, valid := cleanLogin(tc.input)
		if got != tc.want || valid != tc.valid {
			t.Errorf("cleanLogin(%q) = %q, %v; want %q, %v", tc.input, got, valid, tc.want, tc.valid)
		}
	}
	passwordCases := []struct {
		value string
		valid bool
	}{
		{"short", false},
		{"12345678901", false},
		{"123456789012", true},
		{strings.Repeat("é", 12), true},
		{string(bytes.Repeat([]byte{'a'}, 1024)), true},
		{string(bytes.Repeat([]byte{'a'}, 1025)), false},
		{string([]byte{0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7, 0xf6, 0xf5, 0xf4}), false},
	}
	for _, tc := range passwordCases {
		if got := acceptablePassword(tc.value); got != tc.valid {
			t.Errorf("acceptablePassword(len=%d) = %v, want %v", len(tc.value), got, tc.valid)
		}
	}
	capabilities := []Capability{Read, Scan, Triage, Restore, Whitelist, DeleteQuarantine, DownloadQuarantine}
	for _, capability := range capabilities {
		if !permits(Admin, capability) {
			t.Errorf("admin denied %s", capability)
		}
		want := capability == Read
		if got := permits(Viewer, capability); got != want {
			t.Errorf("viewer %s = %v, want %v", capability, got, want)
		}
		if !permits(Operator, capability) {
			t.Errorf("operator denied %s", capability)
		}
	}
	if permits(Viewer, Capability("unknown")) || permits(Admin, Capability("unknown")) || permits(Role("unknown"), Read) {
		t.Fatal("permits accepted an unknown role or capability")
	}
}

func TestServiceSealCSRFAndValidation(t *testing.T) {
	if _, err := New(nil, make([]byte, 31)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("New(short key) error = %v, want ErrInvalid", err)
	}
	service, err := New(nil, bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	seed := []byte("totp-seed")
	sealed := service.seal(seed, "scope-a")
	again := service.seal(seed, "scope-a")
	if bytes.Equal(sealed, again) {
		t.Fatal("seal reused nonce")
	}
	opened, err := service.open(sealed, "scope-a")
	if err != nil || !bytes.Equal(opened, seed) {
		t.Fatalf("open() = %q, %v", opened, err)
	}
	if _, err := service.open(sealed, "scope-b"); err == nil {
		t.Fatal("open accepted wrong scope")
	}
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := service.open(tampered, "scope-a"); err == nil {
		t.Fatal("open accepted tampered ciphertext")
	}
	if _, err := service.open(sealed[:5], "scope-a"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("open(short) error = %v, want ErrUnauthorized", err)
	}
	csrfToken := service.csrf("session-one")
	if len(csrfToken) != 43 || !validToken(csrfToken) {
		t.Fatalf("csrf() = %q", csrfToken)
	}
	if service.csrf("session-one") != csrfToken || service.csrf("session-two") == csrfToken {
		t.Fatal("csrf token derivation is not stable and session-bound")
	}
	session := Session{CSRFToken: csrfToken}
	if !service.CheckCSRF(session, csrfToken) || service.CheckCSRF(session, "other") || service.CheckCSRF(session, "") {
		t.Fatal("CheckCSRF mismatch")
	}
}
