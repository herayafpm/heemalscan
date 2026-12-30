package gitrepos

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestWebhookTargetRef(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		ref     string
		ignored bool
		ok      bool
	}{
		{"push", `{"ref":"refs/heads/main","after":"abc"}`, "main", false, true},
		{"branch", `{"ref":"feature/x"}`, "feature/x", false, true},
		{"tag", `{"ref":"refs/tags/v1.0.0"}`, "", true, true},
		{"pr open", `{"action":"opened","pull_request":{"head":{"ref":"feature/pr"}}}`, "feature/pr", false, true},
		{"pr sync", `{"action":"synchronize","pull_request":{"head":{"ref":"main"}}}`, "main", false, true},
		{"pr close", `{"action":"closed","pull_request":{"head":{"ref":"main"}}}`, "", true, true},
		{"invalid branch", `{"ref":"refs/heads/../escape"}`, "", false, false},
		{"empty", `{}`, "", false, false},
		{"malformed", `{`, "", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ref, ignored, ok := webhookTargetRef([]byte(tc.body))
			if ref != tc.ref || ignored != tc.ignored || ok != tc.ok {
				t.Fatalf("webhookTargetRef() = %q, %v, %v; want %q, %v, %v", ref, ignored, ok, tc.ref, tc.ignored, tc.ok)
			}
		})
	}
}

func TestVerifyWebhookSignature(t *testing.T) {
	secret := "fixture-secret"
	body := []byte(`{"ref":"main"}`)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	signature := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if !verifyWebhookSignature(secret, signature, body) {
		t.Fatal("valid signature rejected")
	}
	for _, bad := range []string{"", signature[:len(signature)-1], "md5=abc", "sha256=zz", signature + "0"} {
		if verifyWebhookSignature(secret, bad, body) {
			t.Errorf("invalid signature %q accepted", bad)
		}
	}
	if verifyWebhookSignature("other-secret", signature, body) {
		t.Fatal("signature accepted with wrong secret")
	}
}
