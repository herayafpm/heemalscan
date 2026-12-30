package gitrepos

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestWebhookTargetRef(t *testing.T) {
	cases := []struct {
		name    string
		event   string
		body    string
		ref     string
		ignored bool
		ok      bool
	}{
		{"github push", "push", `{"ref":"refs/heads/main","after":"abc"}`, "main", false, true},
		{"generic branch", "", `{"ref":"feature/x"}`, "feature/x", false, true},
		{"github tag", "push", `{"ref":"refs/tags/v1.0.0"}`, "", true, true},
		{"github pr open", "pull_request", `{"action":"opened","pull_request":{"head":{"ref":"feature/pr"}}}`, "feature/pr", false, true},
		{"github pr sync", "pull_request", `{"action":"synchronize","pull_request":{"head":{"ref":"main"}}}`, "main", false, true},
		{"github pr close", "pull_request", `{"action":"closed","pull_request":{"head":{"ref":"main"}}}`, "", true, true},
		{"gitlab push", "Push Hook", `{"object_kind":"push","ref":"refs/heads/release","after":"abc"}`, "release", false, true},
		{"gitlab mr open", "Merge Request Hook", `{"object_kind":"merge_request","object_attributes":{"source_branch":"feature/mr","action":"open"}}`, "feature/mr", false, true},
		{"gitlab mr update", "Merge Request Hook", `{"object_kind":"merge_request","object_attributes":{"source_branch":"feature/mr","action":"update"}}`, "feature/mr", false, true},
		{"gitlab mr merge", "Merge Request Hook", `{"object_kind":"merge_request","object_attributes":{"source_branch":"feature/mr","action":"merge"}}`, "", true, true},
		{"bitbucket push", "repo:push", `{"push":{"changes":[{"new":{"name":"topic","type":"branch"}}]}}`, "topic", false, true},
		{"bitbucket tag push", "repo:push", `{"push":{"changes":[{"new":{"name":"v1","type":"tag"}}]}}`, "", true, true},
		{"bitbucket pr created", "pullrequest:created", `{"pullrequest":{"source":{"branch":{"name":"feature/bb"}}}}`, "feature/bb", false, true},
		{"bitbucket pr updated", "pullrequest:updated", `{"pullrequest":{"source":{"branch":{"name":"feature/bb"}}}}`, "feature/bb", false, true},
		{"bitbucket pr declined", "pullrequest:fulfilled", `{"pullrequest":{"source":{"branch":{"name":"feature/bb"}}}}`, "", true, true},
		{"invalid branch", "push", `{"ref":"refs/heads/../escape"}`, "", false, false},
		{"empty", "push", `{}`, "", false, false},
		{"malformed", "push", `{`, "", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ref, ignored, ok := webhookTargetRef([]byte(tc.body), tc.event)
			if ref != tc.ref || ignored != tc.ignored || ok != tc.ok {
				t.Fatalf("webhookTargetRef() = %q, %v, %v; want %q, %v, %v", ref, ignored, ok, tc.ref, tc.ignored, tc.ok)
			}
		})
	}
}

func TestWebhookTargetMetadata(t *testing.T) {
	head := strings.Repeat("1", 40)
	base := strings.Repeat("2", 40)
	githubBody := `{"action":"opened","number":7,"pull_request":{"head":{"ref":"feature/pr","sha":"` + head + `"},"base":{"ref":"main","sha":"` + base + `"}}}`
	target, ignored, ok := parseWebhookTarget([]byte(githubBody), "pull_request")
	if ignored || !ok || target.Ref != "feature/pr" || target.BaseRef != "main" ||
		target.BaseSHA != base || target.HeadSHA != head || target.PullRequestNumber != 7 {
		t.Fatalf("GitHub PR target = %+v ignored=%v ok=%v", target, ignored, ok)
	}
	gitlabBody := `{"object_kind":"merge_request","object_attributes":{"iid":9,"action":"open",` +
		`"source_branch":"feature/gl","target_branch":"main","last_commit":{"id":"` + head + `"},` +
		`"diff_refs":{"base_sha":"` + base + `","head_sha":"` + head + `"}}}`
	target, ignored, ok = parseWebhookTarget([]byte(gitlabBody), "Merge Request Hook")
	if ignored || !ok || target.Ref != "feature/gl" || target.BaseRef != "main" ||
		target.BaseSHA != base || target.HeadSHA != head || target.PullRequestNumber != 9 {
		t.Fatalf("GitLab MR target = %+v ignored=%v ok=%v", target, ignored, ok)
	}
	bitbucketBody := `{"pullrequest":{"id":4,"source":{"branch":{"name":"feature/bb"},"commit":{"hash":"` + head + `"}},` +
		`"destination":{"branch":{"name":"main"}}}}`
	target, ignored, ok = parseWebhookTarget([]byte(bitbucketBody), "pullrequest:created")
	if ignored || !ok || target.Ref != "feature/bb" || target.BaseRef != "main" ||
		target.HeadSHA != head || target.PullRequestNumber != 4 {
		t.Fatalf("Bitbucket PR target = %+v ignored=%v ok=%v", target, ignored, ok)
	}
	if _, _, ok := parseWebhookTarget([]byte(`{"action":"opened","number":1,"pull_request":{"head":{"ref":"x","sha":"bad"},"base":{"ref":"main","sha":"`+base+`"}}}`), "pull_request"); ok {
		t.Fatal("invalid PR head SHA accepted")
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

func TestWebhookAuthorizedProviders(t *testing.T) {
	secret := "fixture-token"
	body := []byte(`{"ref":"main"}`)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	signature := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	for name, input := range map[string]WebhookRequest{
		"github":    {GitHubSignature: signature, Body: body},
		"bitbucket": {BitbucketSignature: signature, Body: body},
		"generic":   {Signature: signature, Body: body},
		"gitlab":    {GitLabToken: secret, Body: body},
	} {
		if !webhookAuthorized(secret, input) {
			t.Errorf("%s webhook rejected", name)
		}
	}
	for name, input := range map[string]WebhookRequest{
		"wrong signature": {GitHubSignature: signature + "0", Body: body},
		"wrong token":     {GitLabToken: "wrong", Body: body},
		"missing":         {Body: body},
	} {
		if webhookAuthorized(secret, input) {
			t.Errorf("%s webhook accepted", name)
		}
	}
}

func TestValidKnownHosts(t *testing.T) {
	if !validKnownHosts("") || !validKnownHosts("[git.example.com]:22 ssh-ed25519 AAAA\n") {
		t.Fatal("valid known_hosts rejected")
	}
	for _, value := range []string{"bad\x00value", "line\rwith\x01control", "bad\x7f", "line\n" + string(make([]byte, maxKnownHostsBytes))} {
		if validKnownHosts(value) {
			t.Errorf("invalid known_hosts accepted (%d bytes)", len(value))
		}
	}
}
