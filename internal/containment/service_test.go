package containment

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/auth"
)

const (
	testItemID   = "00000000-0000-4000-8000-000000000001"
	testTargetID = "00000000-0000-4000-8000-000000000002"
	testDigest   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testReplay   = "abcdefghijklmnop"
)

func TestContainmentValidators(t *testing.T) {
	reasonCases := []struct {
		value string
		want  bool
	}{
		{"ok", true},
		{"  ok  ", true},
		{"é", true},
		{"", false},
		{"   ", false},
		{strings.Repeat("a", 512), true},
		{strings.Repeat("a", 513), false},
		{"bad\nreason", false},
		{"bad\x00reason", false},
		{string([]byte{0xff, 0xfe}), false},
	}
	for _, tc := range reasonCases {
		if got := validReason(tc.value); got != tc.want {
			t.Errorf("validReason(%q) = %v, want %v", tc.value, got, tc.want)
		}
	}
	if !digest.MatchString(testDigest) {
		t.Fatal("digest pattern rejected valid SHA-256")
	}
	for _, value := range []string{strings.ToUpper(testDigest), testDigest[:63], testDigest + "0", strings.Repeat("z", 64)} {
		if digest.MatchString(value) {
			t.Errorf("digest pattern accepted %q", value)
		}
	}
	for _, value := range []string{testReplay, strings.Repeat("a", 128), "A.b_c-0123456789"} {
		if !replayKey.MatchString(value) {
			t.Errorf("replayKey rejected %q", value)
		}
	}
	for _, value := range []string{"", "short", strings.Repeat("a", 129), "invalid key with space", "invalid/key123456"} {
		if replayKey.MatchString(value) {
			t.Errorf("replayKey accepted %q", value)
		}
	}
	for _, value := range []string{"a", "a1_b", strings.Repeat("a", 64)} {
		if !reasonCode.MatchString(value) {
			t.Errorf("reasonCode rejected %q", value)
		}
	}
	for _, value := range []string{"", "A", "1abc", "a-b", strings.Repeat("a", 65)} {
		if reasonCode.MatchString(value) {
			t.Errorf("reasonCode accepted %q", value)
		}
	}
}

func TestRequestValidationBeforeDatabase(t *testing.T) {
	service := New(nil)
	ctx := context.Background()
	actor := auth.Principal{UserID: testTargetID, Role: auth.Admin}
	expiry := time.Now().Add(time.Hour)
	valid := ActionInput{Action: "restore", Reason: "  false positive  ", Version: 1}

	if _, err := service.Request(ctx, actor, "bad", testReplay, "corr", valid); !errors.Is(err, ErrInvalid) {
		t.Errorf("Request(bad item) error = %v, want ErrInvalid", err)
	}
	if _, err := service.Request(ctx, actor, testItemID, "short", "corr", valid); !errors.Is(err, ErrInvalid) {
		t.Errorf("Request(bad key) error = %v, want ErrInvalid", err)
	}
	invalidInputs := []ActionInput{
		{Action: "restore", Reason: "", Version: 1},
		{Action: "restore", Reason: "   ", Version: 1},
		{Action: "restore", Reason: "bad\nreason", Version: 1},
		{Action: "restore", Reason: "ok", Version: 0},
		{Action: "restore", Reason: "ok", Version: -1},
		{Action: "quarantine", Reason: "ok", Version: 1},
		{Action: "restore", Reason: "ok", Version: 1, Expires: &expiry},
		{Action: "delete", Reason: "ok", Version: 1, Expires: &expiry},
	}
	for _, input := range invalidInputs {
		if _, err := service.Request(ctx, actor, testItemID, testReplay, "corr", input); !errors.Is(err, ErrInvalid) {
			t.Errorf("Request(%#v) error = %v, want ErrInvalid", input, err)
		}
	}
	if _, err := service.Items(ctx, actor, "not-a-uuid"); !errors.Is(err, ErrInvalid) {
		t.Errorf("Items(bad cursor) error = %v, want ErrInvalid", err)
	}
}
