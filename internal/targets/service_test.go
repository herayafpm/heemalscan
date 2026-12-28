package targets

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
)

const (
	testAgentID  = "00000000-0000-4000-8000-000000000001"
	testTargetID = "00000000-0000-4000-8000-000000000002"
	testKey      = "abcdefghijklmnop"
)

func TestValidTargetReason(t *testing.T) {
	if !validReason(agentlink.TargetValidation{Accepted: true}) {
		t.Fatal("validReason rejected accepted validation without reason")
	}
	if validReason(agentlink.TargetValidation{Accepted: true, Reason: "path_unavailable"}) {
		t.Fatal("validReason accepted accepted validation with reason")
	}
	for _, reason := range []string{"path_unavailable", "access_denied", "sandbox_unavailable", "disk_limit", "worker_limit"} {
		if !validReason(agentlink.TargetValidation{Reason: reason}) {
			t.Errorf("validReason rejected %q", reason)
		}
	}
	for _, reason := range []string{"", "unknown", "PATH_UNAVAILABLE", "target_not_approved"} {
		if validReason(agentlink.TargetValidation{Reason: reason}) {
			t.Errorf("validReason accepted %q", reason)
		}
	}
}

func TestCreateValidationBeforeDatabase(t *testing.T) {
	service := New(nil, nil)
	ctx := context.Background()
	actor := auth.Principal{UserID: testAgentID, Role: auth.Admin}
	valid := CreateRequest{AgentID: testAgentID, Name: "Data", Kind: "directory", Root: "/srv/data"}
	cases := []struct {
		name    string
		request CreateRequest
		key     string
	}{
		{"invalid agent", CreateRequest{AgentID: "bad", Name: "Data", Kind: "directory", Root: "/srv/data"}, testKey},
		{"empty name", CreateRequest{AgentID: testAgentID, Name: "", Kind: "directory", Root: "/srv/data"}, testKey},
		{"blank name", CreateRequest{AgentID: testAgentID, Name: "   ", Kind: "directory", Root: "/srv/data"}, testKey},
		{"long name", CreateRequest{AgentID: testAgentID, Name: strings.Repeat("a", 129), Kind: "directory", Root: "/srv/data"}, testKey},
		{"control name", CreateRequest{AgentID: testAgentID, Name: "bad\nname", Kind: "directory", Root: "/srv/data"}, testKey},
		{"relative root", CreateRequest{AgentID: testAgentID, Name: "Data", Kind: "directory", Root: "srv/data"}, testKey},
		{"root slash", CreateRequest{AgentID: testAgentID, Name: "Data", Kind: "directory", Root: "/"}, testKey},
		{"proc root", CreateRequest{AgentID: testAgentID, Name: "Data", Kind: "directory", Root: "/proc/self"}, testKey},
		{"bad kind", CreateRequest{AgentID: testAgentID, Name: "Data", Kind: "file", Root: "/srv/data"}, testKey},
		{"bad key", valid, "short"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := service.Create(ctx, actor, tc.request, tc.key, "corr"); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Create() error = %v, want ErrInvalid", err)
			}
		})
	}
	if _, err := service.Assigned(ctx, testAgentID, "bad"); !errors.Is(err, ErrInvalid) {
		t.Errorf("Assigned(bad id) error = %v, want ErrInvalid", err)
	}
	if err := service.Validate(ctx, testAgentID, "bad", agentlink.TargetValidation{Version: 1, Accepted: true}, "corr"); !errors.Is(err, ErrInvalid) {
		t.Errorf("Validate(bad id) error = %v, want ErrInvalid", err)
	}
	if err := service.Validate(ctx, testAgentID, testTargetID, agentlink.TargetValidation{Version: 0, Accepted: true}, "corr"); !errors.Is(err, ErrInvalid) {
		t.Errorf("Validate(bad version) error = %v, want ErrInvalid", err)
	}
	if err := service.Validate(ctx, testAgentID, testTargetID, agentlink.TargetValidation{Version: 1, Reason: "unknown"}, "corr"); !errors.Is(err, ErrInvalid) {
		t.Errorf("Validate(bad reason) error = %v, want ErrInvalid", err)
	}
	if err := service.Disable(ctx, actor, "bad", "corr"); !errors.Is(err, ErrInvalid) {
		t.Errorf("Disable(bad id) error = %v, want ErrInvalid", err)
	}
}
