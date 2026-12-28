package contract

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/buildinfo"
)

func TestStatusContractJSON(t *testing.T) {
	if Available != "available" || NotConfigured != "not_configured" || NotImplemented != "not_implemented" {
		t.Fatalf("unexpected component states: %q %q %q", Available, NotConfigured, NotImplemented)
	}
	at := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	status := SystemStatus{
		Stage:      "foundation",
		Build:      buildinfo.Info{Version: "1.0.0", Commit: "abc", Go: "go1", OS: "linux", Arch: "amd64"},
		Protection: "not_active",
		Components: []Component{{ID: "database", Status: Available}},
		CheckedAt:  at,
	}
	encoded, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := json.Unmarshal(encoded, &object); err != nil {
		t.Fatal(err)
	}
	if object["stage"] != "foundation" || object["protection"] != "not_active" {
		t.Fatalf("unexpected status JSON: %s", encoded)
	}
	if object["checked_at"] != "2026-12-26T10:00:00Z" {
		t.Fatalf("checked_at = %v", object["checked_at"])
	}
	components, ok := object["components"].([]any)
	if !ok || len(components) != 1 {
		t.Fatalf("components = %#v", object["components"])
	}
	first := components[0].(map[string]any)
	if first["id"] != "database" || first["status"] != "available" {
		t.Fatalf("component = %#v", first)
	}
	build := object["build"].(map[string]any)
	if build["version"] != "1.0.0" || build["os"] != "linux" {
		t.Fatalf("build = %#v", build)
	}

	apiError := Error{Code: "invalid_request", Message: "pesan", CorrelationID: "corr", Retryable: true}
	encoded, err = json.Marshal(apiError)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(encoded, &object); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"code", "message", "correlation_id", "retryable"} {
		if _, ok := object[key]; !ok {
			t.Errorf("error JSON missing %q: %s", key, encoded)
		}
	}
}
