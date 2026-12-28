package agentclient

import (
	"testing"

	"github.com/herayafpm/heemalscan/internal/detect"
	"github.com/herayafpm/heemalscan/internal/filepipe"
)

func TestQuarantineRequiresExactTopLevelMalwareEvidence(t *testing.T) {
	base := detect.Finding{RuleID: "fixture", Category: "malware", Severity: "high", Confidence: "high", Action: "quarantine_candidate"}
	for _, test := range []struct {
		name, status string
		change       func(*detect.Finding)
		want         bool
	}{
		{"exact", "inspected", func(*detect.Finding) {}, true},
		{"partial", "partial", func(*detect.Finding) {}, false},
		{"review", "inspected", func(f *detect.Finding) { f.Action = "review" }, false},
		{"diagnostic", "inspected", func(f *detect.Finding) { f.Category = "diagnostic" }, false},
		{"weak", "inspected", func(f *detect.Finding) { f.Confidence = "medium" }, false},
		{"nested", "inspected", func(f *detect.Finding) { f.Evidence.Member = 1 }, false},
		{"line", "inspected", func(f *detect.Finding) { f.Evidence.Line = 1 }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			finding := base
			test.change(&finding)
			result := filepipe.Result{Status: test.status, SHA256: "fixture", Analysis: &detect.Result{Findings: []detect.Finding{finding}}}
			if (quarantineRule(result) != "") != test.want {
				t.Fatal("unexpected action decision")
			}
		})
	}
}
