package vulnerabilities

import (
	"testing"

	"github.com/herayafpm/heemalscan/internal/advisories"
	"github.com/herayafpm/heemalscan/internal/agentlink"
)

func TestGuideAndVerificationRequireExplicitFix(t *testing.T) {
	key := packageKey{"PyPI", "fixture"}
	rule := candidate{external: "TEST-1"}
	rule.rule.Package.Ecosystem = key.ecosystem
	rule.rule.Ranges = []advisories.Range{{Type: "ECOSYSTEM", Events: []map[string]string{
		{"introduced": "1.0"}, {"fixed": "1.2"}, {"introduced": "1.5"}, {"fixed": "2.0"},
	}}}
	evidence := []match{{evidence: Evidence{Version: "1.8", Status: affected}}}
	budget := 100
	if got := suggestedFix(key, []candidate{rule}, evidence, &budget); got != "2.0" {
		t.Fatalf("explicit fix = %q", got)
	}
	lastAffected := candidate{external: "TEST-2"}
	lastAffected.rule.Package.Ecosystem = key.ecosystem
	lastAffected.rule.Ranges = []advisories.Range{{Type: "ECOSYSTEM", Events: []map[string]string{
		{"introduced": "0"}, {"last_affected": "1.9"},
	}}}
	if got := suggestedFix(key, []candidate{lastAffected}, evidence, &budget); got != "" {
		t.Fatalf("last_affected supplied a guessed fix %q", got)
	}
	var unrelated candidate
	unrelated.external = "TEST-3"
	unrelated.rule.Package.Ecosystem = key.ecosystem
	unrelated.rule.Versions = []string{"2.0"}
	eval := evaluation{
		rules: map[packageKey][]candidate{key: {rule, lastAffected, unrelated}},
		fresh: map[string]bool{"PyPI": true},
	}
	for _, test := range []struct {
		version, id string
		want        bool
	}{
		{"2.0", "TEST-1", true},
		{"1.3", "TEST-1", false},
		{"2.0", "TEST-2", false},
		{"2.0", "WITHDRAWN", false},
	} {
		eval.packages = map[packageKey][]numberedComponent{key: {
			{Component: agentlink.Component{Source: "installed", Version: test.version}},
		}}
		if got := verifiedPackage(eval, key, []string{test.id}, []string{"1.8"}, &budget); got != test.want {
			t.Errorf("%s at %s: verified %v, wanted %v", test.id, test.version, got, test.want)
		}
	}
}
