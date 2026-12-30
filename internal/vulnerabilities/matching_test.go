package vulnerabilities

import (
	"strings"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/advisories"
)

func TestAdvisoryApplicability(t *testing.T) {
	tests := []struct {
		name, ecosystem, version, rangeType, events, status, reason string
	}{
		{"before introduction", "Packagist", "1.1.9", "ECOSYSTEM", "introduced=1.2 fixed=2.0", notAffected, "outside_advisory"},
		{"inclusive introduction", "Packagist", "v1.2", "ECOSYSTEM", "fixed=2.0 introduced=1.2.0.0", affected, "matched_range"},
		{"exclusive fix", "Packagist", "2.0.0", "ECOSYSTEM", "introduced=1.2 fixed=2.0", notAffected, "outside_advisory"},
		{"inclusive last affected", "PyPI", "1.2.0", "ECOSYSTEM", "introduced=0 last_affected=1.2", affected, "matched_range"},
		{"single affected range endpoint", "PyPI", "1.2.0", "ECOSYSTEM", "introduced=1.2 last_affected=1.2", affected, "matched_range"},
		{"adjacent intervals", "PyPI", "2.0", "ECOSYSTEM", "introduced=1 introduced=2 fixed=2 fixed=3", affected, "matched_range"},
		{"gap between ranges", "Packagist", "2.5", "ECOSYSTEM", "introduced=0 fixed=2.0 introduced=3.0 fixed=4.0", notAffected, "outside_advisory"},
		{"affected after gap", "Packagist", "3.1", "ECOSYSTEM", "introduced=0 fixed=2.0 introduced=3.0 fixed=4.0", affected, "matched_range"},
		{"multiple limits", "PyPI", "2", "ECOSYSTEM", "introduced=0 limit=1.0 limit=3", affected, "matched_range"},
		{"limit excluded", "PyPI", "3.0", "ECOSYSTEM", "introduced=0 limit=3", notAffected, "outside_advisory"},
		{"unbounded limit", "PyPI", "3.0", "ECOSYSTEM", "introduced=0 limit=*", affected, "matched_range"},
		{"PEP 440 alpha before fix", "PyPI", "2.0a1", "ECOSYSTEM", "introduced=1.0 fixed=2.0", affected, "matched_range"},
		{"PEP 440 dev before rc", "PyPI", "2.0rc1.dev2", "ECOSYSTEM", "introduced=2.0.dev1 fixed=2.0rc1", affected, "matched_range"},
		{"PEP 440 epoch and post", "PyPI", "1!2.0-r1", "ECOSYSTEM", "introduced=1!2.0.post1 fixed=1!2.1", affected, "matched_range"},
		{"Composer prerelease order", "Packagist", "2.0.0-RC2", "ECOSYSTEM", "introduced=2.0-beta fixed=2.0", affected, "matched_range"},
		{"Composer normalized prerelease", "Packagist", "2.0.0_RC-2", "ECOSYSTEM", "introduced=2.0-rc2 last_affected=2.0-rc2", affected, "matched_range"},
		{"Composer dev branch", "Packagist", "dev-main", "ECOSYSTEM", "introduced=0 fixed=2.0", unknown, "unsupported_version"},
		{"SemVer numeric prerelease", "Packagist", "2.0.0-rc.2+build", "SEMVER", "introduced=2.0.0-rc.1 fixed=2.0.0-rc.10", affected, "matched_range"},
		{"Go semantic version", "Go", "v1.4.0", "ECOSYSTEM", "introduced=0 fixed=1.4.1", affected, "matched_range"},
		{"Go fixed version excluded", "Go", "v1.4.1", "ECOSYSTEM", "introduced=0 fixed=1.4.1", notAffected, "outside_advisory"},
		{"NuGet four-part affected", "NuGet", "1.2.3.4", "ECOSYSTEM", "introduced=0 fixed=1.2.3.5", affected, "matched_range"},
		{"NuGet prerelease before fix", "NuGet", "2.0.0-beta.1", "ECOSYSTEM", "introduced=0 fixed=2.0.0", affected, "matched_range"},
		{"crates.io semver fixed", "crates.io", "1.4.1", "ECOSYSTEM", "introduced=0 fixed=1.4.1", notAffected, "outside_advisory"},
		{"Maven release candidate before fix", "Maven", "2.0-rc1", "ECOSYSTEM", "introduced=0 fixed=2.0", affected, "matched_range"},
		{"RubyGems prerelease before fix", "RubyGems", "2.0.0.rc1", "ECOSYSTEM", "introduced=0 fixed=2.0.0", affected, "matched_range"},
		{"RubyGems fixed excluded", "RubyGems", "2.0.0", "ECOSYSTEM", "introduced=0 fixed=2.0.0", notAffected, "outside_advisory"},
		{"RubyGems pre release before fix", "RubyGems", "2.0.0.pre", "ECOSYSTEM", "introduced=0 fixed=2.0.0", affected, "matched_range"},
		{"RubyGems rc10 after rc2", "RubyGems", "2.0.0.rc10", "ECOSYSTEM", "introduced=2.0.0.rc2 fixed=2.0.0", affected, "matched_range"},
		{"SwiftURL semver fixed", "SwiftURL", "2.65.0", "SEMVER", "introduced=0 fixed=2.65.1", affected, "matched_range"},
		{"Pub semver prerelease", "Pub", "1.2.2-beta.1", "ECOSYSTEM", "introduced=1.0.0 fixed=1.2.2", affected, "matched_range"},
		{"Hex semver fixed excluded", "Hex", "2.0.0", "SEMVER", "introduced=1.0.0 fixed=2.0.0", notAffected, "outside_advisory"},
		{"unsupported Git range", "PyPI", "1.2", "GIT", "introduced=0", unknown, "unsupported_range"},
		{"invalid ranges", "PyPI", "1.2", "ECOSYSTEM", "introduced=2 fixed=1.0", unknown, "unsupported_range"},
		{"duplicate endpoints", "PyPI", "1.2", "ECOSYSTEM", "introduced=1 fixed=1.0", unknown, "unsupported_range"},
		{"unsupported ecosystem", "Swift", "1.0.0", "ECOSYSTEM", "introduced=0", unknown, "unsupported_ecosystem"},
		{"Ubuntu backport unproven", "Packagist", "1.2.0-1ubuntu1", "ECOSYSTEM", "introduced=0 fixed=2.0", unknown, "vendor_evidence_required"},
		{"local build unproven", "PyPI", "3.0+site.1", "ECOSYSTEM", "introduced=0 fixed=2.0", unknown, "vendor_evidence_required"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			span := advisories.Range{Type: tt.rangeType}
			for _, event := range strings.Fields(tt.events) {
				key, value, _ := strings.Cut(event, "=")
				span.Events = append(span.Events, map[string]string{key: value})
			}
			var rule advisories.Affected
			rule.Package.Ecosystem = tt.ecosystem
			rule.Ranges = []advisories.Range{span}
			if got := assess(tt.ecosystem, tt.version, rule); got != (decision{tt.status, tt.reason}) {
				t.Fatalf("assess = %+v, want %s (%s)", got, tt.status, tt.reason)
			}
		})
	}
}

func TestExplicitVersionAndRepositoryQualifier(t *testing.T) {
	var rule advisories.Affected
	rule.Package.Ecosystem = "PyPI"
	rule.Versions = []string{"1.2", "4.0"}
	if got := assess("PyPI", "1.2.0", rule); got != (decision{affected, "explicit_version"}) {
		t.Fatalf("explicit version = %+v", got)
	}
	rule.Package.PURL = "pkg:pypi/fixture?repository_url=https%3A%2F%2Fexample.invalid"
	if got := assess("PyPI", "1.2.0", rule); got != (decision{unknown, "repository_unverified"}) {
		t.Fatalf("qualified package = %+v", got)
	}
}

func TestRuntimeSupportAndSeverity(t *testing.T) {
	runtime := Runtime{Ecosystem: "php", Version: "8.2.0-1ubuntu1"}
	end := time.Date(2026, time.December, 31, 0, 0, 0, 0, time.UTC)
	if got := markRuntime(runtime, end); got.Status != "supported" {
		t.Fatalf("last security support day = %+v", got)
	}
	if got := markRuntime(runtime, end.AddDate(0, 0, 1)); got.Status != "end_of_life" {
		t.Fatalf("after security support = %+v", got)
	}
	if got := markRuntime(Runtime{Ecosystem: "python", Version: "3.11.9"}, time.Date(2027, time.October, 20, 0, 0, 0, 0, time.UTC)); got.Status != "unknown" || got.End != "2027-10" {
		t.Fatalf("provisional end month = %+v", got)
	}
	items := []advisories.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}
	if score := greatestScore(items, nil); score == nil || *score != 9.8 || severity(score) != "critical" {
		t.Fatalf("CVSS 3.1 score = %v", score)
	}
	if score := greatestScore(items, []advisories.Severity{{Type: "CVSS_V4", Score: "CVSS:4.0/AV:N"}}); score != nil {
		t.Fatalf("unsupported CVSS score = %v", *score)
	}
}
