package vulnerabilities

import (
	"regexp"
	"slices"

	"github.com/herayafpm/heemalscan/internal/advisories"
	"github.com/herayafpm/heemalscan/internal/inventory"
	"github.com/herayafpm/heemalscan/internal/versioncmp"
)

var stableRelease = regexp.MustCompile(`(?i)^v?(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*$`)

// The candidate must be an explicit fix and clear every rule in the advisory group.
func suggestedFix(key packageKey, rules []candidate, matches []match, budget *int) string {
	compare := comparator(key.ecosystem)
	if compare == nil {
		return ""
	}
	fixes := map[string]bool{}
	for _, rule := range rules {
		for _, span := range rule.rule.Ranges {
			if span.Type != "ECOSYSTEM" && span.Type != "SEMVER" {
				continue
			}
			for _, event := range span.Events {
				if v := event["fixed"]; stableRelease.MatchString(v) || (key.ecosystem == inventory.Ubuntu2604 && versioncmp.DebianValid(v)) {
					fixes[v] = true
				}
			}
		}
	}
	if len(fixes) == 0 || len(fixes) > 64 {
		return ""
	}
	var ordered []string
	for version := range fixes {
		if _, ok := compare(version, version); ok {
			ordered = append(ordered, version)
		}
	}
	slices.Sort(ordered)
	slices.SortStableFunc(ordered, func(a, b string) int { order, _ := compare(a, b); return order })
candidateVersion:
	for _, version := range ordered {
		for _, item := range matches {
			order, ok := compare(version, item.evidence.Version)
			if item.evidence.Status != affected || !ok || order <= 0 {
				continue candidateVersion
			}
		}
		for _, rule := range rules {
			if *budget == 0 {
				return ""
			}
			*budget--
			if assess(key.ecosystem, version, rule.rule).status != notAffected {
				continue candidateVersion
			}
		}
		return version
	}
	return ""
}

func atOrAfterFix(eco, version string, rule advisories.Affected) bool {
	for _, span := range rule.Ranges {
		compare := rangeComparator(span.Type, comparator(eco))
		if compare == nil {
			continue
		}
		if _, valid := evaluateRange(version, span, compare); !valid {
			continue
		}
		for _, event := range span.Events {
			if fixed := event["fixed"]; fixed != "" {
				if order, ok := compare(version, fixed); ok && order >= 0 {
					return true
				}
			}
		}
	}
	return false
}
