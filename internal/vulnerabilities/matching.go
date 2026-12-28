// Package vulnerabilities evaluates advisory data without executing project code.
package vulnerabilities

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/herayafpm/heemalscan/internal/advisories"
	"github.com/herayafpm/heemalscan/internal/inventory"
	"github.com/herayafpm/heemalscan/internal/versioncmp"
)

const (
	affected    = "affected"
	unknown     = "unknown"
	notAffected = "not_affected"
)

type decision struct {
	status string
	reason string
}

var vendorBuild = regexp.MustCompile(`(?i)(?:ubuntu|debian|(?:\+|~)deb[0-9]|\.el[0-9]|\.fc[0-9])`)

func assess(ecosystem, version string, rule advisories.Affected) decision {
	if rule.Package.Ecosystem != ecosystem || strings.Contains(rule.Package.PURL, "?") {
		return decision{unknown, "repository_unverified"}
	}
	if ecosystem != inventory.Ubuntu2604 && (vendorBuild.MatchString(version) || (ecosystem == "PyPI" && strings.Contains(version, "+"))) {
		return decision{unknown, "vendor_evidence_required"}
	}
	compare := comparator(ecosystem)
	if compare == nil {
		return decision{unknown, "unsupported_ecosystem"}
	}
	if _, ok := compare(version, version); !ok {
		return decision{unknown, "unsupported_version"}
	}
	result := decision{notAffected, "outside_advisory"}
	if len(rule.Versions) == 0 && len(rule.Ranges) == 0 {
		return decision{unknown, "insufficient_advisory"}
	}
	for _, listed := range rule.Versions {
		order, ok := compare(version, listed)
		if !ok {
			result = decision{unknown, "unsupported_version"}
		} else if order == 0 {
			return decision{affected, "explicit_version"}
		}
	}
	for _, span := range rule.Ranges {
		rangeCompare := rangeComparator(span.Type, compare)
		if rangeCompare == nil {
			result = decision{unknown, "unsupported_range"}
			continue
		}
		match, valid := evaluateRange(version, span, rangeCompare)
		if !valid {
			result = decision{unknown, "unsupported_range"}
		} else if match {
			return decision{affected, "matched_range"}
		}
	}
	return result
}

func rangeComparator(kind string, ecosystemCompare compareVersion) compareVersion {
	switch kind {
	case "SEMVER":
		return versioncmp.Semver
	case "ECOSYSTEM":
		return ecosystemCompare
	default:
		return nil
	}
}

type boundary struct{ kind, version string }

func evaluateRange(version string, span advisories.Range, compare compareVersion) (bool, bool) {
	if _, ok := compare(version, version); !ok {
		return false, false
	}
	var bounds []boundary
	limited, inside, hasFixed, hasLast := false, false, false, false
	for _, event := range span.Events {
		if len(event) != 1 {
			return false, false
		}
		for kind, value := range event {
			switch kind {
			case "limit":
				limited = true
				if value == "*" {
					inside = true
					continue
				}
				order, ok := compare(version, value)
				if !ok {
					return false, false
				}
				inside = inside || order < 0
			case "introduced", "fixed", "last_affected":
				if kind != "introduced" || value != "0" {
					if _, ok := compare(version, value); !ok {
						return false, false
					}
				}
				hasFixed = hasFixed || kind == "fixed"
				hasLast = hasLast || kind == "last_affected"
				bounds = append(bounds, boundary{kind, value})
			default:
				return false, false
			}
		}
	}
	if len(bounds) == 0 || (hasFixed && hasLast) {
		return false, false
	}
	order := func(a, b boundary) int {
		zero := func(x boundary) bool { return x.kind == "introduced" && x.version == "0" }
		switch {
		case zero(a) && zero(b):
			return 0
		case zero(a):
			return -1
		case zero(b):
			return 1
		default:
			d, _ := compare(a.version, b.version)
			return d
		}
	}
	edgeOrder := map[string]int{"fixed": 0, "introduced": 1, "last_affected": 2}
	slices.SortFunc(bounds, func(a, b boundary) int {
		if result := order(a, b); result != 0 {
			return result
		}
		return cmp.Compare(edgeOrder[a.kind], edgeOrder[b.kind])
	})
	active, match := false, false
	for i, edge := range bounds {
		if i > 0 && bounds[i-1].kind == edge.kind && order(bounds[i-1], edge) == 0 {
			return false, false
		}
		if (edge.kind == "introduced") == active {
			return false, false
		}
		active = edge.kind == "introduced"
		passed := 1
		if edge.kind != "introduced" || edge.version != "0" {
			passed, _ = compare(version, edge.version)
		}
		if passed > 0 || (passed == 0 && edge.kind != "last_affected") {
			match = active
		}
	}
	return match && (!limited || inside), true
}

func decisionRank(status string) int {
	switch status {
	case affected:
		return 2
	case unknown:
		return 1
	default:
		return 0
	}
}
