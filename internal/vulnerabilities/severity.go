package vulnerabilities

import (
	"math"
	"slices"
	"strings"

	"github.com/herayafpm/heemalscan/internal/advisories"
)

func severityOrder(value string) int {
	return slices.Index([]string{"info", "low", "medium", "high", "critical"}, value)
}

func ubuntuPriority(values []advisories.Severity) string {
	priority := ""
	for _, value := range values {
		if value.Type == "Ubuntu" && severityOrder(value.Score) > severityOrder(priority) {
			priority = value.Score
		}
	}
	return priority
}

func cvssBase(vector string) (float64, bool) {
	parts := strings.Split(vector, "/")
	if parts[0] != "CVSS:3.1" && parts[0] != "CVSS:3.0" {
		return 0, false
	}
	metrics := map[string]string{}
	for _, part := range parts[1:] {
		key, value, ok := strings.Cut(part, ":")
		if !ok || metrics[key] != "" || value == "" {
			return 0, false
		}
		metrics[key] = value
	}
	av := map[string]float64{"N": .85, "A": .62, "L": .55, "P": .2}[metrics["AV"]]
	ac := map[string]float64{"L": .77, "H": .44}[metrics["AC"]]
	ui := map[string]float64{"N": .85, "R": .62}[metrics["UI"]]
	pr := map[string]float64{"N": .85, "L": .62, "H": .27}[metrics["PR"]]
	scope := metrics["S"]
	if scope == "C" {
		pr = map[string]float64{"N": .85, "L": .68, "H": .50}[metrics["PR"]]
	}
	if av == 0 || ac == 0 || ui == 0 || pr == 0 || (scope != "U" && scope != "C") {
		return 0, false
	}
	loss := 1.0
	for _, key := range []string{"C", "I", "A"} {
		impact, ok := map[string]float64{"H": .56, "L": .22, "N": 0}[metrics[key]]
		if !ok {
			return 0, false
		}
		loss *= 1 - impact
	}
	iss := 1 - loss
	impact, scale := 6.42*iss, 1.0
	if scope == "C" {
		impact = 7.52*(iss-.029) - 3.25*math.Pow(iss-.02, 15)
		scale = 1.08
	}
	if impact <= 0 {
		return 0, true
	}
	raw := min(10, scale*(impact+8.22*av*ac*pr*ui))
	// Spec Appendix A uses a five-digit integer before rounding up to one decimal.
	digits := int(math.Round(raw * 100000))
	return float64((digits+9999)/10000) / 10, true
}

func greatestScore(root, packageValues []advisories.Severity) *float64 {
	// Package-specific values take precedence when supplied.
	if len(packageValues) > 0 {
		root = packageValues
	}
	var largest *float64
	for _, item := range root {
		if item.Type != "CVSS_V3" {
			continue
		}
		value, ok := cvssBase(item.Score)
		if ok && (largest == nil || value > *largest) {
			largest = &value
		}
	}
	return largest
}

func severity(score *float64) string {
	if score == nil || *score == 0 {
		return "info"
	}
	switch {
	case *score >= 9:
		return "critical"
	case *score >= 7:
		return "high"
	case *score >= 4:
		return "medium"
	default:
		return "low"
	}
}
