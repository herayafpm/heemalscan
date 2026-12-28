package vulnerabilities

import (
	"cmp"
	"regexp"
	"strings"

	"github.com/herayafpm/heemalscan/internal/inventory"
	"github.com/herayafpm/heemalscan/internal/versioncmp"
)

type compareVersion func(string, string) (int, bool)

var composerPattern = regexp.MustCompile(`(?i)^v?([0-9]{1,5}(?:\.[0-9]+){0,3})(?:[._-]?(stable|patch|pl|p|alpha|a|beta|b|rc|dev)(?:[.-]?([0-9]+))?([.-]dev)?)?(?:\+[0-9a-z-]+(?:\.[0-9a-z-]+)*)?$`)
var pep440Pattern = regexp.MustCompile(`(?i)^v?(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+)*)(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?([0-9]*))?(?:(?:-([0-9]+))|(?:[-_.]?(post|rev|r)[-_.]?([0-9]*)))?(?:[-_.]?(dev)[-_.]?([0-9]*))?$`)

func number(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return cmp.Compare(len(a), len(b))
	}
	return strings.Compare(a, b)
}

func release(a, b string) int {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(x), len(y)) {
		l, r := "", ""
		if i < len(x) {
			l = x[i]
		}
		if i < len(y) {
			r = y[i]
		}
		if order := number(l, r); order != 0 {
			return order
		}
	}
	return 0
}

func composerRank(s string) int {
	switch strings.ToLower(s) {
	case "dev":
		return 0
	case "alpha", "a":
		return 1
	case "beta", "b":
		return 2
	case "rc":
		return 3
	case "patch", "p", "pl":
		return 5
	default:
		return 4
	}
}

func composer(a, b string) (int, bool) {
	x, y := composerPattern.FindStringSubmatch(a), composerPattern.FindStringSubmatch(b)
	if x == nil || y == nil {
		return 0, false
	}
	for _, version := range [][]string{x, y} {
		switch strings.ToLower(version[2]) {
		case "stable":
			version[3], version[4] = "", ""
		case "dev":
			if version[3] != "" || version[4] != "" {
				return 0, false
			}
		}
	}
	if r := release(x[1], y[1]); r != 0 {
		return r, true
	}
	if r := cmp.Compare(composerRank(x[2]), composerRank(y[2])); r != 0 {
		return r, true
	}
	if r := number(x[3], y[3]); r != 0 {
		return r, true
	}
	return cmp.Compare(len(y[4]), len(x[4])), true
}

func pythonPre(v []string) int {
	switch strings.ToLower(v[3]) {
	case "a", "alpha":
		return 1
	case "b", "beta":
		return 2
	case "rc", "c", "pre", "preview":
		return 3
	}
	if v[5] == "" && v[6] == "" && v[8] != "" {
		return 0 // A development-only release sorts before any prerelease.
	}
	return 4
}

func python(a, b string) (int, bool) {
	x, y := pep440Pattern.FindStringSubmatch(a), pep440Pattern.FindStringSubmatch(b)
	if x == nil || y == nil {
		return 0, false
	}
	if r := number(x[1], y[1]); r != 0 {
		return r, true
	}
	if r := release(x[2], y[2]); r != 0 {
		return r, true
	}
	if r := cmp.Compare(pythonPre(x), pythonPre(y)); r != 0 {
		return r, true
	}
	if r := number(x[4], y[4]); r != 0 {
		return r, true
	}
	post := func(v []string) (bool, string) { return v[5] != "" || v[6] != "", v[5] + v[7] }
	xPost, xRevision := post(x)
	yPost, yRevision := post(y)
	if xPost != yPost {
		if xPost {
			return 1, true
		}
		return -1, true
	}
	if r := number(xRevision, yRevision); r != 0 {
		return r, true
	}
	if r := cmp.Compare(len(y[8]), len(x[8])); r != 0 {
		return r, true
	}
	return number(x[9], y[9]), true
}

func comparator(ecosystem string) compareVersion {
	switch ecosystem {
	case "Packagist":
		return composer
	case "PyPI":
		return python
	case "npm":
		return versioncmp.Semver
	case "Go":
		return versioncmp.Semver
	case inventory.Ubuntu2604:
		return versioncmp.Debian
	default:
		return nil
	}
}
