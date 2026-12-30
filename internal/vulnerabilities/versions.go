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
var nugetPattern = regexp.MustCompile(`(?i)^v?([0-9]+(?:\.[0-9]+){1,3})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
var mavenPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]{0,127}$`)
var rubygemsPattern = regexp.MustCompile(`^[0-9][0-9A-Za-z]*(?:\.[0-9A-Za-z]+)*$`)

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

func numericPart(value string) bool {
	return value != "" && strings.IndexFunc(value, func(r rune) bool { return r < '0' || r > '9' }) < 0
}

func prerelease(a, b string) int {
	if a == b {
		return 0
	}
	if a == "" {
		return 1
	}
	if b == "" {
		return -1
	}
	left, right := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < min(len(left), len(right)); i++ {
		if left[i] == right[i] {
			continue
		}
		ln, rn := left[i], right[i]
		if numericPart(ln) && numericPart(rn) {
			return number(ln, rn)
		}
		if numericPart(ln) {
			return -1
		}
		if numericPart(rn) {
			return 1
		}
		if order := strings.Compare(ln, rn); order != 0 {
			return order
		}
	}
	return cmp.Compare(len(left), len(right))
}

func nuget(a, b string) (int, bool) {
	x, y := nugetPattern.FindStringSubmatch(a), nugetPattern.FindStringSubmatch(b)
	if x == nil || y == nil {
		return 0, false
	}
	if r := release(strings.TrimPrefix(x[1], "v"), strings.TrimPrefix(y[1], "v")); r != 0 {
		return r, true
	}
	return prerelease(strings.ToLower(x[2]), strings.ToLower(y[2])), true
}

func mavenTokenRank(token string) int {
	switch strings.ToLower(token) {
	case "alpha", "a":
		return 1
	case "beta", "b":
		return 2
	case "milestone", "m":
		return 3
	case "rc", "cr":
		return 4
	case "snapshot":
		return 5
	case "", "ga", "final", "release":
		return 6
	case "sp":
		return 7
	default:
		return 0
	}
}

func maven(a, b string) (int, bool) {
	if !mavenPattern.MatchString(a) || !mavenPattern.MatchString(b) {
		return 0, false
	}
	split := func(s string) []string {
		var tokens []string
		var current strings.Builder
		lastDigit := false
		flush := func() {
			if current.Len() > 0 {
				tokens = append(tokens, current.String())
				current.Reset()
			}
		}
		for _, r := range s {
			if r == '.' || r == '-' || r == '_' || r == '+' || r == '~' {
				flush()
				continue
			}
			digit := r >= '0' && r <= '9'
			if current.Len() > 0 && digit != lastDigit {
				flush()
			}
			current.WriteRune(r)
			lastDigit = digit
		}
		flush()
		return tokens
	}
	left, right := split(a), split(b)
	for i := 0; i < max(len(left), len(right)); i++ {
		lt, rt := "", ""
		if i < len(left) {
			lt = left[i]
		}
		if i < len(right) {
			rt = right[i]
		}
		if numericPart(lt) && numericPart(rt) {
			if order := number(lt, rt); order != 0 {
				return order, true
			}
			continue
		}
		if numericPart(lt) {
			if rt == "" {
				continue
			}
			rank := mavenTokenRank(rt)
			if rank > 0 && rank < 6 {
				return 1, true
			}
			return -1, true
		}
		if numericPart(rt) {
			if lt == "" {
				continue
			}
			rank := mavenTokenRank(lt)
			if rank > 0 && rank < 6 {
				return -1, true
			}
			return 1, true
		}
		lr, rr := mavenTokenRank(lt), mavenTokenRank(rt)
		if lr > 0 && rr > 0 {
			if order := cmp.Compare(lr, rr); order != 0 {
				return order, true
			}
			continue
		}
		if order := strings.Compare(strings.ToLower(lt), strings.ToLower(rt)); order != 0 {
			return order, true
		}
	}
	return 0, true
}

func rubySegment(value string) (string, string) {
	index := 0
	for index < len(value) && value[index] >= '0' && value[index] <= '9' {
		index++
	}
	return value[:index], strings.ToLower(value[index:])
}

func compareRubySuffix(a, b string) int {
	for len(a) > 0 || len(b) > 0 {
		take := func(value string) string {
			if value == "" {
				return ""
			}
			digit := value[0] >= '0' && value[0] <= '9'
			index := 1
			for index < len(value) && ((value[index] >= '0' && value[index] <= '9') == digit) {
				index++
			}
			return value[:index]
		}
		left, right := take(a), take(b)
		a, b = a[len(left):], b[len(right):]
		if left == "" || right == "" {
			return cmp.Compare(len(left), len(right))
		}
		lDigit, rDigit := numericPart(left), numericPart(right)
		switch {
		case lDigit && rDigit:
			if order := number(left, right); order != 0 {
				return order
			}
		case lDigit != rDigit:
			if lDigit {
				return -1
			}
			return 1
		default:
			if order := strings.Compare(left, right); order != 0 {
				return order
			}
		}
	}
	return 0
}

func rubygems(a, b string) (int, bool) {
	if !rubygemsPattern.MatchString(a) || !rubygemsPattern.MatchString(b) {
		return 0, false
	}
	left, right := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < max(len(left), len(right)); i++ {
		lt, rt := "0", "0"
		if i < len(left) {
			lt = left[i]
		}
		if i < len(right) {
			rt = right[i]
		}
		lNumber, lSuffix := rubySegment(lt)
		rNumber, rSuffix := rubySegment(rt)
		if lNumber == "" {
			lNumber = "0"
		}
		if rNumber == "" {
			rNumber = "0"
		}
		if order := number(lNumber, rNumber); order != 0 {
			return order, true
		}
		if lSuffix == rSuffix {
			continue
		}
		if lSuffix == "" {
			return 1, true
		}
		if rSuffix == "" {
			return -1, true
		}
		if order := compareRubySuffix(lSuffix, rSuffix); order != 0 {
			return order, true
		}
	}
	return 0, true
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
	case "crates.io":
		return versioncmp.Semver
	case "NuGet":
		return nuget
	case "Maven":
		return maven
	case "RubyGems":
		return rubygems
	case "SwiftURL", "Pub", "Hex":
		return versioncmp.Semver
	case inventory.Ubuntu2604:
		return versioncmp.Debian
	default:
		return nil
	}
}
