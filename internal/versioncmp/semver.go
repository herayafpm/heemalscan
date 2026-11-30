package versioncmp

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

var semverPattern = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

func number(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return cmp.Compare(len(a), len(b))
	}
	return strings.Compare(a, b)
}

func numeric(s string) bool {
	return s != "" && strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' }) < 0
}

func Semver(a, b string) (int, bool) {
	x, y := semverPattern.FindStringSubmatch(a), semverPattern.FindStringSubmatch(b)
	if x == nil || y == nil {
		return 0, false
	}
	left, right := strings.FieldsFunc(x[4], func(r rune) bool { return r == '.' }), strings.FieldsFunc(y[4], func(r rune) bool { return r == '.' })
	for _, part := range append(slices.Clone(left), right...) {
		if numeric(part) && len(part) > 1 && part[0] == '0' {
			return 0, false
		}
	}
	for i := 1; i <= 3; i++ {
		if order := number(x[i], y[i]); order != 0 {
			return order, true
		}
	}
	if len(left) == 0 || len(right) == 0 {
		return cmp.Compare(len(right), len(left)), true
	}
	for i := range min(len(left), len(right)) {
		l, r := left[i], right[i]
		var order int
		switch {
		case numeric(l) && numeric(r):
			order = number(l, r)
		case numeric(l):
			order = -1
		case numeric(r):
			order = 1
		default:
			order = strings.Compare(l, r)
		}
		if order != 0 {
			return order, true
		}
	}
	return cmp.Compare(len(left), len(right)), true
}
