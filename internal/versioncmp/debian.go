package versioncmp

import (
	"cmp"
	"strconv"
	"strings"
)

type debianVersion struct {
	epoch              uint64
	upstream, revision string
}

func parseDebianVersion(value string) (debianVersion, bool) {
	var version debianVersion
	if len(value) == 0 || len(value) > 128 {
		return version, false
	}
	epoch, rest, hasEpoch := strings.Cut(value, ":")
	if hasEpoch {
		var err error
		version.epoch, err = strconv.ParseUint(epoch, 10, 31)
		if err != nil {
			return version, false
		}
		value = rest
	}
	version.upstream, version.revision = value, "0"
	if last := strings.LastIndexByte(value, '-'); last >= 0 {
		version.upstream, version.revision = value[:last], value[last+1:]
	}
	if version.upstream == "" || !digit(version.upstream[0]) || !debianPart(version.upstream, ".+-~", hasEpoch) ||
		!debianPart(version.revision, ".+~", false) {
		return version, false
	}
	return version, true
}

func debianPart(text, punctuation string, colon bool) bool {
	for i := range len(text) {
		c := text[i]
		if !digit(c) && !letter(c) && !strings.ContainsRune(punctuation, rune(c)) && !(colon && c == ':') {
			return false
		}
	}
	return text != ""
}

func digit(c byte) bool { return c >= '0' && c <= '9' }

func letter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// Debian compares dpkg versions, including the epoch and vendor revision.
func Debian(a, b string) (int, bool) {
	left, okLeft := parseDebianVersion(a)
	right, okRight := parseDebianVersion(b)
	if !okLeft || !okRight {
		return 0, false
	}
	return cmp.Or(cmp.Compare(left.epoch, right.epoch), debianOrder(left.upstream, right.upstream), debianOrder(left.revision, right.revision)), true
}

func DebianValid(value string) bool {
	_, ok := parseDebianVersion(value)
	return ok
}

func debianChar(text string) int {
	if text == "" || digit(text[0]) {
		return 0
	}
	if text[0] == '~' {
		return -1
	}
	if letter(text[0]) {
		return int(text[0])
	}
	return int(text[0]) + 256
}

func debianOrder(a, b string) int {
	for a != "" || b != "" {
		for (a != "" && !digit(a[0])) || (b != "" && !digit(b[0])) {
			if order := cmp.Compare(debianChar(a), debianChar(b)); order != 0 {
				return order
			}
			a, b = a[1:], b[1:]
		}
		i, j := 0, 0
		for i < len(a) && digit(a[i]) {
			i++
		}
		for j < len(b) && digit(b[j]) {
			j++
		}
		x, y := strings.TrimLeft(a[:i], "0"), strings.TrimLeft(b[:j], "0")
		if order := cmp.Or(cmp.Compare(len(x), len(y)), strings.Compare(x, y)); order != 0 {
			return order
		}
		a, b = a[i:], b[j:]
	}
	return 0
}
