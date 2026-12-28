package inventory

import (
	"regexp"
	"strings"
)

// Go module paths are case-sensitive and may contain version suffixes such as /v2.
var goModulePath = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]*(?:\.[A-Za-z0-9._~-]+)*(?:/[A-Za-z0-9._~-]+)+$`)

func validGoModulePath(name string) bool {
	if !goModulePath.MatchString(name) || strings.Contains(name, "..") {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if part == "." || part == ".." || part == "" {
			return false
		}
	}
	return true
}

type goReplace struct {
	module  string
	version string
	local   bool
}

func (c *collector) goReplacements(lines []string) map[string]goReplace {
	replacements := map[string]goReplace{}
	inBlock := false
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "replace ("):
			inBlock = true
		case inBlock && line == ")":
			inBlock = false
		case strings.HasPrefix(line, "replace "):
			c.parseGoReplace(strings.TrimSpace(strings.TrimPrefix(line, "replace ")), replacements)
		case inBlock:
			c.parseGoReplace(line, replacements)
		}
	}
	return replacements
}

func (c *collector) parseGoReplace(line string, replacements map[string]goReplace) {
	before, after, ok := strings.Cut(line, "=>")
	if !ok {
		c.issue("invalid_metadata")
		return
	}
	left, right := strings.Fields(strings.TrimSpace(before)), strings.Fields(strings.TrimSpace(after))
	if len(left) < 1 || len(left) > 2 || len(right) < 1 || len(right) > 2 {
		c.issue("invalid_metadata")
		return
	}
	if len(right) == 1 {
		replacements[left[0]] = goReplace{local: true}
		return
	}
	if !validGoModulePath(right[0]) {
		c.issue("invalid_metadata")
		return
	}
	replacements[left[0]] = goReplace{module: right[0], version: right[1]}
}

func (c *collector) goMod(data []byte, location string) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	replacements := c.goReplacements(lines)
	inRequire := false
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "require ("):
			inRequire = true
		case inRequire && line == ")":
			inRequire = false
		case strings.HasPrefix(line, "require "):
			rest := strings.TrimSpace(strings.TrimPrefix(line, "require "))
			if rest == "(" {
				inRequire = true
				continue
			}
			c.goRequire(rest, location, replacements)
		case inRequire:
			c.goRequire(line, location, replacements)
		}
	}
}

func (c *collector) goRequire(line, location string, replacements map[string]goReplace) {
	comment := ""
	if before, after, ok := strings.Cut(line, "//"); ok {
		line, comment = before, after
	}
	fields := strings.Fields(line)
	if len(fields) != 2 {
		c.issue("invalid_metadata")
		return
	}
	module, version := fields[0], fields[1]
	if !validGoModulePath(module) {
		c.issue("invalid_metadata")
		return
	}
	if replacement, ok := replacements[module]; ok {
		if replacement.local {
			c.issue("local_dependency")
			return
		}
		module, version = replacement.module, replacement.version
	}
	if !semver.MatchString(version) {
		c.issue("unpinned_version")
		return
	}
	kind := "direct"
	if strings.Contains(comment, "indirect") {
		kind = "transitive"
	}
	c.add("Go", module, version, "declared", location, kind)
}
