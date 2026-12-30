package inventory

import (
	"bufio"
	"bytes"
	"regexp"
	"strings"

	"github.com/herayafpm/heemalscan/internal/agentlink"
)

var lockVersionLine = regexp.MustCompile(`^\s*version(?:\s+|:\s*)["']?([^"'\s]+)["']?\s*$`)
var tomlString = regexp.MustCompile(`^([A-Za-z0-9_-]+)\s*=\s*["']([^"']+)["']`)

func pythonPackageVersion(version string) string {
	version = strings.TrimSpace(version)
	version = strings.TrimPrefix(version, "===")
	version = strings.TrimPrefix(version, "==")
	return version
}

func (c *collector) pipfileLock(data []byte, location string) {
	var lock struct {
		Default map[string]struct {
			Version string `json:"version"`
		} `json:"default"`
		Develop map[string]struct {
			Version string `json:"version"`
		} `json:"develop"`
	}
	if !c.decode(data, &lock) {
		return
	}
	if len(lock.Default) == 0 && len(lock.Develop) == 0 {
		c.issue("invalid_metadata")
		return
	}
	for _, section := range []map[string]struct {
		Version string `json:"version"`
	}{lock.Default, lock.Develop} {
		for name, item := range section {
			version := pythonPackageVersion(item.Version)
			if !pythonName.MatchString(name) || !pythonVersion.MatchString(version) {
				c.issue("unpinned_version")
				continue
			}
			normalized := normalizedPythonName(name)
			if !ValidComponent(componentFor("PyPI", normalized, version, "declared", location, "unknown")) {
				c.issue("invalid_metadata")
				continue
			}
			c.add("PyPI", normalized, version, "declared", location, "unknown")
		}
	}
}

func (c *collector) pythonLock(data []byte, location string) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	inPackage := false
	local := false
	name, version := "", ""
	flush := func() {
		if !inPackage {
			return
		}
		if local {
			c.issue("local_dependency")
		} else if name == "" || version == "" {
			c.issue("unpinned_version")
		} else if !pythonName.MatchString(name) || !pythonVersion.MatchString(version) {
			if pythonName.MatchString(name) {
				c.issue("unpinned_version")
			} else {
				c.issue("invalid_metadata")
			}
		} else {
			c.add("PyPI", normalizedPythonName(name), version, "declared", location, "unknown")
		}
		name, version, local = "", "", false
	}
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "[[package]]") {
			flush()
			inPackage = true
			continue
		}
		if strings.HasPrefix(line, "[[") || strings.HasPrefix(line, "[") {
			if inPackage && !strings.HasPrefix(line, "[package") {
				flush()
				inPackage = false
			}
			continue
		}
		if !inPackage {
			continue
		}
		if strings.HasPrefix(line, "source") && (strings.Contains(line, "editable") ||
			strings.Contains(line, "directory") || strings.Contains(line, "path") ||
			strings.Contains(line, "virtual")) {
			local = true
		}
		match := tomlString.FindStringSubmatch(line)
		if len(match) != 3 {
			continue
		}
		switch match[1] {
		case "name":
			name = match[2]
		case "version":
			version = match[2]
		}
	}
	if scanner.Err() != nil {
		c.issue("invalid_metadata")
		return
	}
	flush()
}

func (c *collector) yarnLock(data []byte, location string, direct map[string]bool) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	header := ""
	name, version := "", ""
	found := false
	flush := func() {
		if name == "" && version == "" {
			return
		}
		found = true
		if version == "" {
			c.issue("unpinned_version")
		} else if !validNPMName(name) || !semver.MatchString(version) {
			if validNPMName(name) {
				c.issue("unpinned_version")
			} else {
				c.issue("invalid_metadata")
			}
		} else {
			c.add("npm", name, version, "declared", location, dependencyKind(direct, name))
		}
		name, version = "", ""
	}
	extractName := func(raw string) string {
		raw = strings.TrimSpace(strings.Trim(raw, `"`))
		if raw == "" {
			return ""
		}
		if strings.HasPrefix(raw, "@") {
			if index := strings.Index(raw[1:], "@"); index >= 0 {
				return raw[:index+1]
			}
			return raw
		}
		if index := strings.Index(raw, "@"); index > 0 {
			return raw[:index]
		}
		return raw
	}
	for scanner.Scan() {
		raw := scanner.Text()
		if raw == "" || strings.HasPrefix(strings.TrimSpace(raw), "#") {
			continue
		}
		if !strings.HasPrefix(raw, " ") && !strings.HasPrefix(raw, "\t") {
			if strings.HasSuffix(strings.TrimSpace(raw), ":") {
				flush()
				header = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(raw), ":"))
				name = extractName(strings.Split(header, ",")[0])
			}
			continue
		}
		if header == "" {
			continue
		}
		match := lockVersionLine.FindStringSubmatch(raw)
		if len(match) == 2 {
			version = match[1]
		}
	}
	if scanner.Err() != nil {
		c.issue("invalid_metadata")
		return
	}
	flush()
	if !found {
		c.issue("invalid_metadata")
	}
}

func pnpmPackageNameVersion(key string) (string, string, bool) {
	key = strings.TrimSpace(strings.Trim(key, `"'`))
	key = strings.TrimPrefix(key, "/")
	if key == "" {
		return "", "", false
	}
	// pnpm keys may carry peer suffixes.
	if index := strings.Index(key, "("); index >= 0 {
		key = key[:index]
	}
	if strings.HasPrefix(key, "@") {
		index := strings.LastIndex(key, "@")
		if index > 0 {
			return key[:index], key[index+1:], true
		}
		if slash := strings.LastIndex(key, "/"); slash > 0 {
			return key[:slash], key[slash+1:], true
		}
		return "", "", false
	}
	if index := strings.LastIndex(key, "@"); index > 0 {
		return key[:index], key[index+1:], true
	}
	if slash := strings.LastIndex(key, "/"); slash > 0 {
		return key[:slash], key[slash+1:], true
	}
	return "", "", false
}

func (c *collector) pnpmLock(data []byte, location string, direct map[string]bool) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	inPackages := false
	found := false
	packagesIndent := -1
	for scanner.Scan() {
		raw := strings.TrimRight(scanner.Text(), "\r")
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		if indent == 0 {
			inPackages = trimmed == "packages:"
			packagesIndent = -1
			continue
		}
		if !inPackages {
			continue
		}
		if packagesIndent < 0 {
			packagesIndent = indent
		}
		if indent != packagesIndent || !strings.HasSuffix(trimmed, ":") {
			continue
		}
		key := strings.TrimSpace(strings.TrimSuffix(trimmed, ":"))
		name, version, ok := pnpmPackageNameVersion(key)
		if !ok {
			continue
		}
		found = true
		if !validNPMName(name) || !semver.MatchString(version) {
			if validNPMName(name) {
				c.issue("unpinned_version")
			} else {
				c.issue("invalid_metadata")
			}
			continue
		}
		c.add("npm", name, version, "declared", location, dependencyKind(direct, name))
	}
	if scanner.Err() != nil {
		c.issue("invalid_metadata")
		return
	}
	if !found {
		c.issue("invalid_metadata")
	}
}

func componentFor(ecosystem, name, version, source, location, kind string) agentlink.Component {
	return agentlink.Component{
		Ecosystem: ecosystem, Name: name, Version: version, Source: source,
		Location: location, Kind: kind,
	}
}
