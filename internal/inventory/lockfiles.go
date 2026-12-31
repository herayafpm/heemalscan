package inventory

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"regexp"
	"strings"

	"github.com/herayafpm/heemalscan/internal/agentlink"
)

var lockVersionLine = regexp.MustCompile(`^\s*version(?:\s+|:\s*)["']?([^"'\s]+)["']?\s*$`)
var tomlString = regexp.MustCompile(`^([A-Za-z0-9_-]+)\s*=\s*["']([^"']+)["']`)
var hexPackageLine = regexp.MustCompile(`^\s*"([A-Za-z0-9_]+)"\s*:\s*\{:(hex|path|git)\b`)
var hexHexLine = regexp.MustCompile(`^\s*"([A-Za-z0-9_]+)"\s*:\s*\{:hex,\s*:[A-Za-z0-9_]+,\s*"([^"]+)"`)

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
		if name == "__metadata" || strings.HasSuffix(version, "-use.local") {
			name, version = "", ""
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

var tomlKeyValue = regexp.MustCompile(`([A-Za-z0-9_.-]+)\s*=\s*"([^"]*)"`)

func (c *collector) versionCatalog(data []byte, location string) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	section := ""
	versions := map[string]string{}
	var libraries []struct{ key, value string }
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(strings.Trim(line, "[]"))
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		switch section {
		case "versions":
			if strings.HasPrefix(value, `"`) {
				if end := strings.Index(value[1:], `"`); end >= 0 {
					versions[key] = value[1 : end+1]
				}
			} else if match := regexp.MustCompile(`(?:strictly|require)\s*=\s*"([^"]+)"`).FindStringSubmatch(value); len(match) == 2 {
				versions[key] = match[1]
			}
		case "libraries":
			libraries = append(libraries, struct{ key, value string }{key, value})
		}
	}
	if scanner.Err() != nil {
		c.issue("invalid_metadata")
		return
	}
	found := false
	for _, library := range libraries {
		name, version := "", ""
		value := library.value
		if strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`) {
			parts := strings.Split(strings.Trim(value, `"`), ":")
			if len(parts) >= 3 {
				name = parts[0] + ":" + parts[1]
				version = strings.Join(parts[2:], ":")
			}
		} else {
			fields := map[string]string{}
			for _, match := range tomlKeyValue.FindAllStringSubmatch(value, -1) {
				fields[match[1]] = match[2]
			}
			if module := fields["module"]; module != "" {
				name = module
			} else if fields["group"] != "" && fields["name"] != "" {
				name = fields["group"] + ":" + fields["name"]
			}
			if direct := fields["version"]; direct != "" {
				version = direct
			} else if ref := fields["version.ref"]; ref != "" {
				version = versions[ref]
			} else if ref := fields["version.strictly"]; ref != "" {
				version = versions[ref]
			} else if match := regexp.MustCompile(`version\s*=\s*\{\s*(?:ref|strictly|require)\s*=\s*"([^"]+)"`).FindStringSubmatch(value); len(match) == 2 {
				version = versions[match[1]]
			}
		}
		if name == "" && version == "" {
			continue
		}
		if name == "" || version == "" || strings.Contains(version, "${") {
			c.issue("unpinned_version")
			continue
		}
		if !mavenName.MatchString(name) || !mavenVersion.MatchString(version) {
			if mavenName.MatchString(name) {
				c.issue("unpinned_version")
			} else {
				c.issue("invalid_metadata")
			}
			continue
		}
		found = true
		c.add("Maven", name, version, "declared", location, "direct")
	}
	if !found {
		c.issue("no_supported_metadata")
	}
}

func (c *collector) cargoLock(data []byte, location string) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	inPackage := false
	name, version, source := "", "", ""
	flush := func() {
		if !inPackage {
			return
		}
		if name == "" || version == "" {
			c.issue("unpinned_version")
		} else if source == "" || !strings.Contains(source, "crates.io") {
			c.issue("local_dependency")
		} else if !crateName.MatchString(name) || !semver.MatchString(version) {
			if crateName.MatchString(name) {
				c.issue("unpinned_version")
			} else {
				c.issue("invalid_metadata")
			}
		} else {
			c.add("crates.io", name, version, "declared", location, "unknown")
		}
		name, version, source = "", "", ""
	}
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "[[package]]") {
			flush()
			inPackage = true
			continue
		}
		if strings.HasPrefix(line, "[") {
			if inPackage {
				flush()
				inPackage = false
			}
			continue
		}
		if !inPackage {
			continue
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
		case "source":
			source = match[2]
		}
	}
	if scanner.Err() != nil {
		c.issue("invalid_metadata")
		return
	}
	flush()
}

func (c *collector) nugetLock(data []byte, location string) {
	var lock struct {
		Dependencies map[string]map[string]struct {
			Type     string `json:"type"`
			Resolved string `json:"resolved"`
		} `json:"dependencies"`
	}
	if !c.decode(data, &lock) {
		return
	}
	if len(lock.Dependencies) == 0 {
		c.issue("invalid_metadata")
		return
	}
	for _, framework := range lock.Dependencies {
		for name, item := range framework {
			if strings.EqualFold(item.Type, "Project") {
				continue
			}
			normalized := strings.ToLower(name)
			if !nugetName.MatchString(normalized) {
				c.issue("invalid_metadata")
				continue
			}
			if item.Resolved == "" {
				c.issue("unpinned_version")
				continue
			}
			if !nugetVersion.MatchString(item.Resolved) {
				c.issue("unpinned_version")
				continue
			}
			kind := "transitive"
			if strings.EqualFold(item.Type, "Direct") {
				kind = "direct"
			}
			c.add("NuGet", normalized, item.Resolved, "declared", location, kind)
		}
	}
}

func (c *collector) mavenPom(data []byte, location string) {
	var project struct {
		Dependencies []struct {
			GroupID    string `xml:"groupId"`
			ArtifactID string `xml:"artifactId"`
			Version    string `xml:"version"`
			Scope      string `xml:"scope"`
			Optional   string `xml:"optional"`
		} `xml:"dependencies>dependency"`
	}
	if err := xml.Unmarshal(data, &project); err != nil {
		c.issue("invalid_metadata")
		return
	}
	if len(project.Dependencies) == 0 {
		c.issue("no_supported_metadata")
		return
	}
	for _, dep := range project.Dependencies {
		switch strings.ToLower(strings.TrimSpace(dep.Scope)) {
		case "", "compile", "runtime":
		default:
			continue
		}
		name := strings.TrimSpace(dep.GroupID) + ":" + strings.TrimSpace(dep.ArtifactID)
		version := strings.TrimSpace(dep.Version)
		if strings.Contains(version, "${") || version == "" {
			c.issue("unpinned_version")
			continue
		}
		if !mavenName.MatchString(name) || !mavenVersion.MatchString(version) {
			if mavenName.MatchString(name) {
				c.issue("unpinned_version")
			} else {
				c.issue("invalid_metadata")
			}
			continue
		}
		c.add("Maven", name, version, "declared", location, "direct")
	}
}

func (c *collector) bundlerLock(data []byte, location string) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	section := ""
	inSpecs := false
	found := false
	for scanner.Scan() {
		raw := strings.TrimRight(scanner.Text(), "\r")
		if strings.TrimSpace(raw) == "" {
			continue
		}
		if !strings.HasPrefix(raw, " ") {
			section = strings.TrimSpace(raw)
			inSpecs = false
			if section == "PATH" {
				c.issue("local_dependency")
			}
			continue
		}
		if section != "GEM" {
			continue
		}
		if strings.TrimSpace(raw) == "specs:" {
			inSpecs = true
			continue
		}
		if !inSpecs || len(raw) < 5 || strings.HasPrefix(strings.TrimPrefix(raw, "    "), " ") {
			continue
		}
		line := strings.TrimSpace(raw)
		open := strings.LastIndex(line, " (")
		if open <= 0 || !strings.HasSuffix(line, ")") {
			continue
		}
		name := line[:open]
		version := strings.TrimSuffix(line[open+2:], ")")
		if platform := strings.Index(version, "-"); platform > 0 {
			version = version[:platform]
		}
		if !rubyGemName.MatchString(name) || !rubyGemVersion.MatchString(version) {
			if rubyGemName.MatchString(name) {
				c.issue("unpinned_version")
			} else {
				c.issue("invalid_metadata")
			}
			continue
		}
		found = true
		c.add("RubyGems", name, version, "declared", location, "unknown")
	}
	if scanner.Err() != nil {
		c.issue("invalid_metadata")
	} else if !found {
		c.issue("no_supported_metadata")
	}
}

func normalizeSwiftLocation(raw string) string {
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" {
		return ""
	}
	for _, prefix := range []string{"https://", "http://", "git://", "ssh://git@", "git@"} {
		if strings.HasPrefix(value, prefix) {
			value = strings.TrimPrefix(value, prefix)
			break
		}
	}
	if colon := strings.Index(value, ":"); colon > 0 && !strings.Contains(value[:colon], "/") {
		value = value[:colon] + "/" + value[colon+1:]
	}
	value = strings.TrimRight(value, "/")
	value = strings.TrimSuffix(value, ".git")
	return value
}

type swiftPin struct {
	Identity      string `json:"identity"`
	Location      string `json:"location"`
	Package       string `json:"package"`
	RepositoryURL string `json:"repositoryURL"`
	State         struct {
		Version string `json:"version"`
	} `json:"state"`
}

func (c *collector) swiftResolved(data []byte, location string) {
	var lock struct {
		Pins   []swiftPin `json:"pins"`
		Object struct {
			Pins []swiftPin `json:"pins"`
		} `json:"object"`
	}
	if !c.decode(data, &lock) {
		return
	}
	pins := lock.Pins
	if len(pins) == 0 {
		pins = lock.Object.Pins
	}
	if len(pins) == 0 {
		c.issue("no_supported_metadata")
		return
	}
	for _, pin := range pins {
		raw := pin.Location
		if raw == "" {
			raw = pin.RepositoryURL
		}
		if strings.HasPrefix(raw, "file:") || strings.HasPrefix(raw, ".") || strings.HasPrefix(raw, "/") {
			c.issue("local_dependency")
			continue
		}
		name := normalizeSwiftLocation(raw)
		version := strings.TrimSpace(pin.State.Version)
		if name == "" || version == "" {
			c.issue("unpinned_version")
			continue
		}
		if !swiftName.MatchString(name) || !semver.MatchString(version) {
			if swiftName.MatchString(name) {
				c.issue("unpinned_version")
			} else {
				c.issue("invalid_metadata")
			}
			continue
		}
		c.add("SwiftURL", name, version, "declared", location, "unknown")
	}
}

func (c *collector) pubLock(data []byte, location string) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	inPackages, found := false, false
	name, version, source, dependency := "", "", "", ""
	flush := func() {
		if name == "" {
			return
		}
		switch source {
		case "", "hosted":
			if version == "" || !registryPackageName.MatchString(name) || !semver.MatchString(version) {
				if registryPackageName.MatchString(name) && version != "" {
					c.issue("unpinned_version")
				} else {
					c.issue("invalid_metadata")
				}
				break
			}
			kind := "unknown"
			if strings.Contains(dependency, "direct") {
				kind = "direct"
			} else if dependency == "transitive" {
				kind = "transitive"
			}
			found = true
			c.add("Pub", name, version, "declared", location, kind)
		case "path", "git":
			c.issue("local_dependency")
		case "sdk":
		default:
			c.issue("unsupported_format")
		}
		name, version, source, dependency = "", "", "", ""
	}
	for scanner.Scan() {
		raw := strings.TrimRight(scanner.Text(), "\r")
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		if !inPackages {
			if indent == 0 && trimmed == "packages:" {
				inPackages = true
			}
			continue
		}
		if indent == 0 {
			flush()
			inPackages = false
			continue
		}
		if indent == 2 && strings.HasSuffix(trimmed, ":") {
			flush()
			name = strings.TrimSuffix(trimmed, ":")
			continue
		}
		if indent != 4 || name == "" {
			continue
		}
		key, value, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		switch strings.TrimSpace(key) {
		case "version":
			version = value
		case "source":
			source = strings.ToLower(value)
		case "dependency":
			dependency = strings.ToLower(value)
		}
	}
	flush()
	if scanner.Err() != nil {
		c.issue("invalid_metadata")
	} else if !found {
		c.issue("no_supported_metadata")
	}
}

func (c *collector) hexLock(data []byte, location string) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	found := false
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if match := hexHexLine.FindStringSubmatch(line); match != nil {
			name, version := match[1], match[2]
			if !registryPackageName.MatchString(name) || !semver.MatchString(version) {
				if registryPackageName.MatchString(name) {
					c.issue("unpinned_version")
				} else {
					c.issue("invalid_metadata")
				}
				continue
			}
			found = true
			c.add("Hex", name, version, "declared", location, "unknown")
			continue
		}
		if match := hexPackageLine.FindStringSubmatch(line); match != nil && match[2] != "hex" {
			c.issue("local_dependency")
		}
	}
	if scanner.Err() != nil {
		c.issue("invalid_metadata")
	} else if !found {
		c.issue("no_supported_metadata")
	}
}

func (c *collector) gradleLockfile(data []byte, location string) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	found := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		left, _, _ := strings.Cut(line, "=")
		parts := strings.Split(strings.TrimSpace(left), ":")
		if len(parts) != 3 {
			c.issue("invalid_metadata")
			continue
		}
		name := parts[0] + ":" + parts[1]
		version := parts[2]
		if strings.Contains(version, "${") || version == "" {
			c.issue("unpinned_version")
			continue
		}
		if !mavenName.MatchString(name) || !mavenVersion.MatchString(version) {
			if mavenName.MatchString(name) {
				c.issue("unpinned_version")
			} else {
				c.issue("invalid_metadata")
			}
			continue
		}
		found = true
		c.add("Maven", name, version, "declared", location, "unknown")
	}
	if scanner.Err() != nil {
		c.issue("invalid_metadata")
	} else if !found {
		c.issue("no_supported_metadata")
	}
}
