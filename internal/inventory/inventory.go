// Package inventory projects file metadata into bounded, source-specific package records.
package inventory

import (
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/targetpath"
)

const maxEvidencePath = 512

var npmName = regexp.MustCompile(`^(?:@[A-Za-z0-9._~-]+/)?[A-Za-z0-9._~-]+$`)
var composerName = regexp.MustCompile(`^[a-z0-9_.-]+/[a-z0-9_.-]+$`)
var pythonName = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?$`)
var pythonSeparator = regexp.MustCompile(`[-_.]+`)
var semver = regexp.MustCompile(`^v?(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
var composerVersion = regexp.MustCompile(`(?i)^v?[0-9]+(?:\.[0-9]+){0,3}(?:[-.]?(?:stable|final|patch|pl|p|alpha|a|beta|b|rc)(?:[.-]?[0-9]+)?(?:-dev)?)?(?:\+[0-9a-z-]+(?:\.[0-9a-z-]+)*)?$`)
var pythonVersion = regexp.MustCompile(`(?i)^v?(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*(?:[-_.]?(?:alpha|a|beta|b|preview|pre|c|rc)[-_.]?[0-9]*)?(?:(?:-[0-9]+)|(?:[-_.]?(?:post|rev|r)[-_.]?[0-9]*))?(?:[-_.]?dev[-_.]?[0-9]*)?(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$`)
var pythonRuntime = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:(?:a|b|rc)[0-9]+)?(?:\.dev[0-9]+)?$`)
var nugetName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,213}$`)
var nugetVersion = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){1,3}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
var crateName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
var mavenName = regexp.MustCompile(`^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$`)
var mavenVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]{0,127}$`)
var rubyGemName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var rubyGemVersion = regexp.MustCompile(`^[0-9]+(?:\.[0-9A-Za-z]+)*(?:-[0-9A-Za-z.-]+)?$`)
var swiftName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*(?:/[a-z0-9._-]+)+$`)
var registryPackageName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,127}$`)

func validRuntimeVersion(name, version string) bool {
	if name == "python" {
		return pythonRuntime.MatchString(version)
	}
	return semver.MatchString(version)
}

func validNPMName(name string) bool {
	if !npmName.MatchString(name) {
		return false
	}
	for _, part := range strings.Split(strings.TrimPrefix(name, "@"), "/") {
		if part == "." || part == ".." || part == "" {
			return false
		}
	}
	return true
}

func ValidComponent(c agentlink.Component) bool {
	if len(c.Name) > 214 || len(c.Version) > 128 || len(c.Location) > maxEvidencePath || !targetpath.Relative(c.Location) {
		return false
	}
	if c.Kind == "runtime" {
		location := map[string]string{"php": "usr/bin/php", "node": "usr/bin/node", "python": "usr/bin/python3"}[c.Name]
		return c.Ecosystem == c.Name && location != "" && validRuntimeVersion(c.Name, c.Version) &&
			(c.Source == "declared" || (c.Source == "host_runtime" && c.Location == location))
	}
	if (c.Source != "declared" && c.Source != "installed") || !slices.Contains([]string{"direct", "transitive", "unknown"}, c.Kind) {
		return false
	}
	switch c.Ecosystem {
	case "Packagist":
		return composerName.MatchString(c.Name) && composerVersion.MatchString(c.Version)
	case "npm":
		return validNPMName(c.Name) && semver.MatchString(c.Version)
	case "PyPI":
		return pythonName.MatchString(c.Name) && c.Name == normalizedPythonName(c.Name) && pythonVersion.MatchString(c.Version)
	case "Go":
		return validGoModulePath(c.Name) && semver.MatchString(c.Version)
	case "NuGet":
		return nugetName.MatchString(c.Name) && nugetVersion.MatchString(c.Version)
	case "crates.io":
		return crateName.MatchString(c.Name) && semver.MatchString(c.Version)
	case "Maven":
		return mavenName.MatchString(c.Name) && mavenVersion.MatchString(c.Version)
	case "RubyGems":
		return rubyGemName.MatchString(c.Name) && rubyGemVersion.MatchString(c.Version)
	case "SwiftURL":
		return swiftName.MatchString(c.Name) && semver.MatchString(c.Version)
	case "Pub", "Hex":
		return registryPackageName.MatchString(c.Name) && semver.MatchString(c.Version)
	default:
		return false
	}
}

func normalizedPythonName(name string) string {
	return strings.ToLower(pythonSeparator.ReplaceAllString(name, "-"))
}

var inventoryIssues = []string{
	"no_supported_metadata", "unsupported_format", "invalid_metadata", "unpinned_version", "local_dependency",
	"conditional_requirement", "excluded_metadata", "unsafe_metadata", "metadata_unavailable", "metadata_changed",
	"metadata_limit", "component_limit", "discovery_limit", "inventory_unavailable", "runtime_unavailable",
	"runtime_constraint", "requirements_include",
}

func ValidIssue(value string) bool { return slices.Contains(inventoryIssues, value) }

func InputPath(relative string) bool {
	name := path.Base(relative)
	return slices.Contains([]string{"composer.json", "composer.lock", "installed.json", "go.mod", "package.json",
		"package-lock.json", "npm-shrinkwrap.json", ".python-version", "pyproject.toml", "requirements.in",
		"Pipfile", "Pipfile.lock", "poetry.lock", "pdm.lock", "uv.lock", "yarn.lock", "pnpm-lock.yaml",
		"Cargo.lock", "packages.lock.json", "pom.xml", "gradle.lockfile", "libs.versions.toml",
		"Gemfile.lock", "Package.resolved", "pubspec.lock", "mix.lock"}, name) ||
		requirementsName(name) || (name == "METADATA" && strings.HasSuffix(path.Base(path.Dir(relative)), ".dist-info"))
}

func requirementsName(name string) bool {
	return name == "requirements.txt" || (strings.HasPrefix(name, "requirements-") && strings.HasSuffix(name, ".txt"))
}

type collector struct {
	result agentlink.Inventory
	seen   map[agentlink.Component]int
	size   int
}

func newCollector() *collector {
	return &collector{result: agentlink.Inventory{Coverage: "complete", Issues: []string{}, Components: []agentlink.Component{}},
		seen: make(map[agentlink.Component]int)}
}

func (c *collector) issue(code string) {
	if !slices.Contains(c.result.Issues, code) {
		c.result.Issues = append(c.result.Issues, code)
	}
	c.result.Coverage = "partial"
}

func (c *collector) add(ecosystem, name, version, source, location, kind string) {
	item := agentlink.Component{Ecosystem: ecosystem, Name: name, Version: version, Source: source, Location: location, Kind: kind}
	if !ValidComponent(item) {
		c.issue("invalid_metadata")
		return
	}
	key := item
	key.Kind = ""
	if index, exists := c.seen[key]; exists {
		if item.Kind == "direct" || (item.Kind == "transitive" && c.result.Components[index].Kind == "unknown") {
			c.result.Components[index].Kind = item.Kind
		}
		return
	}
	encoded, _ := json.Marshal(item)
	if len(c.result.Components) >= agentlink.MaxInventoryComponents || c.size+len(encoded)+1 > agentlink.MaxInventoryBytes-32*1024 {
		c.issue("component_limit")
		return
	}
	c.size += len(encoded) + 1
	c.seen[key] = len(c.result.Components)
	c.result.Components = append(c.result.Components, item)
}

func (c *collector) runtime(name, requirement, location string) {
	if strings.HasPrefix(requirement, "=") && !strings.HasPrefix(requirement, "==") {
		requirement = strings.TrimPrefix(requirement, "=")
	}
	if !validRuntimeVersion(name, requirement) {
		c.issue("runtime_constraint")
		return
	}
	c.add(name, name, requirement, "declared", location, "runtime")
}

func (c *collector) decode(data []byte, value any) bool {
	if json.Unmarshal(data, value) != nil {
		c.issue("invalid_metadata")
		return false
	}
	return true
}

func dependencyKind(direct map[string]bool, name string) string {
	if direct == nil {
		return "unknown"
	}
	if direct[name] {
		return "direct"
	}
	return "transitive"
}

func localReference(value string) bool {
	return strings.HasPrefix(value, "file:") || strings.HasPrefix(value, "link:") ||
		strings.HasPrefix(value, "workspace:") || strings.HasPrefix(value, "git") ||
		strings.HasPrefix(value, "ssh:") || strings.HasPrefix(value, "github:") ||
		strings.HasPrefix(value, "./") || strings.HasPrefix(value, "../") || strings.HasPrefix(value, "/")
}
