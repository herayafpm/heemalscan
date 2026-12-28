package inventory

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/herayafpm/heemalscan/internal/targetpath"
)

type npmManifest struct {
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Private      bool              `json:"private"`
	Dependencies map[string]string `json:"dependencies"`
	Dev          map[string]string `json:"devDependencies"`
	Optional     map[string]string `json:"optionalDependencies"`
	Peer         map[string]string `json:"peerDependencies"`
	Engines      map[string]string `json:"engines"`
}

type npmPackage struct {
	Name         string                     `json:"name"`
	Version      string                     `json:"version"`
	Resolved     string                     `json:"resolved"`
	Link         bool                       `json:"link"`
	Private      bool                       `json:"private"`
	Dependencies map[string]json.RawMessage `json:"dependencies"`
}

type npmLock struct {
	Format       int                        `json:"lockfileVersion"`
	Packages     map[string]json.RawMessage `json:"packages"`
	Dependencies map[string]json.RawMessage `json:"dependencies"`
}

func (c *collector) npmProject(data []byte, location string) map[string]bool {
	var manifest *npmManifest
	if !c.decode(data, &manifest) || manifest == nil {
		c.issue("invalid_metadata")
		return nil
	}
	direct := make(map[string]bool)
	for _, deps := range []map[string]string{manifest.Dependencies, manifest.Dev, manifest.Optional, manifest.Peer} {
		for name, request := range deps {
			direct[name] = true
			if localReference(request) {
				c.issue("local_dependency")
			}
		}
	}
	if node, ok := manifest.Engines["node"]; ok {
		c.runtime("node", strings.TrimSpace(node), location)
	}
	return direct
}

func (c *collector) npm(data []byte, location string, direct map[string]bool) {
	var lock npmLock
	if !c.decode(data, &lock) {
		return
	}
	switch lock.Format {
	case 1:
		c.npmLegacy(lock.Dependencies, location, direct, 0)
	case 2, 3:
		if lock.Packages == nil {
			c.issue("invalid_metadata")
			return
		}
		// Root location "" is the project itself. It can supply direct dependency declarations.
		if raw, ok := lock.Packages[""]; direct == nil && ok {
			direct = c.npmProject(raw, location)
		}
		for _, name := range sortedKeys(lock.Packages) {
			if name == "" {
				continue
			}
			var pkg npmPackage
			if !c.decode(lock.Packages[name], &pkg) {
				continue
			}
			folder, depth, ok := moduleName(name)
			if !ok {
				c.issue("local_dependency")
				continue
			}
			c.npmPackage(pkg, folder, location, direct, depth)
		}
	default:
		c.issue("unsupported_format")
	}
}

func (c *collector) npmLegacy(nodes map[string]json.RawMessage, location string, direct map[string]bool, depth int) {
	if depth >= 32 {
		c.issue("discovery_limit")
		return
	}
	for _, name := range sortedKeys(nodes) {
		var pkg npmPackage
		if c.decode(nodes[name], &pkg) {
			c.npmPackage(pkg, name, location, direct, depth)
			if len(pkg.Dependencies) != 0 {
				c.npmLegacy(pkg.Dependencies, location, direct, depth+1)
			}
		}
	}
}

func (c *collector) npmPackage(pkg npmPackage, folder, location string, direct map[string]bool, depth int) {
	if pkg.Link || pkg.Private || localReference(pkg.Resolved) || localReference(pkg.Version) {
		c.issue("local_dependency")
		return
	}
	if !semver.MatchString(pkg.Version) {
		c.issue("unpinned_version")
		return
	}
	name := pkg.Name
	if name == "" {
		name = folder
	}
	kind := dependencyKind(direct, folder)
	if depth > 0 {
		kind = "transitive"
	}
	c.add("npm", name, pkg.Version, "declared", location, kind)
}

func moduleName(value string) (string, int, bool) {
	if !targetpath.Relative(value) {
		return "", 0, false
	}
	var name string
	var depth int
	for value != "" {
		rest, ok := strings.CutPrefix(value, "node_modules/")
		if !ok {
			return "", 0, false
		}
		var remainder string
		name, remainder, _ = strings.Cut(rest, "/")
		if strings.HasPrefix(name, "@") {
			var part string
			part, remainder, _ = strings.Cut(remainder, "/")
			name += "/" + part
		}
		if !validNPMName(name) {
			return "", 0, false
		}
		if remainder == "" {
			return name, depth, true
		}
		value = remainder
		depth++
	}
	return "", 0, false
}

func sortedKeys[V any](items map[string]V) []string {
	keys := make([]string, 0, len(items))
	for key := range items {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
