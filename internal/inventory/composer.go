package inventory

import (
	"bytes"
	"strings"
)

type composerManifest struct {
	Require    map[string]string `json:"require"`
	RequireDev map[string]string `json:"require-dev"`
	Config     struct {
		Platform map[string]any `json:"platform"`
		Vendor   string         `json:"vendor-dir"`
	} `json:"config"`
}

type composerPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Dist    struct {
		Type string `json:"type"`
	} `json:"dist"`
}

type composerPackages struct {
	Packages    []composerPackage `json:"packages"`
	Development []composerPackage `json:"packages-dev"`
}

func (c *collector) composerProject(data []byte, location string) map[string]bool {
	var manifest *composerManifest
	if !c.decode(data, &manifest) || manifest == nil {
		c.issue("invalid_metadata")
		return nil
	}
	direct := make(map[string]bool)
	for _, deps := range []map[string]string{manifest.Require, manifest.RequireDev} {
		for name := range deps {
			if composerName.MatchString(name) {
				direct[name] = true
			}
		}
	}
	if manifest.Config.Vendor != "" && manifest.Config.Vendor != "vendor" {
		c.issue("unsupported_format")
	}
	// A platform override describes dependency resolution. It must not be used as host evidence.
	if _, overridden := manifest.Config.Platform["php"]; overridden {
		c.issue("runtime_constraint")
	}
	if php, ok := manifest.Require["php"]; ok {
		c.runtime("php", strings.TrimSpace(php), location)
	}
	return direct
}

func (c *collector) composer(data []byte, source, location string, direct map[string]bool) {
	var manifest composerPackages
	if source == "installed" && bytes.HasPrefix(bytes.TrimSpace(data), []byte("[")) {
		if !c.decode(data, &manifest.Packages) {
			return
		}
	} else if !c.decode(data, &manifest) {
		return
	}
	if manifest.Packages == nil && manifest.Development == nil {
		c.issue("invalid_metadata")
		return
	}
	for _, packages := range [][]composerPackage{manifest.Packages, manifest.Development} {
		for _, pkg := range packages {
			if pkg.Dist.Type == "path" {
				c.issue("local_dependency")
			} else if !composerVersion.MatchString(pkg.Version) {
				c.issue("unpinned_version")
			} else {
				c.add("Packagist", pkg.Name, pkg.Version, source, location, dependencyKind(direct, pkg.Name))
			}
		}
	}
}
