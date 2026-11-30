package inventory

import (
	"cmp"
	"path"
	"slices"
	"strings"
)

const MaxImagePackages = 512

type ImagePackage struct {
	Ecosystem    string `json:"ecosystem"`
	Name         string `json:"name"`
	Version      string `json:"version"`
	Architecture string `json:"architecture,omitempty"`
}

type ImageInventory struct {
	Coverage string         `json:"coverage"`
	Issues   []string       `json:"issues"`
	Packages []ImagePackage `json:"packages"`
}

type ImageMetadata struct {
	Kind          string
	Data          []byte
	CanonicalLink bool
}

// ImageMetadataKind recognizes installed-package records without consulting the
// host filesystem or executing package managers inside the image.
func ImageMetadataKind(file string) string {
	switch file {
	case ImageEtcOSRelease, ImageUsrOSRelease, ImageDpkgStatus:
		return file
	}
	dir := path.Dir(file)
	switch path.Base(file) {
	case "installed.json":
		if dir == "vendor/composer" || strings.HasSuffix(dir, "/vendor/composer") {
			return "Packagist"
		}
	case "package.json":
		parent := path.Dir(dir)
		name := path.Base(dir)
		if scope := path.Base(parent); strings.HasPrefix(scope, "@") {
			name, parent = scope+"/"+name, path.Dir(parent)
		}
		if path.Base(parent) == "node_modules" && !strings.HasPrefix(path.Base(dir), ".") && validNPMName(name) {
			return "npm"
		}
	case "METADATA":
		site := path.Base(path.Dir(dir))
		if (site == "site-packages" || site == "dist-packages") && strings.HasSuffix(path.Base(dir), ".dist-info") {
			return "PyPI"
		}
	}
	return ""
}

func ImagePackages(files []ImageMetadata, issues ...string) ImageInventory {
	collected := newCollector()
	// The archive never publishes paths or raw package metadata.
	const location = "image"
	for _, issue := range issues {
		collected.issue(issue)
	}
	for _, file := range files {
		switch file.Kind {
		case "Packagist":
			collected.composer(file.Data, "installed", location, nil)
		case "PyPI":
			collected.distInfo(file.Data, location)
		case "npm":
			var pkg npmManifest
			if collected.decode(file.Data, &pkg) {
				if pkg.Private {
					collected.issue("local_dependency")
				} else {
					collected.add("npm", pkg.Name, pkg.Version, "installed", location, "unknown")
				}
			}
		}
	}
	ubuntu, issue := ubuntuImagePackages(files)
	if issue != "" {
		collected.issue(issue)
	}
	if len(collected.result.Components)+len(ubuntu) > MaxImagePackages {
		collected.issue("component_limit")
	}
	if len(collected.result.Components) == 0 && len(ubuntu) == 0 && len(collected.result.Issues) == 0 {
		collected.issue("no_supported_metadata")
	}
	result := ImageInventory{Coverage: collected.result.Coverage, Issues: collected.result.Issues, Packages: []ImagePackage{}}
	for _, item := range collected.result.Components[:min(MaxImagePackages, len(collected.result.Components))] {
		result.Packages = append(result.Packages, ImagePackage{Ecosystem: item.Ecosystem, Name: item.Name, Version: item.Version})
	}
	result.Packages = append(result.Packages, ubuntu[:min(MaxImagePackages-len(result.Packages), len(ubuntu))]...)
	slices.SortFunc(result.Packages, func(a, b ImagePackage) int {
		return cmp.Or(cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version), cmp.Compare(a.Architecture, b.Architecture))
	})
	return result
}
