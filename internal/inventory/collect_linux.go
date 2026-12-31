package inventory

import (
	"errors"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"github.com/herayafpm/heemalscan/internal/targetwatch"
	"golang.org/x/sys/unix"
)

const (
	maxMetadataBytes = 2 << 20
	maxReadBytes     = 40 << 20
	maxEntries       = 50000
	maxDepth         = 20
)

type projectTree struct {
	*collector
	root       int
	exclude    []string
	entries    int
	bytes      int64
	discovered bool
}

func Collect(root int, exclusions []string, environment string) agentlink.Inventory {
	t := projectTree{collector: newCollector(), root: root, exclude: exclusions}
	t.walkProject("", 0, environment)
	if environment != "" {
		t.pythonEnvironment(environment, true)
	}
	if !t.discovered {
		t.issue("no_supported_metadata")
	}
	slices.Sort(t.result.Issues)
	slices.SortFunc(t.result.Components, compareComponents)
	return t.result
}

func compareComponents(a, b agentlink.Component) int {
	for _, keys := range [][2]string{{a.Ecosystem, b.Ecosystem}, {a.Name, b.Name}, {a.Version, b.Version},
		{a.Source, b.Source}, {a.Location, b.Location}, {a.Kind, b.Kind}} {
		if order := strings.Compare(keys[0], keys[1]); order != 0 {
			return order
		}
	}
	return 0
}

func (t *projectTree) children(relative string, optional bool, accept func(os.DirEntry)) {
	if relative != "" && targetwatch.Excluded(t.exclude, relative) {
		if !optional {
			t.issue("excluded_metadata")
		}
		return
	}
	dir, err := targetpath.OpenDirectory(t.root, relative)
	if err != nil {
		if !optional || !errors.Is(err, os.ErrNotExist) {
			t.readIssue(err)
		}
		return
	}
	defer dir.Close()
	for t.entries < maxEntries {
		batch, readErr := dir.ReadDir(64)
		for _, item := range batch {
			t.entries++
			if t.entries > maxEntries {
				t.issue("discovery_limit")
				return
			}
			accept(item)
		}
		if readErr != nil {
			if readErr != io.EOF {
				t.readIssue(readErr)
			}
			return
		}
	}
	t.issue("discovery_limit")
}

func (t *projectTree) metadata(file string, optional bool) []byte {
	if targetwatch.Excluded(t.exclude, file) {
		t.issue("excluded_metadata")
		return nil
	}
	if !targetpath.Relative(file) || len(file) > maxEvidencePath {
		t.issue("metadata_limit")
		return nil
	}
	input, err := targetpath.OpenRegular(t.root, file)
	if err != nil {
		if !optional || !errors.Is(err, os.ErrNotExist) {
			t.readIssue(err)
		}
		return nil
	}
	defer input.Close()
	if input.Size() > maxMetadataBytes || input.Size() > maxReadBytes-t.bytes {
		t.issue("metadata_limit")
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(input, input.Size()+1))
	t.bytes += int64(len(data))
	if err != nil {
		t.readIssue(err)
		return nil
	}
	if int64(len(data)) != input.Size() || !input.Unchanged(t.root, file) {
		t.issue("metadata_changed")
		return nil
	}
	return data
}

func (t *projectTree) readIssue(err error) {
	switch {
	case errors.Is(err, targetpath.ErrUnsafeFile), errors.Is(err, unix.ELOOP), errors.Is(err, unix.EXDEV):
		t.issue("unsafe_metadata")
	default:
		t.issue("metadata_unavailable")
	}
}

func (t *projectTree) walkProject(relative string, depth int, environment string) {
	if depth > maxDepth || t.entries >= maxEntries {
		t.issue("discovery_limit")
		return
	}
	var nested, requirements []string
	markers := map[string]bool{}
	t.children(relative, false, func(entry os.DirEntry) {
		name := entry.Name()
		child := path.Join(relative, name)
		if !targetpath.Relative(child) {
			t.issue("unsafe_metadata")
			return
		}
		if targetwatch.Excluded(t.exclude, child) {
			if isInventoryInput(name) || requirementsName(name) {
				t.issue("excluded_metadata")
			}
			return
		}
		switch {
		case requirementsName(name):
			requirements = append(requirements, child)
		case isInventoryInput(name):
			markers[name] = true
		case entry.IsDir() && child != environment && !strings.HasPrefix(name, ".") && name != "venv":
			nested = append(nested, child)
		}
	})
	t.project(relative, markers, requirements, environment)
	slices.Sort(nested)
	for _, sub := range nested {
		if t.entries >= maxEntries {
			t.issue("discovery_limit")
			break
		}
		t.walkProject(sub, depth+1, environment)
	}
}

func isInventoryInput(name string) bool {
	return slices.Contains([]string{
		"composer.json", "composer.lock", "vendor", "go.mod", "package.json", "package-lock.json", "npm-shrinkwrap.json",
		"node_modules", ".venv", ".python-version", "yarn.lock", "pnpm-lock.yaml",
		"pyproject.toml", "requirements.in", "Pipfile", "Pipfile.lock", "poetry.lock", "pdm.lock", "uv.lock",
		"Cargo.lock", "packages.lock.json", "pom.xml", "gradle.lockfile", "libs.versions.toml",
		"Gemfile.lock", "Package.resolved", "pubspec.lock", "mix.lock",
	}, name)
}

func (t *projectTree) project(dir string, markers map[string]bool, requirements []string, environment string) {
	var composerDirect, npmDirect map[string]bool
	phpManifest := path.Join(dir, "composer.json")
	if markers["composer.json"] {
		t.discovered = true
		if data := t.metadata(phpManifest, false); data != nil {
			composerDirect = t.composerProject(data, phpManifest)
		}
		if !markers["composer.lock"] && len(composerDirect) != 0 {
			t.issue("unpinned_version")
		}
	}
	if markers["composer.lock"] {
		t.discovered = true
		name := path.Join(dir, "composer.lock")
		if data := t.metadata(name, false); data != nil {
			t.composer(data, "declared", name, composerDirect)
		}
	}
	if markers["vendor"] {
		name := path.Join(dir, "vendor", "composer", "installed.json")
		if data := t.metadata(name, true); data != nil {
			t.discovered = true
			t.composer(data, "installed", name, composerDirect)
		} else if php := path.Join(dir, "vendor", "composer", "installed.php"); !targetwatch.Excluded(t.exclude, php) &&
			targetpath.CheckRegular(t.root, php) == nil {
			t.discovered = true
			t.issue("unsupported_format")
		}
	}
	if markers["go.mod"] {
		t.discovered = true
		name := path.Join(dir, "go.mod")
		if data := t.metadata(name, false); data != nil {
			t.goMod(data, name)
		}
	}
	jsManifest := path.Join(dir, "package.json")
	if markers["package.json"] {
		t.discovered = true
		if data := t.metadata(jsManifest, false); data != nil {
			npmDirect = t.npmProject(data, jsManifest)
		}
		if !markers["package-lock.json"] && !markers["npm-shrinkwrap.json"] &&
			!markers["yarn.lock"] && !markers["pnpm-lock.yaml"] && len(npmDirect) != 0 {
			t.issue("unpinned_version")
		}
	}
	lock := "package-lock.json"
	if markers["npm-shrinkwrap.json"] {
		lock = "npm-shrinkwrap.json"
	}
	if markers[lock] {
		t.discovered = true
		name := path.Join(dir, lock)
		if data := t.metadata(name, false); data != nil {
			t.npm(data, name, npmDirect)
		}
	}
	if markers["yarn.lock"] {
		t.discovered = true
		name := path.Join(dir, "yarn.lock")
		if data := t.metadata(name, false); data != nil {
			t.yarnLock(data, name, npmDirect)
		}
	}
	if markers["pnpm-lock.yaml"] {
		t.discovered = true
		name := path.Join(dir, "pnpm-lock.yaml")
		if data := t.metadata(name, false); data != nil {
			t.pnpmLock(data, name, npmDirect)
		}
	}
	if markers["node_modules"] {
		t.discovered = true
		t.nodeModules(path.Join(dir, "node_modules"), npmDirect, 0, false)
	}
	slices.Sort(requirements)
	for _, name := range requirements {
		t.discovered = true
		if data := t.metadata(name, false); data != nil {
			t.requirements(data, name)
		}
	}
	if markers[".python-version"] {
		t.discovered = true
		name := path.Join(dir, ".python-version")
		if data := t.metadata(name, false); data != nil {
			t.runtime("python", strings.TrimSpace(string(data)), name)
		}
	}
	if markers[".venv"] && environment == "" {
		t.pythonEnvironment(path.Join(dir, ".venv"), false)
	}
	for _, item := range []struct {
		marker, file string
		parse        func([]byte, string)
	}{
		{"Pipfile.lock", "Pipfile.lock", t.pipfileLock},
		{"poetry.lock", "poetry.lock", t.pythonLock},
		{"pdm.lock", "pdm.lock", t.pythonLock},
		{"uv.lock", "uv.lock", t.pythonLock},
	} {
		if !markers[item.marker] {
			continue
		}
		t.discovered = true
		name := path.Join(dir, item.file)
		if data := t.metadata(name, false); data != nil {
			item.parse(data, name)
		}
	}
	for _, item := range []struct {
		marker string
		parse  func([]byte, string)
	}{
		{"Cargo.lock", t.cargoLock},
		{"packages.lock.json", t.nugetLock},
		{"pom.xml", t.mavenPom},
		{"gradle.lockfile", t.gradleLockfile},
		{"libs.versions.toml", t.versionCatalog},
		{"Gemfile.lock", t.bundlerLock},
		{"Package.resolved", t.swiftResolved},
		{"pubspec.lock", t.pubLock},
		{"mix.lock", t.hexLock},
	} {
		if !markers[item.marker] {
			continue
		}
		t.discovered = true
		name := path.Join(dir, item.marker)
		if data := t.metadata(name, false); data != nil {
			item.parse(data, name)
		}
	}
	if markers["Pipfile"] {
		t.issue("unsupported_format")
	}
	if (markers["pyproject.toml"] || markers["requirements.in"]) && len(requirements) == 0 {
		t.issue("unsupported_format")
	}
}

func (t *projectTree) nodeModules(dir string, direct map[string]bool, depth int, optional bool) {
	if depth > maxDepth {
		t.issue("discovery_limit")
		return
	}
	t.children(dir, optional, func(entry os.DirEntry) {
		name := entry.Name()
		location := path.Join(dir, name)
		if strings.HasPrefix(name, ".") || targetwatch.Excluded(t.exclude, location) {
			return
		}
		if entry.Type()&os.ModeSymlink != 0 {
			t.issue("local_dependency")
			return
		}
		if !entry.IsDir() {
			return
		}
		if strings.HasPrefix(name, "@") {
			t.children(location, false, func(pkg os.DirEntry) {
				if pkg.IsDir() {
					t.installedNode(path.Join(location, pkg.Name()), name+"/"+pkg.Name(), direct, depth)
				} else if pkg.Type()&os.ModeSymlink != 0 {
					t.issue("local_dependency")
				}
			})
			return
		}
		t.installedNode(location, name, direct, depth)
	})
}

func (t *projectTree) installedNode(dir, folder string, direct map[string]bool, depth int) {
	if !validNPMName(folder) || !targetpath.Relative(dir) {
		t.issue("invalid_metadata")
		return
	}
	file := path.Join(dir, "package.json")
	if data := t.metadata(file, false); data != nil {
		var pkg npmManifest
		if t.decode(data, &pkg) {
			if pkg.Private {
				t.issue("local_dependency")
			} else {
				kind := dependencyKind(direct, folder)
				if depth > 0 {
					kind = "transitive"
				}
				t.add("npm", pkg.Name, pkg.Version, "installed", file, kind)
			}
		}
	}
	t.nodeModules(path.Join(dir, "node_modules"), direct, depth+1, true)
}

var pythonLib = regexp.MustCompile(`^python[0-9]+\.[0-9]+$`)

func (t *projectTree) pythonEnvironment(dir string, explicit bool) {
	t.discovered = true
	lib := path.Join(dir, "lib")
	found := false
	t.children(lib, false, func(runtime os.DirEntry) {
		if !pythonLib.MatchString(runtime.Name()) {
			return
		}
		found = true
		site := path.Join(lib, runtime.Name(), "site-packages")
		t.children(site, false, func(pkg os.DirEntry) {
			location := path.Join(site, pkg.Name())
			switch {
			case strings.HasSuffix(pkg.Name(), ".dist-info"):
				if targetwatch.Excluded(t.exclude, location) {
					t.issue("excluded_metadata")
					return
				}
				file := path.Join(location, "METADATA")
				if data := t.metadata(file, false); data != nil {
					t.distInfo(data, file)
				}
			case strings.HasSuffix(pkg.Name(), ".egg-info"), strings.HasSuffix(pkg.Name(), ".egg-link"):
				t.issue("unsupported_format")
			}
		})
	})
	if !found && explicit {
		t.issue("metadata_unavailable")
	}
}
