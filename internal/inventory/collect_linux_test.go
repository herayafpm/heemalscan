package inventory

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/targetpath"
)

func TestProjectInventorySeparatesExactEvidence(t *testing.T) {
	root := t.TempDir()
	hash := strings.Repeat("a", 64)
	for file, data := range map[string]string{
		"composer.json":                                `{"require":{"vendor/main":"^1.0","php":">=8.2"}}`,
		"composer.lock":                                `{"packages":[{"name":"vendor/main","version":"v1.3.0"},{"name":"vendor/helper","version":"2.1.0"},{"name":"vendor/local","version":"3.0.0","dist":{"type":"path"}}],"packages-dev":[]}`,
		"vendor/composer/installed.json":               `{"packages":[{"name":"vendor/main","version":"v1.2.0"}]}`,
		"frontend/package.json":                        `{"dependencies":{"@demo/app":"^3.0.0"},"engines":{"node":"22.22.1"},"scripts":{"postinstall":"unused project data"}}`,
		"frontend/package-lock.json":                   `{"lockfileVersion":3,"packages":{"":{"name":"project","version":"1.0.0"},"node_modules/@demo/app":{"version":"3.2.0"},"node_modules/@demo/app/node_modules/dep":{"version":"4.0.0"},"node_modules/local":{"link":true,"resolved":"../private"}}}`,
		"frontend/node_modules/@demo/app/package.json": `{"name":"@demo/app","version":"3.1.0"}`,
		"frontend/node_modules/@demo/app/node_modules/dep/package.json":                   `{"name":"dep","version":"4.0.1"}`,
		"backend/requirements.txt":                                                        "Demo_Python==1.2.3  \\\n --hash=sha256:" + hash + "\nLoose>=2.0\nCond==1.0; os_name=='posix'\n-r other.txt\nWildcard==1.*\n",
		"backend/.venv/lib/python3.12/site-packages/demo_python-1.2.2.dist-info/METADATA": "Metadata-Version: 2.4\nName: Demo_Python\nVersion: 1.2.2\n\nfixture body",
		"old/package-lock.json":                                                           `{"lockfileVersion":1,"dependencies":{"old":{"version":"1.0.0","dependencies":{"nested":{"version":"2.0.0"}}}}}`,
		"excluded/requirements.txt":                                                       "not-visible==1.2.3\n",
	} {
		path := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	outside := filepath.Join(t.TempDir(), "requirements.txt")
	if err := os.WriteFile(outside, []byte("outside-scope==1.0.0"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "requirements-link.txt")); err != nil {
		t.Fatal(err)
	}
	fd, _, err := targetpath.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	result := Collect(int(fd.Fd()), []string{"excluded"}, "")
	for _, want := range []struct{ ecosystem, name, version, source, kind string }{
		{"Packagist", "vendor/main", "v1.3.0", "declared", "direct"},
		{"Packagist", "vendor/main", "v1.2.0", "installed", "direct"},
		{"Packagist", "vendor/helper", "2.1.0", "declared", "transitive"},
		{"npm", "@demo/app", "3.2.0", "declared", "direct"},
		{"npm", "@demo/app", "3.1.0", "installed", "direct"},
		{"npm", "dep", "4.0.0", "declared", "transitive"},
		{"npm", "dep", "4.0.1", "installed", "transitive"},
		{"npm", "old", "1.0.0", "declared", "unknown"},
		{"npm", "nested", "2.0.0", "declared", "transitive"},
		{"PyPI", "demo-python", "1.2.3", "declared", "unknown"},
		{"PyPI", "demo-python", "1.2.2", "installed", "unknown"},
		{"node", "node", "22.22.1", "declared", "runtime"},
	} {
		if !slices.ContainsFunc(result.Components, func(c agentlink.Component) bool {
			return c.Ecosystem == want.ecosystem && c.Name == want.name && c.Version == want.version && c.Source == want.source && c.Kind == want.kind
		}) {
			t.Errorf("missing component %+v in %+v", want, result)
		}
	}
	if len(result.Components) != 12 || result.Coverage != "partial" {
		t.Fatalf("unsupported or unsafe sources produced components: %+v", result)
	}
	for _, code := range []string{"local_dependency", "unpinned_version", "conditional_requirement", "runtime_constraint", "requirements_include", "unsafe_metadata"} {
		if !slices.Contains(result.Issues, code) {
			t.Errorf("missing coverage reason %s in %+v", code, result.Issues)
		}
	}
}
