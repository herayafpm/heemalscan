package inventory

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/targetpath"
)

func TestAdditionalLockfileParsers(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"web/package.json": `{"dependencies":{"@demo/yarn":"^1.0.0","@demo/pnpm":"^3.0.0"}}`,
		"web/yarn.lock": `# yarn lockfile v1
"@demo/yarn@^1.0.0":
  version "1.2.3"
  resolved "https://registry.example.invalid/yarn-1.2.3.tgz"
"yarn-transitive@^2.0.0":
  version "2.0.1"
`,
		"pnpm/package.json": `{"dependencies":{"@demo/pnpm":"^3.0.0"}}`,
		"pnpm/pnpm-lock.yaml": `lockfileVersion: '9.0'
packages:
  '@demo/pnpm@3.0.0':
    resolution: {integrity: sha512-fixture}
  pnpm-transitive@4.0.1:
    resolution: {integrity: sha512-fixture}
`,
		"python/Pipfile.lock": `{"default":{"Demo_Pip":{"version":"==1.4.0"}},"develop":{"dev-tool":{"version":"==2.0.0"}}}`,
		"poetry/poetry.lock": `[[package]]
name = "poetry_pkg"
version = "1.5.0"

[[package]]
name = "editable_pkg"
version = "1.0.0"
source = { editable = "." }
`,
		"uv/uv.lock": `version = 1
[[package]]
name = "uv-pkg"
version = "2.1.0"
source = { registry = "https://pypi.org/simple" }
`,
	}
	for file, data := range files {
		target := filepath.Join(root, filepath.FromSlash(file))
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	fd, _, err := targetpath.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	result := Collect(int(fd.Fd()), nil, "")
	for _, want := range []struct{ ecosystem, name, version, location, kind string }{
		{"npm", "@demo/yarn", "1.2.3", "web/yarn.lock", "direct"},
		{"npm", "yarn-transitive", "2.0.1", "web/yarn.lock", "transitive"},
		{"npm", "@demo/pnpm", "3.0.0", "pnpm/pnpm-lock.yaml", "direct"},
		{"npm", "pnpm-transitive", "4.0.1", "pnpm/pnpm-lock.yaml", "transitive"},
		{"PyPI", "demo-pip", "1.4.0", "python/Pipfile.lock", "unknown"},
		{"PyPI", "dev-tool", "2.0.0", "python/Pipfile.lock", "unknown"},
		{"PyPI", "poetry-pkg", "1.5.0", "poetry/poetry.lock", "unknown"},
		{"PyPI", "uv-pkg", "2.1.0", "uv/uv.lock", "unknown"},
	} {
		if !slices.ContainsFunc(result.Components, func(c agentlink.Component) bool {
			return c.Ecosystem == want.ecosystem && c.Name == want.name && c.Version == want.version &&
				c.Location == want.location && c.Kind == want.kind
		}) {
			t.Errorf("missing component %+v in %+v", want, result)
		}
	}
	if !slices.Contains(result.Issues, "local_dependency") {
		t.Errorf("editable poetry package did not report local_dependency: %+v", result.Issues)
	}
	if slices.ContainsFunc(result.Components, func(c agentlink.Component) bool {
		return c.Name == "editable-pkg"
	}) {
		t.Errorf("local editable package was included: %+v", result.Components)
	}
}
