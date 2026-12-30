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
		"cargo/Cargo.lock": `[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "local-crate"
version = "0.1.0"
`,
		"nuget/packages.lock.json": `{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"13.0.3"},"Trans.Dep":{"type":"Transitive","resolved":"2.0.0"},"Local.Project":{"type":"Project","resolved":"1.0.0"}}}}`,
		"maven/pom.xml": `<project><dependencies>
<dependency><groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId><version>3.14.0</version></dependency>
<dependency><groupId>org.example</groupId><artifactId>test-only</artifactId><version>1.0.0</version><scope>test</scope></dependency>
<dependency><groupId>org.example</groupId><artifactId>unresolved</artifactId><version>${prop.version}</version></dependency>
</dependencies></project>`,
		"gradle/gradle.lockfile": "# fixture\ncom.google.guava:guava:33.0.0-jre=compileClasspath\n",
		"ruby/Gemfile.lock":      "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.0)\n    nokogiri (1.16.0-x86_64-linux)\n      racc (~> 1.4)\n\nPATH\n  remote: .\n  specs:\n    local_gem (0.1.0)\n\nPLATFORMS\n  ruby\n",
		"swift/Package.resolved": `{"pins":[{"identity":"swift-nio","kind":"remoteSourceControl","location":"https://github.com/apple/swift-nio.git","state":{"revision":"abc","version":"2.65.0"}},{"identity":"local","kind":"localSourceControl","location":"file:///tmp/local","state":{"version":"1.0.0"}}],"version":2}`,
		"dart/pubspec.lock":      "packages:\n  http:\n    dependency: \"direct main\"\n    description:\n      name: http\n      sha256: abc\n      url: \"https://pub.dev\"\n    source: hosted\n    version: \"1.2.2\"\n  meta:\n    dependency: transitive\n    description:\n      name: meta\n      url: \"https://pub.dev\"\n    source: hosted\n    version: \"1.11.0\"\n  local_pkg:\n    dependency: \"direct overridden\"\n    description:\n      path: \"../local\"\n    source: path\n    version: \"0.1.0\"\nsdks:\n  dart: \">=3.0.0 <4.0.0\"\n",
		"elixir/mix.lock":        "%{\n  \"castore\": {:hex, :castore, \"1.0.5\", \"sha256\", [:mix], [], \"hexpm\", \"hash\"},\n  \"local_dep\": {:path, \"../local\"},\n  \"phoenix\": {:hex, :phoenix, \"1.7.10\", \"sha256\", [:mix], [], \"hexpm\", \"hash\"}\n}\n",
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
		{"crates.io", "serde", "1.0.200", "cargo/Cargo.lock", "unknown"},
		{"NuGet", "newtonsoft.json", "13.0.3", "nuget/packages.lock.json", "direct"},
		{"NuGet", "trans.dep", "2.0.0", "nuget/packages.lock.json", "transitive"},
		{"Maven", "org.apache.commons:commons-lang3", "3.14.0", "maven/pom.xml", "direct"},
		{"Maven", "com.google.guava:guava", "33.0.0-jre", "gradle/gradle.lockfile", "unknown"},
		{"RubyGems", "rack", "3.0.0", "ruby/Gemfile.lock", "unknown"},
		{"RubyGems", "nokogiri", "1.16.0", "ruby/Gemfile.lock", "unknown"},
		{"SwiftURL", "github.com/apple/swift-nio", "2.65.0", "swift/Package.resolved", "unknown"},
		{"Pub", "http", "1.2.2", "dart/pubspec.lock", "direct"},
		{"Pub", "meta", "1.11.0", "dart/pubspec.lock", "transitive"},
		{"Hex", "castore", "1.0.5", "elixir/mix.lock", "unknown"},
		{"Hex", "phoenix", "1.7.10", "elixir/mix.lock", "unknown"},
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
	for _, name := range []string{"editable-pkg", "local-crate", "local.project", "test-only", "unresolved", "local_gem", "racc",
		"file:///tmp/local", "local_pkg", "local_dep"} {
		if slices.ContainsFunc(result.Components, func(c agentlink.Component) bool {
			return c.Name == name
		}) {
			t.Errorf("local/unsupported package %s was included: %+v", name, result.Components)
		}
	}
	if !slices.Contains(result.Issues, "unpinned_version") {
		t.Errorf("unresolved Maven version did not report unpinned_version: %+v", result.Issues)
	}
}
