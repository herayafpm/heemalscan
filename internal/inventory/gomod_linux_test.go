package inventory

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/targetpath"
)

func TestGoModuleInventory(t *testing.T) {
	root := t.TempDir()
	mod := `module example.com/app

go 1.27

require github.com/alpha/beta v1.4.0

require (
	golang.org/x/text v0.45.0 // indirect
	example.com/local v0.0.0
	example.com/forked v1.0.0
	example.com/bad vnot-a-version
)

replace example.com/local => ../local
replace example.com/forked => github.com/fork/forked v1.2.0
`
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte(mod), 0644); err != nil {
		t.Fatal(err)
	}
	fd, _, err := targetpath.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	result := Collect(int(fd.Fd()), nil, "")
	for _, want := range []struct{ name, version, kind string }{
		{"github.com/alpha/beta", "v1.4.0", "direct"},
		{"golang.org/x/text", "v0.45.0", "transitive"},
		{"github.com/fork/forked", "v1.2.0", "direct"},
	} {
		if !slices.ContainsFunc(result.Components, func(c agentlink.Component) bool {
			return c.Ecosystem == "Go" && c.Name == want.name && c.Version == want.version &&
				c.Source == "declared" && c.Kind == want.kind && c.Location == "go.mod"
		}) {
			t.Errorf("missing Go component %+v in %+v", want, result)
		}
	}
	if len(result.Components) != 3 || result.Coverage != "partial" {
		t.Fatalf("unexpected Go inventory: %+v", result)
	}
	for _, code := range []string{"local_dependency", "unpinned_version"} {
		if !slices.Contains(result.Issues, code) {
			t.Errorf("missing Go inventory issue %s in %+v", code, result.Issues)
		}
	}
}
