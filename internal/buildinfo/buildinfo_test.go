package buildinfo

import (
	"encoding/json"
	"runtime"
	"testing"
)

func TestCurrent(t *testing.T) {
	oldVersion, oldCommit := Version, Commit
	t.Cleanup(func() {
		Version, Commit = oldVersion, oldCommit
	})
	Version, Commit = "1.2.3", "abcdef"
	info := Current()
	if info.Version != "1.2.3" || info.Commit != "abcdef" {
		t.Fatalf("Current() = %#v", info)
	}
	if info.Go != runtime.Version() || info.OS != runtime.GOOS || info.Arch != runtime.GOARCH {
		t.Fatalf("Current() runtime fields = %#v", info)
	}
	encoded, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]string
	if err := json.Unmarshal(encoded, &object); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"version", "commit", "go", "os", "arch"} {
		if _, ok := object[key]; !ok {
			t.Errorf("JSON missing %q: %s", key, encoded)
		}
	}
}
