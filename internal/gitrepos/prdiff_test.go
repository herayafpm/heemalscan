package gitrepos

import (
	"strings"
	"testing"
)

func TestPRDiffIndexOnlyAllowsHunkLines(t *testing.T) {
	diff := []byte("diff --git a/app.php b/app.php\n" +
		"index 111..222 100644\n" +
		"--- a/app.php\n" +
		"+++ b/app.php\n" +
		"@@ -10,3 +10,4 @@ function demo()\n" +
		" context\n" +
		"-old line\n" +
		"+new line\n" +
		"+second new line\n" +
		" tail\n" +
		"@@ -40,2 +41,2 @@\n" +
		"-deleted\n" +
		"+replacement\n" +
		" context2\n")
	index := parseUnifiedDiff(diff)
	position, ok := index.position("app.php", 11)
	if !ok || position.Old || position.LineType != "ADDED" || position.Line != 11 {
		t.Fatalf("added line position = %+v, %v", position, ok)
	}
	position, ok = index.position("app.php", 10)
	if !ok || position.Old || position.LineType != "CONTEXT" {
		t.Fatalf("context line position = %+v, %v", position, ok)
	}
	removed, ok := index.oldLines["app.php"][11]
	if !ok || !removed.Old || removed.LineType != "REMOVED" {
		t.Fatalf("removed line index = %+v, %v", removed, ok)
	}
	if _, ok := index.position("app.php", 25); ok {
		t.Fatal("line outside diff hunks was accepted")
	}
	if _, ok := index.position("other.php", 11); ok {
		t.Fatal("file outside diff was accepted")
	}
}

func TestPRDiffIndexDeletedFileUsesOldSide(t *testing.T) {
	diff := []byte("diff --git a/legacy.php b/legacy.php\n" +
		"deleted file mode 100644\n" +
		"--- a/legacy.php\n" +
		"+++ /dev/null\n" +
		"@@ -1,2 +0,0 @@\n" +
		"-first line\n" +
		"-second line\n")
	index := parseUnifiedDiff(diff)
	position, ok := index.position("legacy.php", 1)
	if !ok || !position.Old || position.LineType != "REMOVED" || position.Line != 1 {
		t.Fatalf("deleted file position = %+v, %v", position, ok)
	}
	if _, ok := index.newLines["legacy.php"]; ok {
		t.Fatal("deleted file was indexed on the new side")
	}
}

func TestPRDiffSuggestedLockfileLine(t *testing.T) {
	diff := []byte("diff --git a/package-lock.json b/package-lock.json\n" +
		"--- a/package-lock.json\n+++ b/package-lock.json\n@@ -1 +1 @@\n" +
		`+{"node_modules/@demo/pkg":{"version":"1.2.3"}}` + "\n")
	index := parseUnifiedDiff(diff)
	finding := gitPRFinding{
		Path: "package-lock.json", Line: 1, PackageName: "@demo/pkg", PackageVersion: "1.2.3", FixedVersion: "1.2.4",
	}
	position, ok, replacement := index.suggestionPosition(finding)
	if !ok || position.Line != 1 || !strings.Contains(replacement, `"1.2.4"`) || strings.Contains(replacement, `"1.2.3"`) {
		t.Fatalf("suggestionPosition = %+v ok=%v replacement=%q", position, ok, replacement)
	}
	finding.PackageName = "absent-package"
	position, ok, replacement = index.suggestionPosition(finding)
	if !ok || position.Line != 1 || replacement != "" {
		t.Fatalf("fallback suggestionPosition = %+v ok=%v replacement=%q", position, ok, replacement)
	}
}

func TestVulnerabilityFixSuggestion(t *testing.T) {
	cases := []struct {
		ecosystem, name, version, fixed, want string
	}{
		{"RubyGems", "rack", "2.2.0", "2.2.1", "bundle update rack (target 2.2.1 or later)"},
		{"Go", "example.com/mod", "1.0.0", "1.1.0", "go get example.com/mod@v1.1.0"},
		{"NuGet", "newtonsoft.json", "12.0.1", "13.0.1", "dotnet add package newtonsoft.json --version 13.0.1"},
		{"Maven", "org.example:core", "1.0", "1.1", "update the org.example:core version to 1.1 in the Maven build file"},
		{"SwiftURL", "github.com/apple/swift-nio", "2.0.0", "2.1.0", "swift package update"},
		{"Hex", "castore", "1.0.0", "1.0.1", "mix deps.update castore"},
		{"npm", "demo", "1.0.0", "", "Review the advisory and upgrade `demo` from `1.0.0` to a fixed release."},
	}
	for _, tt := range cases {
		got := vulnerabilityFixSuggestion(tt.ecosystem, tt.name, tt.version, tt.fixed)
		if !strings.Contains(got, tt.want) || (!strings.Contains(got, tt.fixed) && tt.fixed != "") {
			t.Fatalf("suggestion(%s) = %q, want substring %q", tt.ecosystem, got, tt.want)
		}
	}
}

func TestPRDiffIndexGitLabAndBitbucketSegments(t *testing.T) {
	gitlab := parseUnifiedHunk("@@ -1 +1,2 @@\n+one\n+two", "Gemfile.lock", "Gemfile.lock")
	position, ok := gitlab.position("Gemfile.lock", 2)
	if !ok || position.Old || position.Line != 2 {
		t.Fatalf("gitlab hunk position = %+v, %v", position, ok)
	}
	data := []byte(`{"diffs":[{"source":{"toString":"feature.php"},"destination":{"toString":"feature.php"},` +
		`"hunks":[{"segments":[{"type":"REMOVED","lines":[{"source":7}]},` +
		`{"type":"ADDED","lines":[{"destination":8}]}]}]}]}`)
	bbs, err := parseBitbucketServerDiff(data)
	if err != nil {
		t.Fatal(err)
	}
	if position, ok := bbs.position("feature.php", 8); !ok || position.Old || position.LineType != "ADDED" {
		t.Fatalf("bitbucket server added position = %+v, %v", position, ok)
	}
	if position, ok := bbs.position("feature.php", 7); !ok || !position.Old || position.LineType != "REMOVED" {
		t.Fatalf("bitbucket server removed position = %+v, %v", position, ok)
	}
}
