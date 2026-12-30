//go:build linux && (amd64 || arm64)

package agentclient

import (
	"context"
	"encoding/pem"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/herayafpm/heemalscan/internal/agentlink"
)

func TestValidGitURL(t *testing.T) {
	valid := []string{
		"https://github.com/herayafpm/heemalscan.git",
		"ssh://git@github.com/herayafpm/heemalscan.git",
		"https://git.example.com:8443/team/repo",
	}
	for _, raw := range valid {
		if _, ok := validGitURL(raw); !ok {
			t.Errorf("validGitURL(%q) rejected", raw)
		}
	}
	invalid := []string{
		"",
		"http://github.com/owner/repo",
		"file:///etc/passwd",
		"ext::sh -c id",
		"https://user:pass@github.com/owner/repo",
		"https://github.com/owner/../repo",
		"https://github.com/owner/repo?x=1",
		"https://github.com/owner/repo#frag",
		"https://github.com/",
		"git@github.com:owner/repo.git",
		"https://github.com/owner/ repo",
	}
	for _, raw := range invalid {
		if _, ok := validGitURL(raw); ok {
			t.Errorf("validGitURL(%q) accepted", raw)
		}
	}
}

func TestPrepareGitTreeMakesCloneReadable(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "src")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "fixture.php")
	if err := os.WriteFile(file, []byte("<?php echo 1;\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := prepareGitTree(root); err != nil {
		t.Fatal(err)
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	fileInfo, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0755 || fileInfo.Mode().Perm() != 0644 {
		t.Fatalf("modes = %o %o, want 755 644", dirInfo.Mode().Perm(), fileInfo.Mode().Perm())
	}
	if got := shellQuote("a'b"); got != `'a'"'"'b'` {
		t.Fatalf("shellQuote() = %q", got)
	}
}

func mustOutput(t *testing.T, directory string, name string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = directory
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s %v: %v", name, args, err)
	}
	return output
}

func TestCloneGitRepositoryHardened(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary unavailable")
	}
	root := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=fixture", "GIT_AUTHOR_EMAIL=fixture@example.invalid",
			"GIT_COMMITTER_NAME=fixture", "GIT_COMMITTER_EMAIL=fixture@example.invalid")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, output)
		}
	}
	run("init", "-q", "-b", "main", "src")
	if err := os.WriteFile(filepath.Join(root, "src", "fixture.php"),
		[]byte("<?php echo $_GET['x'];\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(root, "src", "escape")); err != nil {
		t.Fatal(err)
	}
	run("-C", "src", "add", "fixture.php", "escape")
	run("-C", "src", "commit", "-q", "-m", "fixture")
	run("clone", "-q", "--bare", "src", "repo.git")
	execPath := strings.TrimSpace(string(mustOutput(t, root, "git", "--exec-path")))
	backend := filepath.Join(execPath, "git-http-backend")
	if _, err := os.Stat(backend); err != nil {
		t.Skip("git-http-backend unavailable")
	}
	handler := &cgi.Handler{
		Path: backend,
		Env: []string{
			"GIT_PROJECT_ROOT=" + root,
			"GIT_HTTP_EXPORT_ALL=1",
			"PATH=" + os.Getenv("PATH"),
		},
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	certFile := filepath.Join(root, "ca.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: server.Certificate().Raw,
	}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HEEMALSCAN_GIT_CAINFO", certFile)
	scanner := &Scanner{}
	checkout, commit, cleanup, err := scanner.cloneGitRepository(context.Background(), agentlink.GitScanLease{
		URL: server.URL + "/repo.git", Ref: "main", AllowPrivate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if cleanup != nil {
		defer cleanup()
	}
	if len(commit) != 40 || strings.Trim(commit, "0123456789abcdef") != "" {
		t.Fatalf("commit = %q", commit)
	}
	info, err := os.Lstat(filepath.Join(checkout, "escape"))
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("symlink was not materialized as regular file: %v %v", info, err)
	}
	content, err := os.ReadFile(filepath.Join(checkout, "escape"))
	if err != nil || strings.TrimSpace(string(content)) != "/etc/passwd" {
		t.Fatalf("escaped symlink content = %q, %v", content, err)
	}
	if _, err := os.Stat(filepath.Join(checkout, ".git")); err != nil {
		t.Fatalf("clone missing .git directory: %v", err)
	}
	cleanup()
	if _, err := os.Stat(checkout); !os.IsNotExist(err) {
		t.Fatalf("cleanup left checkout: %v", err)
	}
}
