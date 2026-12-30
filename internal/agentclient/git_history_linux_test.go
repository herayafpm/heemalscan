//go:build linux && (amd64 || arm64)

package agentclient

import (
	"bytes"
	"context"
	"encoding/pem"
	"fmt"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/workerbox"
)

func TestParseGitHistoryCommitsLimitsDepth(t *testing.T) {
	var builder strings.Builder
	for index := 0; index < 100; index++ {
		builder.WriteString(strings.Repeat(string(rune('a'+index%6)), 40))
		builder.WriteByte('\n')
	}
	commits, truncated := parseGitHistoryCommits([]byte(builder.String()))
	if truncated || len(commits) != 100 {
		t.Fatalf("100 commits = %d truncated=%v", len(commits), truncated)
	}
	builder.WriteString(strings.Repeat("f", 40) + "\n")
	commits, truncated = parseGitHistoryCommits([]byte(builder.String()))
	if !truncated || len(commits) != 100 {
		t.Fatalf("101 commits = %d truncated=%v", len(commits), truncated)
	}
	commits, truncated = parseGitHistoryCommits([]byte("not-a-commit\n" + strings.Repeat("b", 40) + "\n"))
	if truncated || len(commits) != 1 || commits[0] != strings.Repeat("b", 40) {
		t.Fatalf("invalid lines were not skipped: %+v truncated=%v", commits, truncated)
	}
}

func TestParseGitTreeFiltersUnsafeEntries(t *testing.T) {
	oid := strings.Repeat("a", 40)
	lines := []string{
		"100644 blob " + oid + "     12\tfixture.php",
		"100644 blob " + oid + "     12\t.github/workflows/test.yml",
		"120000 blob " + oid + "      7\tlink-out",
		"160000 commit " + oid + "      -\tsubmodule",
		"100644 blob " + oid + "  99999\tlarge.bin",
		"100644 blob " + oid + "     12\t../escape.php",
		"100644 blob " + oid + "     12\t.git/config",
		"100644 blob not-an-oid    12\tbad-oid.php",
	}
	output := []byte(strings.Join(lines, "\x00") + "\x00")
	blobs, skipped := parseGitTree(output, 1024)
	if !skipped {
		t.Fatal("unsafe/large entries did not mark coverage partial")
	}
	if len(blobs) != 2 || blobs[0].path != "fixture.php" || blobs[1].path != ".github/workflows/test.yml" {
		t.Fatalf("blobs = %+v", blobs)
	}
	records := bytes.Join([][]byte{[]byte(lines[0])}, []byte{0})
	if parsed, partial := parseGitTree(records, 1024); partial || len(parsed) != 1 {
		t.Fatalf("clean tree = %+v partial=%v", parsed, partial)
	}
}

type gitTestRepo struct {
	root       string
	bare       string
	commits    []string
	head       string
	markerPath string
}

func TestGitHistoryScaleWithWorker(t *testing.T) {
	worker := os.Getenv("HEEMALSCAN_TEST_WORKER_BIN")
	group := os.Getenv("HEEMALSCAN_TEST_CGROUP_PARENT")
	if worker == "" || group == "" {
		t.Skip("requires a Linux worker and disposable cgroup v2 subtree")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	root := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=fixture", "GIT_AUTHOR_EMAIL=fixture@example.invalid",
			"GIT_COMMITTER_NAME=fixture", "GIT_COMMITTER_EMAIL=fixture@example.invalid")
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, output)
		}
		return strings.TrimSpace(string(output))
	}
	run("init", "-q", "-b", "main", "src")
	for index := 1; index <= 105; index++ {
		path := filepath.Join(root, "src", fmt.Sprintf("file-%03d.txt", index))
		if err := os.WriteFile(path, []byte("benign history fixture\n"), 0644); err != nil {
			t.Fatal(err)
		}
		run("-C", "src", "add", ".")
		run("-C", "src", "commit", "-q", "-m", fmt.Sprintf("commit %d", index))
	}
	head := run("-C", "src", "rev-parse", "HEAD")
	run("clone", "-q", "--bare", "src", "repo.git")
	run("--git-dir=repo.git", "config", "uploadpack.allowAnySHA1InWant", "true")
	fixture := gitTestRepo{root: root, bare: filepath.Join(root, "repo.git"), commits: []string{head}, head: head}
	server := startGitHTTPSFixture(t, fixture)
	defer server.Close()
	work := t.TempDir()
	stateDir := filepath.Join(work, "state")
	store, err := OpenStore(stateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	spool, err := store.OpenSpool(ctx, agentlink.NewID())
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	scanner := NewScanner(spool, workerbox.Options{
		Binary: worker, Cgroup: group, UID: 65534, GID: 65534, DiskPath: stateDir,
		CPUPercent: 50, MemoryMiB: 512, Timeout: 20 * time.Second, DiskGiB: 1, DiskPercent: 1,
	})
	if scanner == nil {
		t.Fatal("scanner options were rejected")
	}
	started := time.Now()
	report := scanner.scanGit(ctx, State{}, agentlink.GitScanLease{
		ScanID: agentlink.NewID(), RepositoryID: agentlink.NewID(),
		URL: server.URL + "/repo.git", IncludeHistory: true, HistoryLimit: 100, AllowPrivate: true,
	}, nil)
	if report.Status != "completed" && report.Status != "partial" {
		t.Fatalf("history scale report = %+v", report)
	}
	if report.ResolvedCommit != head || report.FilesProcessed < 100 {
		t.Fatalf("history scale resolved=%q files=%d", report.ResolvedCommit, report.FilesProcessed)
	}
	if len(report.Findings) != 0 {
		t.Fatalf("benign history reported findings: %+v", report.Findings)
	}
	t.Logf("100-commit history scan processed %d files in %s", report.FilesProcessed, time.Since(started))
}

func buildGitTestRepo(t *testing.T) gitTestRepo {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary unavailable")
	}
	root := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=fixture", "GIT_AUTHOR_EMAIL=fixture@example.invalid",
			"GIT_COMMITTER_NAME=fixture", "GIT_COMMITTER_EMAIL=fixture@example.invalid")
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, output)
		}
		return strings.TrimSpace(string(output))
	}
	write := func(name, content string) {
		t.Helper()
		path := filepath.Join(root, "src", filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	marker := filepath.Join(root, "hook-executed")
	run("init", "-q", "-b", "main", "src")
	write("removed.php", "<?php $c = $_POST['c'];\neval($c);\n")
	write("clean.txt", "benign fixture\n")
	write("hook.sh", "#!/bin/sh\ntouch '"+marker+"'\n")
	if err := os.Chmod(filepath.Join(root, "src", "hook.sh"), 0755); err != nil {
		t.Fatal(err)
	}
	run("-C", "src", "add", ".")
	run("-C", "src", "commit", "-q", "-m", "one")
	first := run("-C", "src", "rev-parse", "HEAD")

	write("second.php", "<?php $c = $_POST['c'];\neval($c);\n")
	write(".github/workflows/test.yml", "name: fixture\n")
	if err := os.Symlink("/etc/passwd", filepath.Join(root, "src", "escape")); err != nil {
		t.Fatal(err)
	}
	// A gitlink pointing to file:// must never be fetched because submodules are disabled.
	if err := os.WriteFile(filepath.Join(root, "src", ".gitmodules"),
		[]byte("[submodule \"evil\"]\n\tpath = evil\n\turl = file:///tmp/does-not-exist\n"), 0644); err != nil {
		t.Fatal(err)
	}
	run("-C", "src", "add", "second.php", ".github/workflows/test.yml", "escape", ".gitmodules")
	run("-C", "src", "update-index", "--add", "--cacheinfo", "160000,"+first+",evil")
	run("-C", "src", "commit", "-q", "-m", "two")
	second := run("-C", "src", "rev-parse", "HEAD")

	run("-C", "src", "rm", "-q", "removed.php")
	run("-C", "src", "commit", "-q", "-m", "three")
	third := run("-C", "src", "rev-parse", "HEAD")

	run("clone", "-q", "--bare", "src", "repo.git")
	bare := filepath.Join(root, "repo.git")
	// Local test servers allow fetching a specific commit by SHA.
	run("--git-dir=repo.git", "config", "uploadpack.allowAnySHA1InWant", "true")
	return gitTestRepo{root: root, bare: bare, commits: []string{first, second, third}, head: third, markerPath: marker}
}

func startGitHTTPSFixture(t *testing.T, fixture gitTestRepo) *httptest.Server {
	t.Helper()
	execPath := strings.TrimSpace(string(mustOutput(t, fixture.root, "git", "--exec-path")))
	backend := filepath.Join(execPath, "git-http-backend")
	if _, err := os.Stat(backend); err != nil {
		t.Skip("git-http-backend unavailable")
	}
	handler := &cgi.Handler{
		Path: backend,
		Env: []string{
			"GIT_PROJECT_ROOT=" + fixture.root,
			"GIT_HTTP_EXPORT_ALL=1",
			"PATH=" + os.Getenv("PATH"),
		},
	}
	server := httptest.NewTLSServer(handler)
	certFile := filepath.Join(fixture.root, "ca.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: server.Certificate().Raw,
	}), 0600); err != nil {
		server.Close()
		t.Fatal(err)
	}
	t.Setenv("HEEMALSCAN_GIT_CAINFO", certFile)
	return server
}

func TestParseChangedGitPaths(t *testing.T) {
	output := []byte("second.php\x00../escape.php\x00.git/config\x00second.php\x00new file.txt\x00")
	paths, truncated := parseChangedGitPaths(output, 10)
	if truncated || len(paths) != 2 || paths[0] != "second.php" || paths[1] != "new file.txt" {
		t.Fatalf("parseChangedGitPaths = %+v truncated=%v", paths, truncated)
	}
	paths, truncated = parseChangedGitPaths(output, 1)
	if !truncated || len(paths) != 1 || paths[0] != "second.php" {
		t.Fatalf("parseChangedGitPaths(limit) = %+v truncated=%v", paths, truncated)
	}
}

func TestCloneGitRepositoryWithBaseAndDiff(t *testing.T) {
	fixture := buildGitTestRepo(t)
	server := startGitHTTPSFixture(t, fixture)
	defer server.Close()
	scanner := &Scanner{}
	base, head := fixture.commits[0], fixture.commits[2]
	checkout, commit, cleanup, err := scanner.cloneGitRepository(context.Background(), agentlink.GitScanLease{
		URL: server.URL + "/repo.git", Ref: head, BaseSHA: base, AllowPrivate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if commit != head {
		t.Fatalf("commit = %q, want %q", commit, head)
	}
	paths, truncated, err := changedGitPaths(context.Background(), checkout, base, commit, 100)
	if err != nil || truncated {
		t.Fatalf("changedGitPaths = %+v truncated=%v err=%v", paths, truncated, err)
	}
	found := map[string]bool{}
	for _, path := range paths {
		found[path] = true
	}
	if !found["second.php"] || !found[".github/workflows/test.yml"] || found["removed.php"] || found["clean.txt"] {
		t.Fatalf("changed paths = %+v", paths)
	}
	deleted, deletedTruncated, err := deletedGitPaths(context.Background(), checkout, base, commit, 100)
	if err != nil || deletedTruncated || len(deleted) != 1 || deleted[0] != "removed.php" {
		raw, rawErr := gitLocalCommand(context.Background(), checkout, "diff", "--name-only", "-z",
			"--diff-filter=D", base, commit).CombinedOutput()
		t.Fatalf("deletedGitPaths = %+v truncated=%v err=%v raw=%q rawErr=%v", deleted, deletedTruncated, err, raw, rawErr)
	}
}

func TestCloneGitRepositoryByCommit(t *testing.T) {
	fixture := buildGitTestRepo(t)
	server := startGitHTTPSFixture(t, fixture)
	defer server.Close()
	scanner := &Scanner{}
	target := fixture.commits[1]
	checkout, commit, cleanup, err := scanner.cloneGitRepository(context.Background(), agentlink.GitScanLease{
		URL: server.URL + "/repo.git", Ref: target, AllowPrivate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if commit != target {
		t.Fatalf("commit = %q, want %q", commit, target)
	}
	if _, err := os.Stat(filepath.Join(checkout, "removed.php")); err != nil {
		t.Fatalf("selected commit tree is incomplete: %v", err)
	}
	if entries, err := os.ReadDir(filepath.Join(checkout, "evil")); err == nil && len(entries) != 0 {
		t.Fatalf("file:// submodule was materialized: %v", entries)
	} else if err != nil && !os.IsNotExist(err) {
		t.Fatalf("unexpected submodule path error: %v", err)
	}
	if _, err := os.Stat(fixture.markerPath); !os.IsNotExist(err) {
		t.Fatalf("repository hook/script executed: %v", err)
	}
	info, err := os.Lstat(filepath.Join(checkout, "escape"))
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("escaping symlink was not materialized as a regular file: %v %v", info, err)
	}
}

func TestGitHistoryScanWithWorker(t *testing.T) {
	worker := os.Getenv("HEEMALSCAN_TEST_WORKER_BIN")
	group := os.Getenv("HEEMALSCAN_TEST_CGROUP_PARENT")
	if worker == "" || group == "" {
		t.Skip("requires a Linux worker and disposable cgroup v2 subtree")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	fixture := buildGitTestRepo(t)
	server := startGitHTTPSFixture(t, fixture)
	defer server.Close()
	work := t.TempDir()
	stateDir := filepath.Join(work, "state")
	store, err := OpenStore(stateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	spool, err := store.OpenSpool(ctx, agentlink.NewID())
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	scanner := NewScanner(spool, workerbox.Options{
		Binary: worker, Cgroup: group, UID: 65534, GID: 65534, DiskPath: stateDir,
		CPUPercent: 50, MemoryMiB: 512, Timeout: 15 * time.Second, DiskGiB: 1, DiskPercent: 1,
	})
	if scanner == nil {
		t.Fatal("scanner options were rejected")
	}
	report := scanner.scanGit(ctx, State{}, agentlink.GitScanLease{
		ScanID: agentlink.NewID(), RepositoryID: agentlink.NewID(),
		URL: server.URL + "/repo.git", IncludeHistory: true, AllowPrivate: true,
	}, nil)
	// The fixture contains .gitmodules, which the worker reports as unsupported
	// rather than analyzed; the scan must therefore expose partial coverage.
	if report.Status != "completed" &&
		!(report.Status == "partial" && report.ErrorCode == "scan_incomplete" && report.Coverage == "partial") {
		t.Fatalf("history report = %+v", report)
	}
	if report.ResolvedCommit != fixture.head {
		t.Fatalf("resolved commit = %q, want %q", report.ResolvedCommit, fixture.head)
	}
	if _, err := os.Stat(fixture.markerPath); !os.IsNotExist(err) {
		t.Fatalf("repository hook/script executed during history scan: %v", err)
	}
	byCommit := map[string]map[string]string{}
	for _, finding := range report.Findings {
		if finding.RuleID != "php.dynamic-request" {
			continue
		}
		if byCommit[finding.CommitSHA] == nil {
			byCommit[finding.CommitSHA] = map[string]string{}
		}
		byCommit[finding.CommitSHA][finding.Path] = finding.BlobSHA256
	}
	if byCommit[fixture.commits[0]]["removed.php"] == "" {
		t.Fatalf("deleted file finding missing from first commit: %+v", report.Findings)
	}
	if byCommit[fixture.commits[1]]["removed.php"] == "" || byCommit[fixture.commits[1]]["second.php"] == "" {
		t.Fatalf("first/second commit findings missing: %+v", report.Findings)
	}
	if byCommit[fixture.commits[2]]["second.php"] == "" {
		t.Fatalf("head commit finding missing: %+v", report.Findings)
	}
	if byCommit[fixture.commits[2]]["removed.php"] != "" {
		t.Fatalf("deleted file reported at head commit: %+v", report.Findings)
	}
	if byCommit[fixture.commits[0]]["removed.php"] != byCommit[fixture.commits[1]]["second.php"] {
		t.Fatal("identical blobs at different paths did not share content identity")
	}
	if report.FilesProcessed < 5 {
		t.Fatalf("files processed = %d", report.FilesProcessed)
	}
}
