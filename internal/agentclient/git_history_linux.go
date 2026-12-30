//go:build linux && (amd64 || arm64)

package agentclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/buildinfo"
	"github.com/herayafpm/heemalscan/internal/detect"
	"github.com/herayafpm/heemalscan/internal/filepipe"
	"github.com/herayafpm/heemalscan/internal/targetpath"
)

const (
	maxGitHistoryCommits = 100
	maxGitHistoryBlobs   = 5000
)

var (
	gitBlobExtPattern = regexp.MustCompile(`^\.[a-z0-9]{1,12}$`)
	gitObjectPattern  = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
)

func gitLocalEnv() []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"LC_ALL=C",
		"HOME=/nonexistent",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_LFS_SKIP_SMUDGE=1",
	}
}

func gitLocalCommand(ctx context.Context, checkout string, args ...string) *exec.Cmd {
	hardened := []string{
		"-c", "core.hooksPath=/dev/null",
		"-c", "protocol.file.allow=never",
		"-c", "protocol.ext.allow=never",
		"-c", "submodule.recurse=false",
		"-c", "core.symlinks=false",
		"-c", "filter.lfs.smudge=",
		"-c", "filter.lfs.clean=",
		"-c", "filter.lfs.process=",
		"-c", "filter.lfs.required=false",
		"-C", checkout,
	}
	command := exec.CommandContext(ctx, "git", append(hardened, args...)...)
	command.Env = gitLocalEnv()
	return command
}

func gitBlobExtension(path string) string {
	ext := strings.ToLower(filepath.Ext(path))
	if !gitBlobExtPattern.MatchString(ext) {
		return ".bin"
	}
	return ext
}

type gitBlobScan struct {
	sha      string
	findings []agentlink.GitScanFinding
	ok       bool
}

func parseGitHistoryCommits(output []byte) ([]string, bool) {
	return parseGitHistoryCommitsLimit(output, maxGitHistoryCommits)
}

func parseGitHistoryCommitsLimit(output []byte, limit int) ([]string, bool) {
	if limit < 1 || limit > maxGitHistoryCommits {
		limit = maxGitHistoryCommits
	}
	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	commits := make([]string, 0, len(lines))
	truncated := false
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if !gitCommitPattern.MatchString(line) {
			continue
		}
		if len(commits) >= limit {
			truncated = true
			break
		}
		commits = append(commits, line)
	}
	return commits, truncated
}

type gitTreeBlob struct {
	oid  string
	mode string
	size int64
	path string
}

// parseGitTreeRecord parses one NUL-terminated record from `git ls-tree -r -l -z`.
// The third return value marks records that were intentionally skipped (symlinks,
// submodules, or paths outside the sandbox contract) without making coverage partial.
func parseGitTreeRecord(record []byte, limit int64) (gitTreeBlob, bool, bool) {
	if len(record) == 0 {
		return gitTreeBlob{}, false, false
	}
	meta, rawPath, found := bytes.Cut(record, []byte{9})
	if !found {
		return gitTreeBlob{}, false, true
	}
	fields := strings.Fields(string(meta))
	if len(fields) != 4 {
		return gitTreeBlob{}, false, true
	}
	if fields[0] == "120000" || fields[0] == "160000" || fields[1] != "blob" {
		return gitTreeBlob{}, false, false
	}
	if !gitObjectPattern.MatchString(fields[2]) {
		return gitTreeBlob{}, false, true
	}
	path := string(rawPath)
	if path == ".git" || strings.HasPrefix(path, ".git/") || path == "" || !targetpath.Relative(path) {
		return gitTreeBlob{}, false, true
	}
	size, err := strconv.ParseInt(fields[3], 10, 64)
	if err != nil || size < 0 || size > limit {
		return gitTreeBlob{}, false, true
	}
	return gitTreeBlob{oid: fields[2], mode: fields[0], size: size, path: path}, true, false
}

func parseGitTree(output []byte, limit int64) ([]gitTreeBlob, bool) {
	records := bytes.Split(output, []byte{0})
	blobs := make([]gitTreeBlob, 0, len(records))
	skipped := false
	for _, record := range records {
		blob, keep, recordSkipped := parseGitTreeRecord(record, limit)
		skipped = skipped || recordSkipped
		if keep {
			blobs = append(blobs, blob)
		}
	}
	return blobs, skipped
}

func splitNUL(data []byte, atEOF bool) (advance int, token []byte, err error) {
	if atEOF && len(data) == 0 {
		return 0, nil, nil
	}
	if index := bytes.IndexByte(data, 0); index >= 0 {
		return index + 1, data[:index], nil
	}
	if atEOF {
		return len(data), data, nil
	}
	return 0, nil, nil
}

func collectGitTree(ctx context.Context, checkout, commit string, limit int64, maxEntries int) ([]gitTreeBlob, bool, error) {
	command := gitLocalCommand(ctx, checkout, "ls-tree", "-r", "-l", "-z", commit)
	stdout, err := command.StdoutPipe()
	if err != nil {
		return nil, false, err
	}
	if err := command.Start(); err != nil {
		return nil, false, err
	}
	defer func() {
		if command.Process != nil {
			_ = command.Process.Kill()
		}
	}()
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	scanner.Split(splitNUL)
	blobs := make([]gitTreeBlob, 0, 64)
	skipped := false
	for scanner.Scan() {
		blob, keep, recordSkipped := parseGitTreeRecord(scanner.Bytes(), limit)
		skipped = skipped || recordSkipped
		if keep {
			if len(blobs) >= maxEntries {
				_ = command.Process.Kill()
				_ = command.Wait()
				return nil, true, errGitRepoLimit
			}
			blobs = append(blobs, blob)
		}
	}
	scanErr := scanner.Err()
	waitErr := command.Wait()
	if ctx.Err() != nil {
		return nil, false, ctx.Err()
	}
	if scanErr != nil {
		return nil, false, scanErr
	}
	if waitErr != nil {
		return nil, false, waitErr
	}
	return blobs, skipped, nil
}

func (s *Scanner) scanGitHistory(ctx context.Context, state State, client *http.Client, checkout, resolvedCommit string, rules []byte,
	signatures *detect.SignatureSet, limits agentlink.WorkerLimits, report agentlink.GitScanReport, historyLimit int) agentlink.GitScanReport {
	fail := func(code string) agentlink.GitScanReport {
		report.Status, report.ErrorCode, report.Coverage = "failed", code, "failed"
		return report
	}
	if historyLimit < 1 || historyLimit > maxGitHistoryCommits {
		historyLimit = maxGitHistoryCommits
	}
	output, err := gitLocalCommand(ctx, checkout, "rev-list", "--reverse",
		"--max-count="+strconv.Itoa(historyLimit+1), "HEAD").Output()
	if err != nil {
		if ctx.Err() != nil {
			return fail("scan_timeout")
		}
		return fail("git_history_failed")
	}
	commits, truncated := parseGitHistoryCommitsLimit(output, historyLimit)
	if len(commits) == 0 {
		return fail("git_history_failed")
	}
	return s.scanGitCommits(ctx, state, client, checkout, resolvedCommit, rules, signatures, limits, report, commits, truncated)
}

func (s *Scanner) scanGitCommits(ctx context.Context, state State, client *http.Client, checkout, resolvedCommit string, rules []byte,
	signatures *detect.SignatureSet, limits agentlink.WorkerLimits, report agentlink.GitScanReport, commits []string, truncated bool) agentlink.GitScanReport {
	fail := func(code string) agentlink.GitScanReport {
		report.Status, report.ErrorCode, report.Coverage = "failed", code, "failed"
		return report
	}
	if len(commits) == 0 {
		return fail("git_history_failed")
	}
	partial := truncated
	blobsDir, err := os.MkdirTemp("", "heemalscan-git-blobs-")
	if err != nil {
		return fail("git_history_failed")
	}
	defer os.RemoveAll(blobsDir)
	if err := os.Chmod(blobsDir, 0755); err != nil {
		return fail("git_history_failed")
	}
	blobRoot, _, err := targetpath.OpenRoot(blobsDir)
	if err != nil {
		return fail("target_scope_invalid")
	}
	defer blobRoot.Close()
	cache := make(map[string]gitBlobScan)
	remoteChecked := make(map[string]bool)
	var uploads []agentlink.GitBlobCacheEntry
	entries := 0
	stop := false
	maxBlobBytes := int64(limits.FileMiB) * filepipe.MiB
	for _, commit := range commits {
		blobs, skipped, treeErr := collectGitTree(ctx, checkout, commit, maxBlobBytes, maxGitFiles+1)
		if treeErr != nil {
			if ctx.Err() != nil {
				return fail("scan_timeout")
			}
			if treeErr == errGitRepoLimit {
				return fail("repo_limit")
			}
			partial = true
			continue
		}
		if skipped {
			partial = true
		}
		pending := make(map[string]string)
		var lookupKeys []string
		for _, blob := range blobs {
			ext := gitBlobExtension(blob.path)
			localKey := blob.oid + "|" + ext
			if _, cached := cache[localKey]; cached {
				continue
			}
			fullKey := gitBlobCacheKey(blob.oid, ext, rules, signatures)
			if remoteChecked[fullKey] {
				continue
			}
			remoteChecked[fullKey] = true
			pending[fullKey] = localKey
			lookupKeys = append(lookupKeys, fullKey)
		}
		if len(lookupKeys) > 0 {
			shared := s.lookupGitBlobCache(ctx, state, client, lookupKeys)
			for fullKey, localKey := range pending {
				if entry, ok := shared[fullKey]; ok {
					cache[localKey] = gitBlobScan{sha: entry.SHA256, findings: entry.Findings, ok: true}
				}
			}
		}
		for _, blob := range blobs {
			entries++
			if entries > maxGitFiles {
				return fail("repo_limit")
			}
			report.FilesProcessed = int64(entries)
			ext := gitBlobExtension(blob.path)
			key := blob.oid + "|" + ext
			scanned, found := cache[key]
			if !found {
				if len(cache) >= maxGitHistoryBlobs {
					partial = true
					stop = true
					break
				}
				scanned = s.materializeGitBlob(ctx, checkout, blobsDir, blobRoot, blob, ext, rules, signatures, limits)
				cache[key] = scanned
				if scanned.ok {
					findings := scanned.findings
					if findings == nil {
						findings = []agentlink.GitScanFinding{}
					}
					uploads = append(uploads, agentlink.GitBlobCacheEntry{
						Key:    gitBlobCacheKey(blob.oid, ext, rules, signatures),
						SHA256: scanned.sha, Findings: findings,
					})
				}
			}
			if !scanned.ok {
				partial = true
			}
			for _, finding := range scanned.findings {
				if len(report.Findings) >= maxGitFindings {
					partial = true
					stop = true
					break
				}
				item := finding
				item.CommitSHA, item.Path, item.BlobSHA256 = commit, blob.path, scanned.sha
				report.Findings = append(report.Findings, item)
			}
			if stop {
				break
			}
		}
		if len(uploads) >= gitBlobStoreBatch {
			s.storeGitBlobCache(ctx, state, client, uploads)
			uploads = uploads[:0]
		}
		if stop {
			break
		}
	}
	if len(uploads) > 0 {
		s.storeGitBlobCache(ctx, state, client, uploads)
	}
	if ctx.Err() != nil {
		return fail("scan_timeout")
	}
	if partial {
		report.Status, report.ErrorCode, report.Coverage = "partial", "scan_incomplete", "partial"
	} else {
		report.Status, report.Coverage = "completed", "complete"
	}
	if report.ResolvedCommit == "" {
		report.ResolvedCommit = resolvedCommit
	}
	return report
}

func gitBlobCacheKey(oid, ext string, rules []byte, signatures *detect.SignatureSet) string {
	digest := sha256.Sum256(rules)
	signatureVersion, signatureCount := "none", 0
	if signatures != nil {
		signatureVersion, signatureCount = signatures.Version(), signatures.Len()
	}
	return oid + "|" + ext + "|" + hex.EncodeToString(digest[:]) + "|" + signatureVersion + "|" +
		strconv.Itoa(signatureCount) + "|" + buildinfo.Current().Version
}

func (s *Scanner) materializeGitBlob(ctx context.Context, checkout, blobsDir string, blobRoot *os.File,
	blob gitTreeBlob, ext string, rules []byte, signatures *detect.SignatureSet, limits agentlink.WorkerLimits) gitBlobScan {
	cacheKey := gitBlobCacheKey(blob.oid, ext, rules, signatures)
	if s.spool != nil {
		if entry, ok := s.spool.cachedGitBlob(ctx, cacheKey); ok {
			return gitBlobScan{sha: entry.SHA256, findings: entry.Findings, ok: true}
		}
	}
	name := blob.oid + ext
	dest := filepath.Join(blobsDir, name)
	file, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return gitBlobScan{}
	}
	command := gitLocalCommand(ctx, checkout, "cat-file", "blob", blob.oid)
	command.Stdout = file
	err = command.Run()
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(dest)
		return gitBlobScan{}
	}
	if info, statErr := os.Stat(dest); statErr != nil || info.Size() != blob.size {
		_ = os.Remove(dest)
		return gitBlobScan{}
	}
	if err := os.Chmod(dest, 0644); err != nil {
		return gitBlobScan{}
	}
	if !s.acquireWorker(ctx) {
		return gitBlobScan{}
	}
	options := s.options
	options.Rules = rules
	result := inspectApprovedFile(ctx, blobRoot, options, limits, name)
	s.releaseWorker()
	if signatures != nil {
		applySignatures(signatures, &result)
	}
	scanned := gitBlobScan{sha: result.SHA256, ok: result.Status == "inspected" && result.Analysis != nil && result.Analysis.Status == "analyzed"}
	if result.Analysis != nil {
		for _, finding := range result.Analysis.Findings {
			scanned.findings = append(scanned.findings, agentlink.GitScanFinding{
				RuleID: finding.RuleID, RuleVersion: finding.RuleVersion,
				Category: finding.Category, Severity: finding.Severity,
				Confidence: finding.Confidence, Line: finding.Evidence.Line,
			})
		}
	}
	if scanned.ok && s.spool != nil {
		s.spool.storeGitBlob(ctx, cacheKey, cachedGitBlob{SHA256: scanned.sha, Findings: scanned.findings})
	}
	return scanned
}
