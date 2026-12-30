//go:build linux && (amd64 || arm64)

package agentclient

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/inventory"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"github.com/herayafpm/heemalscan/internal/targetwatch"
	"github.com/herayafpm/heemalscan/internal/workerbox"
)

var (
	gitRefPattern      = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,255}$`)
	gitCommitPattern   = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
	errGitRepoLimit    = errors.New("git repository limit reached")
	errGitFindingsFull = errors.New("git findings limit reached")
)

const (
	maxGitFiles    = 20000
	maxGitFindings = 5000
)

func runGitScan(ctx context.Context, spool *Spool, state State, scanner *Scanner, client *http.Client) error {
	if scanner == nil || spool == nil {
		return nil
	}
	var lease agentlink.GitScanLease
	status, err := exchange(ctx, state.Server, http.MethodPost, "/agent/v1/git/scans/claim", client, nil, &lease)
	if err != nil {
		var response HTTPError
		if errors.As(err, &response) && response.Status == http.StatusNotFound {
			return nil
		}
		return err
	}
	if status != http.StatusOK || !agentlink.IDPattern.MatchString(lease.ScanID) {
		return nil
	}
	scanCtx, cancel := context.WithDeadline(ctx, lease.Deadline)
	report := scanner.scanGit(scanCtx, state, lease, client)
	cancel()
	lease.Secret = ""
	report.Attempt, report.Token = lease.Attempt, lease.Token
	reportCtx, stopReport := context.WithTimeout(context.Background(), 30*time.Second)
	defer stopReport()
	status, err = exchange(reportCtx, state.Server, http.MethodPost,
		"/agent/v1/git/scans/"+lease.ScanID+"/result", client, report, nil)
	if err != nil {
		var response HTTPError
		if errors.As(err, &response) && response.Status == http.StatusConflict {
			// The scan was canceled or the lease was superseded; there is
			// nothing further to report for this attempt.
			return nil
		}
		return err
	}
	if status != http.StatusNoContent {
		return errors.New("hasil scan Git tidak dikonfirmasi pusat")
	}
	return nil
}

func validGitURL(raw string) (*url.URL, bool) {
	if raw == "" || len(raw) > 2048 || strings.IndexFunc(raw, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	}) >= 0 {
		return nil, false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Opaque != "" || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.ForceQuery || (parsed.Scheme != "https" && parsed.Scheme != "ssh") {
		return nil, false
	}
	if parsed.Hostname() == "" || parsed.Path == "" || parsed.Path == "/" {
		return nil, false
	}
	if parsed.User != nil {
		if _, hasPassword := parsed.User.Password(); hasPassword {
			return nil, false
		}
	}
	if !strings.HasPrefix(parsed.Path, "/") || strings.Contains(parsed.Path, "..") {
		return nil, false
	}
	return parsed, true
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'"'"'`) + "'"
}

func writePrivateFile(path, value string, mode os.FileMode) error {
	if err := os.WriteFile(path, []byte(value), mode); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

func localGitIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		return v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
	}
	return false
}

func (s *Scanner) cloneGitRepository(ctx context.Context, lease agentlink.GitScanLease) (string, string, func(), error) {
	parsedURL, ok := validGitURL(lease.URL)
	if !ok {
		return "", "", nil, errors.New("repository URL tidak valid")
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, parsedURL.Hostname())
	if err != nil || len(addresses) == 0 {
		return "", "", nil, errors.New("host repository tidak dapat di-resolve")
	}
	for _, address := range addresses {
		if localGitIP(address.IP) && !lease.AllowPrivate {
			return "", "", nil, errors.New("host repository privat tidak diizinkan")
		}
	}
	ref := lease.Ref
	if ref == "" {
		ref = lease.DefaultBranch
	}
	if ref != "" && (!gitRefPattern.MatchString(ref) || strings.Contains(ref, "..") ||
		strings.HasPrefix(ref, "-") || strings.HasPrefix(ref, "/") || strings.HasSuffix(ref, "/")) {
		return "", "", nil, errors.New("referensi Git tidak valid")
	}
	work, err := os.MkdirTemp("", "heemalscan-git-")
	if err != nil {
		return "", "", nil, err
	}
	secretDir, err := os.MkdirTemp("", "heemalscan-git-auth-")
	if err != nil {
		os.RemoveAll(work)
		return "", "", nil, err
	}
	cleanup := func() {
		_ = os.RemoveAll(work)
		_ = os.RemoveAll(secretDir)
	}
	checkout := filepath.Join(work, "repo")
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + secretDir,
		"TMPDIR=" + secretDir,
		"LC_ALL=C",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_LFS_SKIP_SMUDGE=1",
	}
	if caInfo := os.Getenv("HEEMALSCAN_GIT_CAINFO"); caInfo != "" {
		if info, statErr := os.Stat(caInfo); statErr == nil && info.Mode().IsRegular() {
			env = append(env, "GIT_SSL_CAINFO="+caInfo)
		}
	}
	historyLimit := lease.HistoryLimit
	if historyLimit < 1 || historyLimit > maxGitHistoryCommits {
		historyLimit = maxGitHistoryCommits
	}
	depth := 1
	if lease.IncludeHistory {
		depth = historyLimit + 1
	}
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
	}
	switch lease.CredentialKind {
	case "":
	case "token":
		if lease.Secret == "" {
			cleanup()
			return "", "", nil, errors.New("token Git tidak tersedia")
		}
		askpass := filepath.Join(secretDir, "askpass")
		script := "#!/bin/sh\ncase \"$1\" in\n  *Username*) printf '%s\\n' \"$HEEMALSCAN_GIT_USERNAME\" ;;\n  *) printf '%s\\n' \"$HEEMALSCAN_GIT_SECRET\" ;;\nesac\n"
		if err := writePrivateFile(askpass, script, 0700); err != nil {
			cleanup()
			return "", "", nil, err
		}
		username := lease.Username
		if username == "" {
			username = "x-access-token"
		}
		env = append(env, "GIT_ASKPASS="+askpass,
			"HEEMALSCAN_GIT_USERNAME="+username, "HEEMALSCAN_GIT_SECRET="+lease.Secret)
	case "ssh_key":
		if lease.Secret == "" {
			cleanup()
			return "", "", nil, errors.New("kunci SSH Git tidak tersedia")
		}
		keyPath := filepath.Join(secretDir, "id_key")
		if err := writePrivateFile(keyPath, lease.Secret, 0600); err != nil {
			cleanup()
			return "", "", nil, err
		}
		knownHosts := ""
		if lease.KnownHosts != "" {
			knownHosts = filepath.Join(secretDir, "known_hosts")
			if err := writePrivateFile(knownHosts, lease.KnownHosts, 0600); err != nil {
				cleanup()
				return "", "", nil, err
			}
		} else {
			knownHosts = os.Getenv("HEEMALSCAN_GIT_KNOWN_HOSTS")
			info, statErr := os.Stat(knownHosts)
			if knownHosts == "" || statErr != nil || !info.Mode().IsRegular() {
				cleanup()
				return "", "", nil, errors.New("known_hosts SSH agent belum dikonfigurasi")
			}
		}
		command := "ssh -i " + shellQuote(keyPath) +
			" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes" +
			" -o PasswordAuthentication=no -o UserKnownHostsFile=" + shellQuote(knownHosts)
		env = append(env, "GIT_SSH_COMMAND="+command)
	default:
		cleanup()
		return "", "", nil, errors.New("jenis kredensial Git tidak didukung")
	}
	runGit := func(args ...string) error {
		command := exec.CommandContext(ctx, "git", args...)
		command.Dir = work
		command.Env = env
		command.Stdout = nil
		command.Stderr = nil
		return command.Run()
	}
	if gitCommitPattern.MatchString(ref) {
		// Fetch the exact commit (bounded depth) instead of relying on --branch,
		// which only accepts branch or tag names.
		steps := [][]string{
			append(append([]string{}, hardened...), "init", "-q", checkout),
			append(append([]string{}, hardened...), "-C", checkout, "remote", "add", "origin", lease.URL),
			append(append([]string{}, hardened...), "-C", checkout, "fetch", "--depth="+strconv.Itoa(depth), "--no-tags", "origin", ref),
			append(append([]string{}, hardened...), "-C", checkout, "checkout", "--detach", "--quiet", "FETCH_HEAD"),
		}
		for _, step := range steps {
			if err := runGit(step...); err != nil {
				cleanup()
				if ctx.Err() != nil {
					return "", "", nil, ctx.Err()
				}
				return "", "", nil, errors.New("git clone gagal")
			}
		}
	} else {
		args := append(append([]string{}, hardened...),
			"clone", "--depth="+strconv.Itoa(depth), "--single-branch", "--no-tags", "--recurse-submodules=no")
		if ref != "" {
			args = append(args, "--branch", ref)
		}
		args = append(args, "--", lease.URL, checkout)
		if err := runGit(args...); err != nil {
			cleanup()
			if ctx.Err() != nil {
				return "", "", nil, ctx.Err()
			}
			return "", "", nil, errors.New("git clone gagal")
		}
	}
	revArgs := append(append([]string{}, hardened...), "-C", checkout, "rev-parse", "HEAD")
	rev := exec.CommandContext(ctx, "git", revArgs...)
	rev.Dir = work
	rev.Env = env
	output, err := rev.Output()
	if err != nil {
		cleanup()
		return "", "", nil, errors.New("commit Git tidak dapat dibaca")
	}
	commit := strings.TrimSpace(string(output))
	if !gitCommitPattern.MatchString(commit) || (gitCommitPattern.MatchString(ref) && commit != ref) {
		cleanup()
		return "", "", nil, errors.New("commit Git tidak valid")
	}
	if lease.BaseSHA != "" {
		if !gitCommitPattern.MatchString(lease.BaseSHA) {
			cleanup()
			return "", "", nil, errors.New("commit dasar Git tidak valid")
		}
		fetchBase := append(append([]string{}, hardened...), "-C", checkout, "fetch",
			"--depth=1", "--no-tags", "origin", lease.BaseSHA)
		if err := runGit(fetchBase...); err != nil {
			cleanup()
			if ctx.Err() != nil {
				return "", "", nil, ctx.Err()
			}
			return "", "", nil, errors.New("commit dasar Git gagal diambil")
		}
		baseRev := exec.CommandContext(ctx, "git", "-C", checkout, "rev-parse", "FETCH_HEAD")
		baseRev.Env = env
		baseOutput, err := baseRev.Output()
		if err != nil || strings.TrimSpace(string(baseOutput)) != lease.BaseSHA {
			cleanup()
			return "", "", nil, errors.New("commit dasar Git tidak cocok")
		}
	}
	if err := prepareGitTree(checkout); err != nil {
		cleanup()
		return "", "", nil, err
	}
	return checkout, commit, cleanup, nil
}

func prepareGitTree(root string) error {
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if entry.IsDir() {
			return os.Chmod(path, 0755)
		}
		if entry.Type().IsRegular() {
			return os.Chmod(path, 0644)
		}
		return nil
	})
}

func (s *Scanner) scanGit(ctx context.Context, state State, lease agentlink.GitScanLease, client *http.Client) agentlink.GitScanReport {
	report := agentlink.GitScanReport{Findings: []agentlink.GitScanFinding{}}
	fail := func(code string) agentlink.GitScanReport {
		report.Status, report.ErrorCode, report.Coverage = "failed", code, "failed"
		return report
	}
	if s == nil || s.spool == nil || !agentlink.IDPattern.MatchString(lease.ScanID) ||
		!agentlink.IDPattern.MatchString(lease.RepositoryID) {
		return fail("invalid_lease")
	}
	checkout, commit, cleanup, err := s.cloneGitRepository(ctx, lease)
	if err != nil {
		if ctx.Err() != nil {
			return fail("scan_timeout")
		}
		return fail("git_clone_failed")
	}
	defer cleanup()
	report.ResolvedCommit = commit
	root, _, err := targetpath.OpenRoot(checkout)
	if err != nil {
		return fail("target_scope_invalid")
	}
	defer root.Close()
	limits := agentlink.WorkerLimits{
		CPUPercent: 50, MemoryMiB: 512, TimeoutSeconds: 60,
		DiskGiB: 1, DiskPercent: 10,
		FileMiB: 100, ExpandedMiB: 500, Entries: 10000, Depth: 5,
	}
	if !s.acquireWorker(ctx) {
		return fail("scan_timeout")
	}
	probeErr := workerbox.Probe(ctx, root, scopedOptions(s.options, limits))
	s.releaseWorker()
	if probeErr != nil {
		return fail(probeCode(probeErr))
	}
	rules, err := s.spool.rulePayload(ctx, state)
	if err != nil {
		return fail("rules_unavailable")
	}
	signatures, err := s.spool.signatureSet(ctx, state)
	if err != nil {
		return fail("rules_unavailable")
	}
	inventoryReport := inventory.Collect(int(root.Fd()), []string{".git"}, "")
	report.Components = inventoryReport.Components
	report.InventoryIssues = inventoryReport.Issues
	report.InventoryCoverage = inventoryReport.Coverage
	if lease.BaseSHA != "" {
		return s.scanGitDiff(ctx, checkout, root, commit, lease.BaseSHA, rules, signatures, limits, report)
	}
	if lease.IncludeHistory {
		historyLimit := lease.HistoryLimit
		if historyLimit < 1 || historyLimit > maxGitHistoryCommits {
			historyLimit = maxGitHistoryCommits
		}
		return s.scanGitHistory(ctx, state, client, checkout, commit, rules, signatures, limits, report, historyLimit)
	}
	var files int64
	partial := false
	stopCode := ""
	incomplete, walkErr := targetwatch.Walk(ctx, root, []string{".git"}, nil, func(relative string) error {
		if files >= maxGitFiles {
			return errGitRepoLimit
		}
		if !s.acquireWorker(ctx) {
			stopCode = "scan_timeout"
			return ctx.Err()
		}
		options := s.options
		options.Rules = rules
		result := inspectApprovedFile(ctx, root, options, limits, relative)
		s.releaseWorker()
		files++
		if result.Status != "inspected" || result.Analysis == nil || result.Analysis.Status != "analyzed" {
			partial = true
		}
		if signatures != nil {
			applySignatures(signatures, &result)
		}
		if result.Analysis != nil {
			for _, finding := range result.Analysis.Findings {
				if len(report.Findings) >= maxGitFindings {
					partial = true
					return errGitFindingsFull
				}
				report.Findings = append(report.Findings, agentlink.GitScanFinding{
					CommitSHA: commit, Path: relative, BlobSHA256: result.SHA256,
					RuleID: finding.RuleID, RuleVersion: finding.RuleVersion,
					Category: finding.Category, Severity: finding.Severity,
					Confidence: finding.Confidence, Line: finding.Evidence.Line,
				})
			}
		}
		switch result.Reason {
		case "disk_limit", "sandbox_unavailable":
			stopCode = result.Reason
			return errGitRepoLimit
		}
		return nil
	})
	report.FilesProcessed = files
	if stopCode != "" {
		if stopCode == "disk_limit" {
			report.ErrorCode = "disk_limit"
		} else if stopCode == "scan_timeout" {
			report.ErrorCode = "scan_timeout"
		} else {
			report.ErrorCode = "sandbox_unavailable"
		}
		report.Status, report.Coverage = "failed", "failed"
		return report
	}
	if errors.Is(walkErr, errGitRepoLimit) {
		report.Status, report.ErrorCode, report.Coverage = "failed", "repo_limit", "partial"
		return report
	}
	if errors.Is(walkErr, errGitFindingsFull) {
		partial = true
	} else if walkErr != nil && ctx.Err() == nil {
		partial = true
	}
	if ctx.Err() != nil {
		return fail("scan_timeout")
	}
	if incomplete || partial {
		report.Status, report.ErrorCode, report.Coverage = "partial", "scan_incomplete", "partial"
	} else {
		report.Status, report.Coverage = "completed", "complete"
	}
	return report
}
