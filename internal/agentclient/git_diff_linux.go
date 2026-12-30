//go:build linux && (amd64 || arm64)

package agentclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/detect"
	"github.com/herayafpm/heemalscan/internal/filepipe"
	"github.com/herayafpm/heemalscan/internal/targetpath"
)

func parseChangedGitPaths(output []byte, limit int) ([]string, bool) {
	if limit < 1 || limit > maxGitFiles {
		limit = maxGitFiles
	}
	var paths []string
	seen := map[string]bool{}
	truncated := false
	for _, raw := range bytes.Split(output, []byte{0}) {
		if len(raw) == 0 {
			continue
		}
		relative := string(raw)
		if relative == ".git" || strings.HasPrefix(relative, ".git/") || !targetpath.Relative(relative) {
			continue
		}
		if seen[relative] {
			continue
		}
		if len(paths) >= limit {
			truncated = true
			break
		}
		seen[relative] = true
		paths = append(paths, relative)
	}
	return paths, truncated
}

func gitDiffPaths(ctx context.Context, checkout, baseSHA, headSHA, filter string, limit int) ([]string, bool, error) {
	if !gitCommitPattern.MatchString(baseSHA) || !gitCommitPattern.MatchString(headSHA) {
		return nil, false, errors.New("commit diff Git tidak valid")
	}
	output, err := gitLocalCommand(ctx, checkout, "diff", "--name-only", "-z", "--no-renames",
		"--diff-filter="+filter, baseSHA, headSHA).Output()
	if err != nil {
		return nil, false, err
	}
	paths, truncated := parseChangedGitPaths(output, limit)
	return paths, truncated, nil
}

func changedGitPaths(ctx context.Context, checkout, baseSHA, headSHA string, limit int) ([]string, bool, error) {
	return gitDiffPaths(ctx, checkout, baseSHA, headSHA, "ACMR", limit)
}

func deletedGitPaths(ctx context.Context, checkout, baseSHA, headSHA string, limit int) ([]string, bool, error) {
	return gitDiffPaths(ctx, checkout, baseSHA, headSHA, "D", limit)
}

func (s *Scanner) scanGitDiff(ctx context.Context, checkout string, root *os.File, commit, baseSHA string,
	rules []byte, signatures *detect.SignatureSet, limits agentlink.WorkerLimits,
	report agentlink.GitScanReport) agentlink.GitScanReport {
	fail := func(code string) agentlink.GitScanReport {
		report.Status, report.ErrorCode, report.Coverage = "failed", code, "failed"
		return report
	}
	if !gitCommitPattern.MatchString(commit) || !gitCommitPattern.MatchString(baseSHA) {
		return fail("git_diff_invalid")
	}
	paths, truncated, err := changedGitPaths(ctx, checkout, baseSHA, commit, maxGitFiles)
	if err != nil {
		if ctx.Err() != nil {
			return fail("scan_timeout")
		}
		return fail("git_diff_failed")
	}
	partial := truncated
	files := int64(0)
	stopCode := ""
	rootFD := int(root.Fd())
	for _, relative := range paths {
		if ctx.Err() != nil {
			return fail("scan_timeout")
		}
		if err := targetpath.CheckRegular(rootFD, relative); err != nil {
			partial = true
			continue
		}
		if !s.acquireWorker(ctx) {
			stopCode = "scan_timeout"
			break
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
					report.FilesProcessed = files
					if partial {
						report.Status, report.ErrorCode, report.Coverage = "partial", "scan_incomplete", "partial"
					}
					return report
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
		}
		if stopCode != "" {
			break
		}
	}
	deleted, deletedTruncated, err := deletedGitPaths(ctx, checkout, baseSHA, commit, maxGitFiles)
	if err != nil {
		if ctx.Err() != nil {
			return fail("scan_timeout")
		}
		return fail("git_diff_failed")
	}
	partial = partial || deletedTruncated
	if stopCode == "" && ctx.Err() == nil && len(deleted) > 0 {
		deletedDir, err := os.MkdirTemp("", "heemalscan-git-deleted-")
		if err != nil {
			return fail("git_diff_failed")
		}
		defer os.RemoveAll(deletedDir)
		if err := os.Chmod(deletedDir, 0755); err != nil {
			return fail("git_diff_failed")
		}
		deletedRoot, _, err := targetpath.OpenRoot(deletedDir)
		if err != nil {
			return fail("target_scope_invalid")
		}
		defer deletedRoot.Close()
		maxBlobBytes := int64(limits.FileMiB) * filepipe.MiB
		for index, relative := range deleted {
			if ctx.Err() != nil {
				return fail("scan_timeout")
			}
			if files >= maxGitFiles {
				return fail("repo_limit")
			}
			name := fmt.Sprintf("%06d%s", index, gitBlobExtension(relative))
			dest := filepath.Join(deletedDir, name)
			file, createErr := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
			if createErr != nil {
				partial = true
				continue
			}
			command := gitLocalCommand(ctx, checkout, "show", baseSHA+":"+relative)
			command.Stdout = file
			commandErr := command.Run()
			if closeErr := file.Close(); commandErr == nil {
				commandErr = closeErr
			}
			info, statErr := os.Stat(dest)
			if commandErr != nil || statErr != nil || info.Size() > maxBlobBytes {
				_ = os.Remove(dest)
				partial = true
				continue
			}
			if err := os.Chmod(dest, 0644); err != nil {
				partial = true
				continue
			}
			if !s.acquireWorker(ctx) {
				stopCode = "scan_timeout"
				break
			}
			options := s.options
			options.Rules = rules
			result := inspectApprovedFile(ctx, deletedRoot, options, limits, name)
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
						report.FilesProcessed = files
						report.Status, report.ErrorCode, report.Coverage = "partial", "scan_incomplete", "partial"
						return report
					}
					report.Findings = append(report.Findings, agentlink.GitScanFinding{
						CommitSHA: baseSHA, Path: relative, BlobSHA256: result.SHA256,
						RuleID: finding.RuleID, RuleVersion: finding.RuleVersion,
						Category: finding.Category, Severity: finding.Severity,
						Confidence: finding.Confidence, Line: finding.Evidence.Line,
					})
				}
			}
			switch result.Reason {
			case "disk_limit", "sandbox_unavailable":
				stopCode = result.Reason
			}
			if stopCode != "" {
				break
			}
		}
	}
	report.FilesProcessed = files
	if stopCode != "" {
		report.ErrorCode = stopCode
		report.Status, report.Coverage = "failed", "failed"
		return report
	}
	if ctx.Err() != nil {
		return fail("scan_timeout")
	}
	if partial {
		report.Status, report.ErrorCode, report.Coverage = "partial", "scan_incomplete", "partial"
	} else {
		report.Status, report.Coverage = "completed", "complete"
	}
	return report
}
