//go:build linux && (amd64 || arm64)

package agentclient

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/detect"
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

func changedGitPaths(ctx context.Context, checkout, baseSHA, headSHA string, limit int) ([]string, bool, error) {
	if !gitCommitPattern.MatchString(baseSHA) || !gitCommitPattern.MatchString(headSHA) {
		return nil, false, errors.New("commit diff Git tidak valid")
	}
	output, err := gitLocalCommand(ctx, checkout, "diff", "--name-only", "-z",
		"--diff-filter=ACMR", baseSHA, headSHA).Output()
	if err != nil {
		return nil, false, err
	}
	paths, truncated := parseChangedGitPaths(output, limit)
	return paths, truncated, nil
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
