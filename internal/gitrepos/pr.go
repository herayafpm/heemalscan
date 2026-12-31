package gitrepos

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/buildinfo"
	"github.com/jackc/pgx/v5"
)

var providerNamePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)

type prProvider string

const (
	providerGitHub          prProvider = "github"
	providerGitLab          prProvider = "gitlab"
	providerBitbucket       prProvider = "bitbucket_cloud"
	providerBitbucketServer prProvider = "bitbucket_server"
)

type prTarget struct {
	Provider    prProvider
	Owner       string
	Repo        string
	ProjectPath string
	Host        string
	HostPort    string
}

func prFindingKey(finding gitPRFinding) string {
	digest := sha256.Sum256([]byte(finding.RuleID + "|" + finding.Path + "|" + strconv.Itoa(finding.Line)))
	return hex.EncodeToString(digest[:])
}

func validPathSegments(value string, min, max int) ([]string, bool) {
	parts := strings.Split(strings.Trim(value, "/"), "/")
	if len(parts) < min || len(parts) > max {
		return nil, false
	}
	for _, part := range parts {
		if !providerNamePattern.MatchString(part) || part == "." || part == ".." {
			return nil, false
		}
	}
	return parts, true
}

func prRepositoryTarget(raw, configured string) (prTarget, bool) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil {
		return prTarget{}, false
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return prTarget{}, false
	}
	provider := strings.ToLower(configured)
	if provider == "" {
		provider = "auto"
	}
	if provider == "auto" {
		switch host {
		case "github.com":
			provider = "github"
		case "gitlab.com":
			provider = "gitlab"
		case "bitbucket.org":
			provider = "bitbucket_cloud"
		default:
			return prTarget{}, false
		}
	}
	path := strings.Trim(parsed.Path, "/")
	switch provider {
	case "github":
		parts, ok := validPathSegments(path, 2, 2)
		if !ok {
			return prTarget{}, false
		}
		repository := strings.TrimSuffix(parts[1], ".git")
		if !providerNamePattern.MatchString(repository) {
			return prTarget{}, false
		}
		if host != "github.com" && !validProviderHost(host) {
			return prTarget{}, false
		}
		return prTarget{providerGitHub, parts[0], repository, parts[0] + "/" + repository, host, parsed.Host}, true
	case "gitlab":
		if host != "gitlab.com" && !validProviderHost(host) {
			return prTarget{}, false
		}
		parts, ok := validPathSegments(path, 2, 10)
		if !ok {
			return prTarget{}, false
		}
		parts[len(parts)-1] = strings.TrimSuffix(parts[len(parts)-1], ".git")
		if !providerNamePattern.MatchString(parts[len(parts)-1]) {
			return prTarget{}, false
		}
		projectPath := strings.Join(parts, "/")
		return prTarget{providerGitLab, parts[0], strings.Join(parts[1:], "/"), projectPath, host, parsed.Host}, true
	case "bitbucket_cloud":
		if host != "bitbucket.org" {
			return prTarget{}, false
		}
		parts, ok := validPathSegments(path, 2, 2)
		if !ok {
			return prTarget{}, false
		}
		repository := strings.TrimSuffix(parts[1], ".git")
		if !providerNamePattern.MatchString(repository) {
			return prTarget{}, false
		}
		return prTarget{providerBitbucket, parts[0], repository, parts[0] + "/" + repository, host, parsed.Host}, true
	case "bitbucket_server":
		if !validProviderHost(host) {
			return prTarget{}, false
		}
		parts := strings.Split(path, "/")
		var project, repository string
		switch {
		case len(parts) >= 4 && parts[0] == "projects" && parts[2] == "repos":
			project, repository = parts[1], strings.TrimSuffix(parts[3], ".git")
		case len(parts) >= 3 && parts[0] == "scm":
			project, repository = parts[1], strings.TrimSuffix(parts[2], ".git")
		case len(parts) == 2:
			project, repository = parts[0], strings.TrimSuffix(parts[1], ".git")
		default:
			return prTarget{}, false
		}
		if !providerNamePattern.MatchString(project) || !providerNamePattern.MatchString(repository) {
			return prTarget{}, false
		}
		return prTarget{providerBitbucketServer, project, repository, project + "/" + repository, host, parsed.Host}, true
	default:
		return prTarget{}, false
	}
}

func validProviderHost(host string) bool {
	if host == "" || len(host) > 253 || strings.Contains(host, "%") {
		return false
	}
	return hostnamePattern.MatchString(host)
}

func (s *Service) isSupportedPRRepositoryURL(raw, provider string) bool {
	_, ok := prRepositoryTarget(raw, provider)
	return ok
}

type gitPRFinding struct {
	Path           string `json:"path"`
	RuleID         string `json:"rule_id"`
	Severity       string `json:"severity"`
	Line           int    `json:"line"`
	Suggestion     string `json:"suggestion,omitempty"`
	Ecosystem      string `json:"-"`
	PackageName    string `json:"-"`
	PackageVersion string `json:"-"`
	FixedVersion   string `json:"-"`
}

type gitPRReport struct {
	ScanID         string
	RepositoryID   string
	PullRequest    int
	CommentID      *int64
	CheckRunID     *int64
	InlineComments map[int]int64
	StaleComments  []stalePRComment
	Ref            string
	Commit         string
	Status         string
	Coverage       string
	ErrorCode      string
	BaseRef        string
	BaseSHA        string
	HeadSHA        string
	RepositoryName string
	RepositoryURL  string
	Target         prTarget
	Findings       []gitPRFinding
}

type stalePRComment struct {
	Key string
	ID  int64
}

type GitPRReportSummary struct {
	ScanID            string    `json:"scan_id"`
	PullRequestNumber int       `json:"pull_request_number"`
	Ref               string    `json:"ref"`
	ResolvedCommit    string    `json:"resolved_commit,omitempty"`
	Status            string    `json:"status"`
	Attempts          int       `json:"attempts"`
	LastError         string    `json:"last_error,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

func (s *Service) claimGitPRReport(ctx context.Context) (gitPRReport, string, bool, error) {
	var report gitPRReport
	var secret string
	found := false
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE heemalscan.git_pr_reports
			SET status='pending',updated_at=clock_timestamp()
			WHERE status='processing' AND updated_at < clock_timestamp() - interval '5 minutes'`); err != nil {
			return err
		}
		var credentialKind, provider string
		var ciphertext []byte
		var attempts int
		var commentID, checkRunID *int64
		err := tx.QueryRow(ctx, `SELECT p.scan_id::text,p.repository_id::text,p.pull_request_number,
			p.attempts,p.comment_id,p.check_run_id,s.ref,s.resolved_commit,s.status,s.coverage,COALESCE(s.error_code,''),
			s.base_ref,s.base_sha,s.head_sha,r.name,r.normalized_url,r.pr_provider,COALESCE(c.kind,''),c.secret_ciphertext
			FROM heemalscan.git_pr_reports p
			JOIN heemalscan.git_repository_scans s ON s.id=p.scan_id
			JOIN heemalscan.git_repositories r ON r.id=p.repository_id
			LEFT JOIN heemalscan.git_credentials c ON c.id=r.credential_id AND c.revoked_at IS NULL
			WHERE p.status IN ('pending','failed') AND p.attempts < 5
			ORDER BY p.updated_at,p.scan_id LIMIT 1 FOR UPDATE OF p SKIP LOCKED`).
			Scan(&report.ScanID, &report.RepositoryID, &report.PullRequest, &attempts, &commentID, &checkRunID,
				&report.Ref, &report.Commit, &report.Status, &report.Coverage, &report.ErrorCode,
				&report.BaseRef, &report.BaseSHA, &report.HeadSHA, &report.RepositoryName,
				&report.RepositoryURL, &provider, &credentialKind, &ciphertext)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		report.CommentID = commentID
		report.CheckRunID = checkRunID
		if credentialKind != "token" || len(ciphertext) == 0 {
			_, err = tx.Exec(ctx, `UPDATE heemalscan.git_pr_reports
				SET status='failed',attempts=attempts+1,last_error='credential_unavailable',updated_at=clock_timestamp()
				WHERE scan_id=$1`, report.ScanID)
			return err
		}
		target, ok := prRepositoryTarget(report.RepositoryURL, provider)
		if !ok {
			_, err = tx.Exec(ctx, `UPDATE heemalscan.git_pr_reports
				SET status='failed',attempts=attempts+1,last_error='unsupported_repository_host',updated_at=clock_timestamp()
				WHERE scan_id=$1`, report.ScanID)
			return err
		}
		report.Target = target
		if report.Commit == "" {
			report.Commit = report.HeadSHA
		}
		if report.Commit == "" || !scanCommit(report.Commit) {
			_, err = tx.Exec(ctx, `UPDATE heemalscan.git_pr_reports
				SET status='failed',attempts=attempts+1,last_error='missing_commit',updated_at=clock_timestamp()
				WHERE scan_id=$1`, report.ScanID)
			return err
		}
		secret, err = s.open("token", ciphertext)
		if err != nil {
			_, err = tx.Exec(ctx, `UPDATE heemalscan.git_pr_reports
				SET status='failed',attempts=attempts+1,last_error='credential_unreadable',updated_at=clock_timestamp()
				WHERE scan_id=$1`, report.ScanID)
			return err
		}
		rows, err := tx.Query(ctx, `SELECT path,rule_id,severity,line FROM heemalscan.git_scan_findings
			WHERE scan_id=$1 ORDER BY array_position(ARRAY['critical','high','medium','low','info'],severity),
			path,rule_id,line LIMIT 10`, report.ScanID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var item gitPRFinding
			if err := rows.Scan(&item.Path, &item.RuleID, &item.Severity, &item.Line); err != nil {
				rows.Close()
				return err
			}
			report.Findings = append(report.Findings, item)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT location,advisory_id,severity,package_name,package_version,
			ecosystem,fixed_version
			FROM heemalscan.git_scan_vulnerabilities WHERE scan_id=$1 AND applicability='affected'
			ORDER BY severity,package_name,package_version,advisory_id LIMIT 10`, report.ScanID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var location, advisory, severity, packageName, packageVersion, ecosystem, fixedVersion string
			if err := rows.Scan(&location, &advisory, &severity, &packageName, &packageVersion,
				&ecosystem, &fixedVersion); err != nil {
				rows.Close()
				return err
			}
			report.Findings = append(report.Findings, gitPRFinding{
				Path:     location,
				RuleID:   "vuln:" + advisory + " (" + packageName + "@" + packageVersion + ")",
				Severity: severity, Line: 1,
				Suggestion:     vulnerabilityFixSuggestion(ecosystem, packageName, packageVersion, fixedVersion),
				Ecosystem:      ecosystem,
				PackageName:    packageName,
				PackageVersion: packageVersion,
				FixedVersion:   fixedVersion,
			})
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		report.InlineComments = map[int]int64{}
		findingKeys := []string{}
		keyToIndex := map[string]int{}
		for index, finding := range report.Findings {
			if finding.Line <= 0 || finding.Path == "" {
				continue
			}
			key := prFindingKey(finding)
			findingKeys = append(findingKeys, key)
			keyToIndex[key] = index
		}
		if len(findingKeys) > 0 {
			rows, err = tx.Query(ctx, `SELECT finding_key,comment_id FROM heemalscan.git_pr_inline_comments
				WHERE repository_id=$1 AND pull_request_number=$2 AND finding_key=ANY($3)`,
				report.RepositoryID, report.PullRequest, findingKeys)
			if err != nil {
				return err
			}
			for rows.Next() {
				var key string
				var commentID int64
				if err := rows.Scan(&key, &commentID); err != nil {
					rows.Close()
					return err
				}
				if index, ok := keyToIndex[key]; ok {
					report.InlineComments[index] = commentID
				}
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				return err
			}
		}
		rows, err = tx.Query(ctx, `SELECT finding_key,comment_id FROM heemalscan.git_pr_inline_comments
			WHERE repository_id=$1 AND pull_request_number=$2 AND NOT (finding_key=ANY($3))`,
			report.RepositoryID, report.PullRequest, findingKeys)
		if err != nil {
			return err
		}
		for rows.Next() {
			var item stalePRComment
			if err := rows.Scan(&item.Key, &item.ID); err != nil {
				rows.Close()
				return err
			}
			report.StaleComments = append(report.StaleComments, item)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE heemalscan.git_pr_reports
			SET status='processing',attempts=attempts+1,updated_at=clock_timestamp()
			WHERE scan_id=$1`, report.ScanID); err != nil {
			return err
		}
		found = true
		return nil
	})
	return report, secret, found, err
}

func (s *Service) ProcessGitPRReports(ctx context.Context, limit int) (int, error) {
	if limit < 1 || limit > 20 {
		return 0, ErrInvalid
	}
	sent := 0
	for index := 0; index < limit; index++ {
		report, secret, found, err := s.claimGitPRReport(ctx)
		if err != nil {
			return sent, err
		}
		if !found {
			break
		}
		commentID, inline, checkRunID, sendErr := s.sendGitPRReport(ctx, secret, report)
		if sendErr != nil {
			message := sendErr.Error()
			if len(message) > 256 {
				message = message[:256]
			}
			if _, err := s.db.Exec(ctx, `UPDATE heemalscan.git_pr_reports
				SET status='failed',last_error=$2,updated_at=clock_timestamp() WHERE scan_id=$1`,
				report.ScanID, message); err != nil {
				return sent, err
			}
			continue
		}
		if err := s.saveGitPRComments(ctx, report, inline); err != nil {
			return sent, err
		}
		_ = s.cleanupStalePRComments(ctx, secret, report)
		if _, err := s.db.Exec(ctx, `UPDATE heemalscan.git_pr_reports
			SET status='sent',last_error='',comment_id=$2,
				check_run_id=CASE WHEN $3::bigint > 0 THEN $3::bigint ELSE check_run_id END,
				updated_at=clock_timestamp() WHERE scan_id=$1`,
			report.ScanID, commentID, checkRunID); err != nil {
			return sent, err
		}
		_, _ = s.db.Exec(ctx, `INSERT INTO heemalscan.audit_events
			(correlation_id,action,object_type,object_id,outcome,redacted_details)
			VALUES($1,'git.pr.reported','git_repository',$2,'success',
			       jsonb_build_object('scan_id',$3::text,'pull_request',$4::integer,'provider',$5::text))`,
			agentlink.NewID(), report.RepositoryID, report.ScanID, report.PullRequest, string(report.Target.Provider))
		sent++
	}
	return sent, nil
}

func (s *Service) saveGitPRComments(ctx context.Context, report gitPRReport, comments map[int]int64) error {
	if len(comments) == 0 {
		return nil
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		for ordinal, commentID := range comments {
			if commentID <= 0 || ordinal < 0 || ordinal >= len(report.Findings) {
				continue
			}
			finding := report.Findings[ordinal]
			if finding.Line <= 0 || finding.Path == "" {
				continue
			}
			key := prFindingKey(finding)
			if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.git_pr_inline_comments
				(repository_id,pull_request_number,finding_key,comment_id) VALUES($1,$2,$3,$4)
				ON CONFLICT(repository_id,pull_request_number,finding_key) DO UPDATE SET
					comment_id=EXCLUDED.comment_id,updated_at=clock_timestamp()`,
				report.RepositoryID, report.PullRequest, key, commentID); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Service) cleanupStalePRComments(ctx context.Context, token string, report gitPRReport) error {
	if len(report.StaleComments) == 0 || report.Status != "completed" || report.Coverage != "complete" {
		return nil
	}
	client := s.prHTTPClient()
	base := s.providerAPIBase(report.Target)
	for _, stale := range report.StaleComments {
		if stale.ID <= 0 {
			continue
		}
		var endpoint string
		var headers map[string]string
		switch report.Target.Provider {
		case providerGitHub:
			headers = githubHeaders(token)
			endpoint = fmt.Sprintf("%s/repos/%s/%s/pulls/comments/%d", base,
				url.PathEscape(report.Target.Owner), url.PathEscape(report.Target.Repo), stale.ID)
		case providerGitLab:
			headers = map[string]string{
				"PRIVATE-TOKEN": token, "Accept": "application/json",
				"User-Agent": "HeemalScan/" + buildinfo.Current().Version,
			}
			endpoint = fmt.Sprintf("%s/projects/%s/merge_requests/%d/notes/%d", base,
				url.PathEscape(report.Target.ProjectPath), report.PullRequest, stale.ID)
		case providerBitbucket:
			headers = map[string]string{
				"Authorization": "Bearer " + token, "Accept": "application/json",
				"User-Agent": "HeemalScan/" + buildinfo.Current().Version,
			}
			endpoint = fmt.Sprintf("%s/repositories/%s/%s/pullrequests/%d/comments/%d", base,
				url.PathEscape(report.Target.Owner), url.PathEscape(report.Target.Repo), report.PullRequest, stale.ID)
		case providerBitbucketServer:
			headers = map[string]string{
				"Authorization": "Bearer " + token, "Accept": "application/json",
				"User-Agent": "HeemalScan/" + buildinfo.Current().Version,
			}
			project := url.PathEscape(strings.ToUpper(report.Target.Owner))
			repository := url.PathEscape(report.Target.Repo)
			version, err := s.bitbucketServerCommentVersion(ctx, client, headers, base, project, repository,
				report.PullRequest, stale.ID)
			if err != nil {
				continue
			}
			endpoint = fmt.Sprintf("%s/projects/%s/repos/%s/pull-requests/%d/comments/%d?version=%d",
				base, project, repository, report.PullRequest, stale.ID, version)
		default:
			continue
		}
		if err := doJSONRequest(ctx, client, http.MethodDelete, endpoint, headers, nil, nil); err != nil {
			continue
		}
		_, _ = s.db.Exec(ctx, `DELETE FROM heemalscan.git_pr_inline_comments
			WHERE repository_id=$1 AND pull_request_number=$2 AND finding_key=$3`,
			report.RepositoryID, report.PullRequest, stale.Key)
	}
	return nil
}

func (s *Service) sendGitPRReport(ctx context.Context, token string, report gitPRReport) (int64, map[int]int64, int64, error) {
	switch report.Target.Provider {
	case providerGitHub:
		commentID, inline, checkRunID, err := s.sendGitHubPRReport(ctx, token, report)
		return commentID, inline, checkRunID, err
	case providerGitLab:
		commentID, inline, err := s.sendGitLabPRReport(ctx, token, report)
		return commentID, inline, 0, err
	case providerBitbucket:
		commentID, inline, err := s.sendBitbucketPRReport(ctx, token, report)
		return commentID, inline, 0, err
	case providerBitbucketServer:
		commentID, inline, err := s.sendBitbucketServerPRReport(ctx, token, report)
		return commentID, inline, 0, err
	default:
		return 0, nil, 0, errors.New("unsupported_provider")
	}
}

func prStatus(report gitPRReport) (string, string) {
	findings := len(report.Findings)
	if report.Status == "failed" || report.Status == "canceled" {
		return "failure", "HeemalScan: scan " + report.Status
	}
	if findings > 0 {
		return "failure", fmt.Sprintf("HeemalScan: %d findings", findings)
	}
	if report.Status == "partial" || report.Coverage == "partial" {
		return "success", "HeemalScan: scan completed with partial coverage"
	}
	return "success", "HeemalScan: no findings"
}

func (s *Service) providerAPIBase(target prTarget) string {
	switch target.Provider {
	case providerGitHub:
		if target.Host == "github.com" || s.githubAPI != defaultGitHubAPI {
			return strings.TrimRight(s.githubAPI, "/")
		}
		return "https://" + target.HostPort + "/api/v3"
	case providerGitLab:
		if target.Host == "gitlab.com" || s.gitlabAPI != defaultGitLabAPI {
			return strings.TrimRight(s.gitlabAPI, "/")
		}
		return "https://" + target.HostPort + "/api/v4"
	case providerBitbucket:
		if target.Host == "bitbucket.org" || s.bitbucketAPI != defaultBitbucketAPI {
			return strings.TrimRight(s.bitbucketAPI, "/")
		}
		return "https://" + target.HostPort + "/2.0"
	case providerBitbucketServer:
		return s.bitbucketServerRoot(target) + "/rest/api/1.0"
	default:
		return ""
	}
}

func (s *Service) bitbucketServerRoot(target prTarget) string {
	if s.bitbucketAPI != defaultBitbucketAPI {
		return strings.TrimSuffix(strings.TrimRight(s.bitbucketAPI, "/"), "/rest/api/1.0")
	}
	return "https://" + target.HostPort
}

func (s *Service) sendGitHubPRReport(ctx context.Context, token string, report gitPRReport) (int64, map[int]int64, int64, error) {
	base := s.providerAPIBase(report.Target)
	client := s.prHTTPClient()
	state, description := prStatus(report)
	statusPayload := map[string]any{
		"state": state, "context": "heemalscan/git-scan", "description": description,
	}
	if err := doJSONRequest(ctx, client, http.MethodPost,
		fmt.Sprintf("%s/repos/%s/%s/statuses/%s", base, url.PathEscape(report.Target.Owner),
			url.PathEscape(report.Target.Repo), report.Commit),
		githubHeaders(token), statusPayload, nil); err != nil {
		return 0, nil, 0, err
	}
	body := renderGitPRComment(report)
	var response struct {
		ID int64 `json:"id"`
	}
	if report.CommentID != nil && *report.CommentID > 0 {
		if err := doJSONRequest(ctx, client, http.MethodPatch,
			fmt.Sprintf("%s/repos/%s/%s/issues/comments/%d", base, url.PathEscape(report.Target.Owner),
				url.PathEscape(report.Target.Repo), *report.CommentID),
			githubHeaders(token), map[string]string{"body": body}, &response); err != nil {
			return 0, nil, 0, err
		}
		if response.ID == 0 {
			response.ID = *report.CommentID
		}
	} else {
		if err := doJSONRequest(ctx, client, http.MethodPost,
			fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments", base, url.PathEscape(report.Target.Owner),
				url.PathEscape(report.Target.Repo), report.PullRequest),
			githubHeaders(token), map[string]string{"body": body}, &response); err != nil {
			return 0, nil, 0, err
		}
		if response.ID <= 0 {
			return 0, nil, 0, errors.New("github_comment_response_invalid")
		}
	}
	diff, _ := s.fetchPRDiff(ctx, client, token, report)
	checkPayload := githubCheckRunPayload(report, state, description, diff)
	checkRunID := int64(0)
	var checkResponse struct {
		ID int64 `json:"id"`
	}
	if report.CheckRunID != nil && *report.CheckRunID > 0 {
		delete(checkPayload, "head_sha")
		if err := doJSONRequest(ctx, client, http.MethodPatch,
			fmt.Sprintf("%s/repos/%s/%s/check-runs/%d", base, url.PathEscape(report.Target.Owner),
				url.PathEscape(report.Target.Repo), *report.CheckRunID),
			githubHeaders(token), checkPayload, &checkResponse); err == nil {
			checkRunID = *report.CheckRunID
			if checkResponse.ID > 0 {
				checkRunID = checkResponse.ID
			}
		}
	} else if err := doJSONRequest(ctx, client, http.MethodPost,
		fmt.Sprintf("%s/repos/%s/%s/check-runs", base, url.PathEscape(report.Target.Owner),
			url.PathEscape(report.Target.Repo)),
		githubHeaders(token), checkPayload, &checkResponse); err == nil && checkResponse.ID > 0 {
		checkRunID = checkResponse.ID
	}
	inline := map[int]int64{}
	for index, finding := range report.Findings {
		if finding.Line <= 0 || finding.Path == "" {
			continue
		}
		position, ok, replacement := diff.suggestionPosition(finding)
		if !ok {
			continue
		}
		inlineBody := inlinePRCommentBody(finding)
		if replacement != "" {
			inlineBody += "\n\n```suggestion\n" + replacement + "\n```"
		}
		var inlineResponse struct {
			ID int64 `json:"id"`
		}
		if existing := report.InlineComments[index]; existing > 0 {
			if err := doJSONRequest(ctx, client, http.MethodPatch,
				fmt.Sprintf("%s/repos/%s/%s/pulls/comments/%d", base, url.PathEscape(report.Target.Owner),
					url.PathEscape(report.Target.Repo), existing),
				githubHeaders(token), map[string]string{"body": inlineBody}, &inlineResponse); err == nil {
				if inlineResponse.ID == 0 {
					inlineResponse.ID = existing
				}
				inline[index] = inlineResponse.ID
			}
			continue
		}
		side := "RIGHT"
		if position.Old {
			side = "LEFT"
		}
		payload := map[string]any{
			"body": inlineBody, "commit_id": report.Commit, "path": position.Path,
			"line": position.Line, "side": side,
		}
		if err := doJSONRequest(ctx, client, http.MethodPost,
			fmt.Sprintf("%s/repos/%s/%s/pulls/%d/comments", base, url.PathEscape(report.Target.Owner),
				url.PathEscape(report.Target.Repo), report.PullRequest),
			githubHeaders(token), payload, &inlineResponse); err == nil && inlineResponse.ID > 0 {
			inline[index] = inlineResponse.ID
		}
	}
	return response.ID, inline, checkRunID, nil
}

func githubCheckRunPayload(report gitPRReport, state, description string, diff *prDiffIndex) map[string]any {
	conclusion := "success"
	if state == "failure" {
		conclusion = "failure"
	}
	output := map[string]any{
		"title": description, "summary": description,
	}
	annotations := make([]map[string]any, 0, 50)
	for _, finding := range report.Findings {
		if len(annotations) >= 50 || finding.Line <= 0 || finding.Path == "" || diff == nil {
			continue
		}
		position, ok := diff.position(finding.Path, finding.Line)
		if !ok || position.Old {
			continue
		}
		level := "warning"
		switch finding.Severity {
		case "critical", "high":
			level = "failure"
		case "low", "info":
			level = "notice"
		}
		message := fmt.Sprintf("Rule %s flagged this line.", finding.RuleID)
		if finding.Suggestion != "" {
			message += " Suggested fix: " + finding.Suggestion
		}
		if len(message) > 1200 {
			message = message[:1200]
		}
		annotations = append(annotations, map[string]any{
			"path": position.Path, "start_line": position.Line, "end_line": position.Line,
			"annotation_level": level,
			"title":            fmt.Sprintf("HeemalScan %s finding", finding.Severity),
			"message":          message,
		})
	}
	if len(annotations) > 0 {
		output["annotations"] = annotations
	}
	return map[string]any{
		"name": "HeemalScan Git scan", "head_sha": report.Commit, "status": "completed",
		"conclusion": conclusion, "completed_at": time.Now().UTC().Format(time.RFC3339),
		"output": output,
	}
}

func (s *Service) sendGitLabPRReport(ctx context.Context, token string, report gitPRReport) (int64, map[int]int64, error) {
	base := s.providerAPIBase(report.Target)
	client := s.prHTTPClient()
	state, description := prStatus(report)
	gitlabState := "success"
	if state == "failure" {
		gitlabState = "failed"
	}
	project := url.PathEscape(report.Target.ProjectPath)
	headers := map[string]string{
		"PRIVATE-TOKEN": token, "Accept": "application/json",
		"User-Agent": "HeemalScan/" + buildinfo.Current().Version,
	}
	if err := doJSONRequest(ctx, client, http.MethodPost,
		fmt.Sprintf("%s/projects/%s/statuses/%s", base, project, report.Commit), headers,
		map[string]any{"state": gitlabState, "name": "heemalscan/git-scan", "description": description}, nil); err != nil {
		return 0, nil, err
	}
	body := renderGitPRComment(report)
	var response struct {
		ID int64 `json:"id"`
	}
	if report.CommentID != nil && *report.CommentID > 0 {
		if err := doJSONRequest(ctx, client, http.MethodPut,
			fmt.Sprintf("%s/projects/%s/merge_requests/%d/notes/%d", base, project, report.PullRequest, *report.CommentID),
			headers, map[string]string{"body": body}, &response); err != nil {
			return 0, nil, err
		}
		if response.ID == 0 {
			response.ID = *report.CommentID
		}
	} else {
		if err := doJSONRequest(ctx, client, http.MethodPost,
			fmt.Sprintf("%s/projects/%s/merge_requests/%d/notes", base, project, report.PullRequest),
			headers, map[string]string{"body": body}, &response); err != nil {
			return 0, nil, err
		}
		if response.ID <= 0 {
			return 0, nil, errors.New("gitlab_note_response_invalid")
		}
	}
	inline := map[int]int64{}
	head := report.HeadSHA
	if head == "" {
		head = report.Commit
	}
	diff, _ := s.fetchPRDiff(ctx, client, token, report)
	for index, finding := range report.Findings {
		if finding.Line <= 0 || finding.Path == "" || report.BaseSHA == "" || head == "" {
			continue
		}
		position, ok := diff.position(finding.Path, finding.Line)
		if !ok {
			continue
		}
		inlineBody := inlinePRCommentBody(finding)
		var inlineResponse struct {
			ID    string `json:"id"`
			Notes []struct {
				ID int64 `json:"id"`
			} `json:"notes"`
		}
		if existing := report.InlineComments[index]; existing > 0 {
			if err := doJSONRequest(ctx, client, http.MethodPut,
				fmt.Sprintf("%s/projects/%s/merge_requests/%d/notes/%d", base, project, report.PullRequest, existing),
				headers, map[string]string{"body": inlineBody}, &inlineResponse); err == nil {
				if inlineResponse.ID != "" {
					inline[index] = existing
				}
			}
			continue
		}
		positionPayload := map[string]any{
			"position_type": "text", "base_sha": report.BaseSHA, "start_sha": report.BaseSHA,
			"head_sha": head, "old_path": position.Path, "new_path": position.Path,
		}
		if position.Old {
			positionPayload["old_line"] = position.Line
		} else {
			positionPayload["new_line"] = position.Line
		}
		payload := map[string]any{"body": inlineBody, "position": positionPayload}
		if err := doJSONRequest(ctx, client, http.MethodPost,
			fmt.Sprintf("%s/projects/%s/merge_requests/%d/discussions", base, project, report.PullRequest),
			headers, payload, &inlineResponse); err == nil {
			if len(inlineResponse.Notes) > 0 && inlineResponse.Notes[0].ID > 0 {
				inline[index] = inlineResponse.Notes[0].ID
			}
		}
	}
	return response.ID, inline, nil
}

func (s *Service) sendBitbucketPRReport(ctx context.Context, token string, report gitPRReport) (int64, map[int]int64, error) {
	base := s.providerAPIBase(report.Target)
	client := s.prHTTPClient()
	state, description := prStatus(report)
	bitbucketState := "SUCCESSFUL"
	if state == "failure" {
		bitbucketState = "FAILED"
	}
	headers := map[string]string{
		"Authorization": "Bearer " + token, "Accept": "application/json",
		"User-Agent": "HeemalScan/" + buildinfo.Current().Version,
	}
	repository := fmt.Sprintf("%s/%s", url.PathEscape(report.Target.Owner), url.PathEscape(report.Target.Repo))
	if err := doJSONRequest(ctx, client, http.MethodPost,
		fmt.Sprintf("%s/repositories/%s/commit/%s/statuses/build", base, repository, report.Commit), headers,
		map[string]any{"key": "heemalscan/git-scan", "state": bitbucketState,
			"name": "HeemalScan Git scan", "description": description}, nil); err != nil {
		return 0, nil, err
	}
	body := renderGitPRComment(report)
	payload := map[string]any{"content": map[string]string{"raw": body}}
	var response struct {
		ID int64 `json:"id"`
	}
	if report.CommentID != nil && *report.CommentID > 0 {
		if err := doJSONRequest(ctx, client, http.MethodPut,
			fmt.Sprintf("%s/repositories/%s/pullrequests/%d/comments/%d", base, repository,
				report.PullRequest, *report.CommentID),
			headers, payload, &response); err != nil {
			return 0, nil, err
		}
		if response.ID == 0 {
			response.ID = *report.CommentID
		}
	} else {
		if err := doJSONRequest(ctx, client, http.MethodPost,
			fmt.Sprintf("%s/repositories/%s/pullrequests/%d/comments", base, repository, report.PullRequest),
			headers, payload, &response); err != nil {
			return 0, nil, err
		}
		if response.ID <= 0 {
			return 0, nil, errors.New("bitbucket_comment_response_invalid")
		}
	}
	inline := map[int]int64{}
	diff, _ := s.fetchPRDiff(ctx, client, token, report)
	for index, finding := range report.Findings {
		if finding.Line <= 0 || finding.Path == "" {
			continue
		}
		position, ok := diff.position(finding.Path, finding.Line)
		if !ok {
			continue
		}
		inlineBody := inlinePRCommentBody(finding)
		var inlineResponse struct {
			ID int64 `json:"id"`
		}
		if existing := report.InlineComments[index]; existing > 0 {
			if err := doJSONRequest(ctx, client, http.MethodPut,
				fmt.Sprintf("%s/repositories/%s/pullrequests/%d/comments/%d", base, repository,
					report.PullRequest, existing),
				headers, map[string]any{"content": map[string]string{"raw": inlineBody}}, &inlineResponse); err == nil {
				if inlineResponse.ID == 0 {
					inlineResponse.ID = existing
				}
				inline[index] = inlineResponse.ID
			}
			continue
		}
		inlineLocation := map[string]any{"path": position.Path}
		if position.Old {
			inlineLocation["from"] = position.Line
		} else {
			inlineLocation["to"] = position.Line
		}
		inlinePayload := map[string]any{
			"content": map[string]string{"raw": inlineBody},
			"inline":  inlineLocation,
		}
		if err := doJSONRequest(ctx, client, http.MethodPost,
			fmt.Sprintf("%s/repositories/%s/pullrequests/%d/comments", base, repository, report.PullRequest),
			headers, inlinePayload, &inlineResponse); err == nil && inlineResponse.ID > 0 {
			inline[index] = inlineResponse.ID
		}
	}
	return response.ID, inline, nil
}

func (s *Service) bitbucketServerCommentVersion(ctx context.Context, client *http.Client,
	headers map[string]string, base, project, repository string, pullRequest int, commentID int64) (int, error) {
	var response struct {
		Version int `json:"version"`
	}
	endpoint := fmt.Sprintf("%s/projects/%s/repos/%s/pull-requests/%d/comments/%d", base, project,
		repository, pullRequest, commentID)
	if err := doJSONRequest(ctx, client, http.MethodGet, endpoint, headers, nil, &response); err != nil {
		return 0, err
	}
	return response.Version, nil
}

func (s *Service) sendBitbucketServerPRReport(ctx context.Context, token string, report gitPRReport) (int64, map[int]int64, error) {
	client := s.prHTTPClient()
	state, description := prStatus(report)
	bitbucketState := "SUCCESSFUL"
	if state == "failure" {
		bitbucketState = "FAILED"
	}
	headers := map[string]string{
		"Authorization": "Bearer " + token, "Accept": "application/json",
		"User-Agent": "HeemalScan/" + buildinfo.Current().Version,
	}
	root := s.bitbucketServerRoot(report.Target)
	if err := doJSONRequest(ctx, client, http.MethodPost,
		fmt.Sprintf("%s/rest/build-status/1.0/commits/%s", root, report.Commit), headers,
		map[string]any{"key": "heemalscan/git-scan", "state": bitbucketState,
			"name": "HeemalScan Git scan", "description": description, "url": ""}, nil); err != nil {
		return 0, nil, err
	}
	base := s.providerAPIBase(report.Target)
	project := url.PathEscape(strings.ToUpper(report.Target.Owner))
	repository := url.PathEscape(report.Target.Repo)
	body := renderGitPRComment(report)
	var response struct {
		ID int64 `json:"id"`
	}
	if report.CommentID != nil && *report.CommentID > 0 {
		version, err := s.bitbucketServerCommentVersion(ctx, client, headers, base, project, repository,
			report.PullRequest, *report.CommentID)
		if err != nil {
			return 0, nil, err
		}
		if err := doJSONRequest(ctx, client, http.MethodPut,
			fmt.Sprintf("%s/projects/%s/repos/%s/pull-requests/%d/comments/%d", base, project,
				repository, report.PullRequest, *report.CommentID),
			headers, map[string]any{"text": body, "version": version}, &response); err != nil {
			return 0, nil, err
		}
		if response.ID == 0 {
			response.ID = *report.CommentID
		}
	} else {
		if err := doJSONRequest(ctx, client, http.MethodPost,
			fmt.Sprintf("%s/projects/%s/repos/%s/pull-requests/%d/comments", base, project,
				repository, report.PullRequest),
			headers, map[string]string{"text": body}, &response); err != nil {
			return 0, nil, err
		}
		if response.ID <= 0 {
			return 0, nil, errors.New("bitbucket_server_comment_response_invalid")
		}
	}
	inline := map[int]int64{}
	diff, _ := s.fetchPRDiff(ctx, client, token, report)
	for index, finding := range report.Findings {
		if finding.Line <= 0 || finding.Path == "" {
			continue
		}
		position, ok := diff.position(finding.Path, finding.Line)
		if !ok {
			continue
		}
		inlineBody := inlinePRCommentBody(finding)
		var inlineResponse struct {
			ID int64 `json:"id"`
		}
		if existing := report.InlineComments[index]; existing > 0 {
			version, err := s.bitbucketServerCommentVersion(ctx, client, headers, base, project, repository,
				report.PullRequest, existing)
			if err != nil {
				continue
			}
			if err := doJSONRequest(ctx, client, http.MethodPut,
				fmt.Sprintf("%s/projects/%s/repos/%s/pull-requests/%d/comments/%d", base, project,
					repository, report.PullRequest, existing),
				headers, map[string]any{"text": inlineBody, "version": version}, &inlineResponse); err == nil {
				if inlineResponse.ID == 0 {
					inlineResponse.ID = existing
				}
				inline[index] = inlineResponse.ID
			}
			continue
		}
		fileType := "TO"
		if position.Old {
			fileType = "FROM"
		}
		inlinePayload := map[string]any{
			"text":     inlineBody,
			"severity": "NORMAL",
			"anchor": map[string]any{
				"diffType": "EFFECTIVE", "path": position.Path, "line": position.Line,
				"lineType": position.LineType, "fileType": fileType,
			},
		}
		if err := doJSONRequest(ctx, client, http.MethodPost,
			fmt.Sprintf("%s/projects/%s/repos/%s/pull-requests/%d/comments", base, project,
				repository, report.PullRequest),
			headers, inlinePayload, &inlineResponse); err == nil && inlineResponse.ID > 0 {
			inline[index] = inlineResponse.ID
		}
	}
	return response.ID, inline, nil
}

func (s *Service) prHTTPClient() *http.Client {
	if s.githubClient != nil {
		return s.githubClient
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func githubHeaders(token string) map[string]string {
	return map[string]string{
		"Authorization":        "Bearer " + token,
		"Accept":               "application/vnd.github+json",
		"X-GitHub-Api-Version": "2022-11-28",
		"User-Agent":           "HeemalScan/" + buildinfo.Current().Version,
	}
}

func vulnerabilityFixSuggestion(ecosystem, name, version, fixed string) string {
	if fixed == "" {
		return fmt.Sprintf("Review the advisory and upgrade `%s` from `%s` to a fixed release.", name, version)
	}
	var command string
	switch ecosystem {
	case "npm":
		command = fmt.Sprintf("npm install %s@%s", name, fixed)
	case "PyPI":
		command = fmt.Sprintf(`pip install --upgrade "%s>=%s"`, name, fixed)
	case "Packagist":
		command = fmt.Sprintf("composer require %s:%s", name, fixed)
	case "Go":
		target := fixed
		if !strings.HasPrefix(target, "v") {
			target = "v" + target
		}
		command = fmt.Sprintf("go get %s@%s", name, target)
	case "NuGet":
		command = fmt.Sprintf("dotnet add package %s --version %s", name, fixed)
	case "crates.io":
		command = fmt.Sprintf("cargo update -p %s --precise %s", name, fixed)
	case "Maven":
		command = fmt.Sprintf("update the %s version to %s in the Maven build file", name, fixed)
	case "RubyGems":
		command = fmt.Sprintf("bundle update %s (target %s or later)", name, fixed)
	case "SwiftURL":
		command = fmt.Sprintf("update the Swift package requirement to %s and run swift package update", fixed)
	case "Pub":
		command = fmt.Sprintf("dart pub upgrade %s (target %s or later)", name, fixed)
	case "Hex":
		command = fmt.Sprintf("update %s to %s or later and run mix deps.update %s", name, fixed, name)
	default:
		command = fmt.Sprintf("upgrade %s to %s or later", name, fixed)
	}
	return fmt.Sprintf("Upgrade `%s` from `%s` to `%s` or later (%s).", name, version, fixed, command)
}

func inlinePRCommentBody(finding gitPRFinding) string {
	body := fmt.Sprintf("**HeemalScan** severity `%s`\n\nLine %d in this pull request was flagged by rule `%s`.",
		finding.Severity, finding.Line, finding.RuleID)
	if finding.Suggestion != "" {
		body += "\n\nSuggested fix: " + finding.Suggestion
	}
	return body
}

func renderGitPRComment(report gitPRReport) string {
	var builder strings.Builder
	builder.WriteString("## HeemalScan Git scan\n\n")
	builder.WriteString("- Repository: `" + report.RepositoryName + "`\n")
	builder.WriteString("- Commit: `" + report.Commit + "`\n")
	builder.WriteString("- Status: `" + report.Status + "`")
	if report.Coverage != "" {
		builder.WriteString(" (coverage `" + report.Coverage + "`)")
	}
	builder.WriteString("\n")
	if report.ErrorCode != "" {
		builder.WriteString("- Error code: `" + report.ErrorCode + "`\n")
	}
	builder.WriteString(fmt.Sprintf("- Findings: %d\n", len(report.Findings)))
	if len(report.Findings) > 0 {
		builder.WriteString("\n| Severity | Path | Rule |\n| --- | --- | --- |\n")
		for _, finding := range report.Findings {
			location := finding.Path
			if finding.Line > 0 {
				location = fmt.Sprintf("%s:%d", finding.Path, finding.Line)
			}
			location = strings.ReplaceAll(strings.ReplaceAll(location, "|", "\\|"), "\n", " ")
			builder.WriteString(fmt.Sprintf("| %s | `%s` | `%s` |\n", finding.Severity, location, finding.RuleID))
		}
		suggestions := 0
		for _, finding := range report.Findings {
			if finding.Suggestion == "" {
				continue
			}
			if suggestions == 0 {
				builder.WriteString("\n### Suggested fixes\n\n")
			}
			suggestions++
			builder.WriteString(fmt.Sprintf("- `%s`: %s\n", finding.RuleID, finding.Suggestion))
		}
		builder.WriteString("\nOnly the first findings are shown; see the HeemalScan dashboard for the full report.\n")
	}
	body := builder.String()
	if len(body) > 60000 {
		body = body[:60000]
	}
	return body
}

func doJSONRequest(ctx context.Context, client *http.Client, method, endpoint string,
	headers map[string]string, input, output any) error {
	var body io.Reader
	if input != nil {
		encoded, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return errors.New("pr_request_invalid")
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	if input != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(request)
	if err != nil {
		return errors.New("pr_request_failed")
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return errors.New("pr_response_unreadable")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("pr_api_status_%d", response.StatusCode)
	}
	if output != nil && len(data) > 0 {
		if err := json.Unmarshal(data, output); err != nil {
			return errors.New("pr_response_invalid")
		}
	}
	return nil
}

func (s *Service) ListGitPRReports(ctx context.Context, actor auth.Principal, repositoryID string, limit int) ([]GitPRReportSummary, error) {
	if err := requireAdmin(actor); err != nil {
		return nil, err
	}
	if !agentlink.IDPattern.MatchString(repositoryID) || limit < 1 || limit > 100 {
		return nil, ErrInvalid
	}
	var exists bool
	if err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.git_repositories WHERE id=$1)`, repositoryID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrNotFound
	}
	rows, err := s.db.Query(ctx, `SELECT p.scan_id::text,p.pull_request_number,s.ref,s.resolved_commit,
		p.status,p.attempts,p.last_error,p.created_at,p.updated_at
		FROM heemalscan.git_pr_reports p JOIN heemalscan.git_repository_scans s ON s.id=p.scan_id
		WHERE p.repository_id=$1 ORDER BY p.updated_at DESC,p.scan_id LIMIT $2`, repositoryID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GitPRReportSummary{}
	for rows.Next() {
		var item GitPRReportSummary
		if err := rows.Scan(&item.ScanID, &item.PullRequestNumber, &item.Ref, &item.ResolvedCommit,
			&item.Status, &item.Attempts, &item.LastError, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Service) RetryGitPRReport(ctx context.Context, actor auth.Principal, repositoryID, scanID, correlation string) (GitPRReportSummary, error) {
	if err := requireAdmin(actor); err != nil {
		return GitPRReportSummary{}, err
	}
	if !agentlink.IDPattern.MatchString(repositoryID) || !agentlink.IDPattern.MatchString(scanID) {
		return GitPRReportSummary{}, ErrInvalid
	}
	var result GitPRReportSummary
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := activeAdmin(ctx, tx, actor); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `UPDATE heemalscan.git_pr_reports
			SET status='pending',attempts=0,last_error='',updated_at=clock_timestamp()
			WHERE scan_id=$1 AND repository_id=$2 AND status<>'processing'
			RETURNING scan_id::text,pull_request_number,status,attempts,last_error,created_at,updated_at`,
			scanID, repositoryID).
			Scan(&result.ScanID, &result.PullRequestNumber, &result.Status, &result.Attempts,
				&result.LastError, &result.CreatedAt, &result.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.git_pr_reports
				WHERE scan_id=$1 AND repository_id=$2)`, scanID, repositoryID).Scan(&exists); err != nil {
				return err
			}
			if exists {
				return ErrConflict
			}
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT ref,COALESCE(resolved_commit,'')
			FROM heemalscan.git_repository_scans WHERE id=$1`, scanID).Scan(&result.Ref, &result.ResolvedCommit); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events
			(correlation_id,actor_id,action,object_type,object_id,outcome,redacted_details)
			VALUES($1,$2,'git.pr_report.retried','git_repository',$3,'success',jsonb_build_object('scan_id',$4::text))`,
			correlation, actor.UserID, repositoryID, scanID)
		return err
	})
	return result, err
}
