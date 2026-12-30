package gitrepos

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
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
	providerGitHub    prProvider = "github"
	providerGitLab    prProvider = "gitlab"
	providerBitbucket prProvider = "bitbucket"
)

type prTarget struct {
	Provider    prProvider
	Owner       string
	Repo        string
	ProjectPath string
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

func prRepositoryTarget(raw string) (prTarget, bool) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Port() != "" {
		return prTarget{}, false
	}
	host := strings.ToLower(parsed.Hostname())
	path := strings.Trim(parsed.Path, "/")
	switch host {
	case "github.com":
		parts, ok := validPathSegments(path, 2, 2)
		if !ok {
			return prTarget{}, false
		}
		repository := strings.TrimSuffix(parts[1], ".git")
		if !providerNamePattern.MatchString(repository) {
			return prTarget{}, false
		}
		return prTarget{providerGitHub, parts[0], repository, parts[0] + "/" + repository}, true
	case "gitlab.com":
		parts, ok := validPathSegments(path, 2, 10)
		if !ok {
			return prTarget{}, false
		}
		parts[len(parts)-1] = strings.TrimSuffix(parts[len(parts)-1], ".git")
		if !providerNamePattern.MatchString(parts[len(parts)-1]) {
			return prTarget{}, false
		}
		projectPath := strings.Join(parts, "/")
		return prTarget{providerGitLab, parts[0], strings.Join(parts[1:], "/"), projectPath}, true
	case "bitbucket.org":
		parts, ok := validPathSegments(path, 2, 2)
		if !ok {
			return prTarget{}, false
		}
		repository := strings.TrimSuffix(parts[1], ".git")
		if !providerNamePattern.MatchString(repository) {
			return prTarget{}, false
		}
		return prTarget{providerBitbucket, parts[0], repository, parts[0] + "/" + repository}, true
	default:
		return prTarget{}, false
	}
}

func isSupportedPRRepositoryURL(raw string) bool {
	_, ok := prRepositoryTarget(raw)
	return ok
}

type gitPRFinding struct {
	Path     string `json:"path"`
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Line     int    `json:"line"`
}

type gitPRReport struct {
	ScanID         string
	RepositoryID   string
	PullRequest    int
	CommentID      *int64
	InlineComments map[int]int64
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
		var credentialKind string
		var ciphertext []byte
		var attempts int
		var commentID *int64
		err := tx.QueryRow(ctx, `SELECT p.scan_id::text,p.repository_id::text,p.pull_request_number,
			p.attempts,p.comment_id,s.ref,s.resolved_commit,s.status,s.coverage,COALESCE(s.error_code,''),
			s.base_ref,s.base_sha,s.head_sha,r.name,r.normalized_url,COALESCE(c.kind,''),c.secret_ciphertext
			FROM heemalscan.git_pr_reports p
			JOIN heemalscan.git_repository_scans s ON s.id=p.scan_id
			JOIN heemalscan.git_repositories r ON r.id=p.repository_id
			LEFT JOIN heemalscan.git_credentials c ON c.id=r.credential_id AND c.revoked_at IS NULL
			WHERE p.status IN ('pending','failed') AND p.attempts < 5
			ORDER BY p.updated_at,p.scan_id LIMIT 1 FOR UPDATE OF p SKIP LOCKED`).
			Scan(&report.ScanID, &report.RepositoryID, &report.PullRequest, &attempts, &commentID,
				&report.Ref, &report.Commit, &report.Status, &report.Coverage, &report.ErrorCode,
				&report.BaseRef, &report.BaseSHA, &report.HeadSHA, &report.RepositoryName,
				&report.RepositoryURL, &credentialKind, &ciphertext)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		report.CommentID = commentID
		if credentialKind != "token" || len(ciphertext) == 0 {
			_, err = tx.Exec(ctx, `UPDATE heemalscan.git_pr_reports
				SET status='failed',attempts=attempts+1,last_error='credential_unavailable',updated_at=clock_timestamp()
				WHERE scan_id=$1`, report.ScanID)
			return err
		}
		target, ok := prRepositoryTarget(report.RepositoryURL)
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
		rows, err = tx.Query(ctx, `SELECT location,advisory_id,severity,package_name,package_version
			FROM heemalscan.git_scan_vulnerabilities WHERE scan_id=$1 AND applicability='affected'
			ORDER BY severity,package_name,package_version,advisory_id LIMIT 10`, report.ScanID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var location, advisory, severity, packageName, packageVersion string
			if err := rows.Scan(&location, &advisory, &severity, &packageName, &packageVersion); err != nil {
				rows.Close()
				return err
			}
			report.Findings = append(report.Findings, gitPRFinding{
				Path:   fmt.Sprintf("%s (%s@%s)", location, packageName, packageVersion),
				RuleID: "vuln:" + advisory, Severity: severity, Line: 0,
			})
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		report.InlineComments = map[int]int64{}
		rows, err = tx.Query(ctx, `SELECT ordinal,comment_id FROM heemalscan.git_pr_comments WHERE scan_id=$1`, report.ScanID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var ordinal int
			var commentID int64
			if err := rows.Scan(&ordinal, &commentID); err != nil {
				rows.Close()
				return err
			}
			report.InlineComments[ordinal] = commentID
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
		commentID, inline, sendErr := s.sendGitPRReport(ctx, secret, report)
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
		if err := s.saveGitPRComments(ctx, report.ScanID, inline); err != nil {
			return sent, err
		}
		if _, err := s.db.Exec(ctx, `UPDATE heemalscan.git_pr_reports
			SET status='sent',last_error='',comment_id=$2,updated_at=clock_timestamp() WHERE scan_id=$1`,
			report.ScanID, commentID); err != nil {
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

func (s *Service) saveGitPRComments(ctx context.Context, scanID string, comments map[int]int64) error {
	if len(comments) == 0 {
		return nil
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		for ordinal, commentID := range comments {
			if commentID <= 0 {
				continue
			}
			if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.git_pr_comments(scan_id,ordinal,comment_id)
				VALUES($1,$2,$3)
				ON CONFLICT(scan_id,ordinal) DO UPDATE SET comment_id=EXCLUDED.comment_id,
					updated_at=clock_timestamp()`, scanID, ordinal, commentID); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Service) sendGitPRReport(ctx context.Context, token string, report gitPRReport) (int64, map[int]int64, error) {
	switch report.Target.Provider {
	case providerGitHub:
		return s.sendGitHubPRReport(ctx, token, report)
	case providerGitLab:
		commentID, err := s.sendGitLabPRReport(ctx, token, report)
		return commentID, nil, err
	case providerBitbucket:
		commentID, err := s.sendBitbucketPRReport(ctx, token, report)
		return commentID, nil, err
	default:
		return 0, nil, errors.New("unsupported_provider")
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

func (s *Service) sendGitHubPRReport(ctx context.Context, token string, report gitPRReport) (int64, map[int]int64, error) {
	base := strings.TrimRight(s.githubAPI, "/")
	client := s.prHTTPClient()
	state, description := prStatus(report)
	statusPayload := map[string]any{
		"state": state, "context": "heemalscan/git-scan", "description": description,
	}
	if err := doJSONRequest(ctx, client, http.MethodPost,
		fmt.Sprintf("%s/repos/%s/%s/statuses/%s", base, url.PathEscape(report.Target.Owner),
			url.PathEscape(report.Target.Repo), report.Commit),
		githubHeaders(token), statusPayload, nil); err != nil {
		return 0, nil, err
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
			return 0, nil, err
		}
		if response.ID == 0 {
			response.ID = *report.CommentID
		}
	} else {
		if err := doJSONRequest(ctx, client, http.MethodPost,
			fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments", base, url.PathEscape(report.Target.Owner),
				url.PathEscape(report.Target.Repo), report.PullRequest),
			githubHeaders(token), map[string]string{"body": body}, &response); err != nil {
			return 0, nil, err
		}
		if response.ID <= 0 {
			return 0, nil, errors.New("github_comment_response_invalid")
		}
	}
	inline := map[int]int64{}
	for index, finding := range report.Findings {
		if finding.Line <= 0 || finding.Path == "" {
			continue
		}
		body := fmt.Sprintf("**HeemalScan** severity `%s`\n\nLine %d in this pull request was flagged by rule `%s`.",
			finding.Severity, finding.Line, finding.RuleID)
		var inlineResponse struct {
			ID int64 `json:"id"`
		}
		if existing := report.InlineComments[index]; existing > 0 {
			if err := doJSONRequest(ctx, client, http.MethodPatch,
				fmt.Sprintf("%s/repos/%s/%s/pulls/comments/%d", base, url.PathEscape(report.Target.Owner),
					url.PathEscape(report.Target.Repo), existing),
				githubHeaders(token), map[string]string{"body": body}, &inlineResponse); err == nil {
				if inlineResponse.ID == 0 {
					inlineResponse.ID = existing
				}
				inline[index] = inlineResponse.ID
			}
			continue
		}
		payload := map[string]any{
			"body": body, "commit_id": report.Commit, "path": finding.Path,
			"line": finding.Line, "side": "RIGHT",
		}
		if err := doJSONRequest(ctx, client, http.MethodPost,
			fmt.Sprintf("%s/repos/%s/%s/pulls/%d/comments", base, url.PathEscape(report.Target.Owner),
				url.PathEscape(report.Target.Repo), report.PullRequest),
			githubHeaders(token), payload, &inlineResponse); err == nil && inlineResponse.ID > 0 {
			inline[index] = inlineResponse.ID
		}
	}
	return response.ID, inline, nil
}

func (s *Service) sendGitLabPRReport(ctx context.Context, token string, report gitPRReport) (int64, error) {
	base := strings.TrimRight(s.gitlabAPI, "/")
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
		return 0, err
	}
	body := renderGitPRComment(report)
	var response struct {
		ID int64 `json:"id"`
	}
	if report.CommentID != nil && *report.CommentID > 0 {
		if err := doJSONRequest(ctx, client, http.MethodPut,
			fmt.Sprintf("%s/projects/%s/merge_requests/%d/notes/%d", base, project, report.PullRequest, *report.CommentID),
			headers, map[string]string{"body": body}, &response); err != nil {
			return 0, err
		}
		if response.ID == 0 {
			response.ID = *report.CommentID
		}
		return response.ID, nil
	}
	if err := doJSONRequest(ctx, client, http.MethodPost,
		fmt.Sprintf("%s/projects/%s/merge_requests/%d/notes", base, project, report.PullRequest),
		headers, map[string]string{"body": body}, &response); err != nil {
		return 0, err
	}
	if response.ID <= 0 {
		return 0, errors.New("gitlab_note_response_invalid")
	}
	return response.ID, nil
}

func (s *Service) sendBitbucketPRReport(ctx context.Context, token string, report gitPRReport) (int64, error) {
	base := strings.TrimRight(s.bitbucketAPI, "/")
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
		return 0, err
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
			return 0, err
		}
		if response.ID == 0 {
			response.ID = *report.CommentID
		}
		return response.ID, nil
	}
	if err := doJSONRequest(ctx, client, http.MethodPost,
		fmt.Sprintf("%s/repositories/%s/pullrequests/%d/comments", base, repository, report.PullRequest),
		headers, payload, &response); err != nil {
		return 0, err
	}
	if response.ID <= 0 {
		return 0, errors.New("bitbucket_comment_response_invalid")
	}
	return response.ID, nil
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
