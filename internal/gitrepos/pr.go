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
	"github.com/herayafpm/heemalscan/internal/buildinfo"
	"github.com/jackc/pgx/v5"
)

var githubNamePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)

func githubRepositoryName(raw string) (owner, repository string, ok bool) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || !strings.EqualFold(parsed.Hostname(), "github.com") || parsed.Port() != "" {
		return "", "", false
	}
	parts := strings.Split(strings.Trim(parsed.Path, "/"), "/")
	if len(parts) != 2 {
		return "", "", false
	}
	owner, repository = parts[0], strings.TrimSuffix(parts[1], ".git")
	if !githubNamePattern.MatchString(owner) || !githubNamePattern.MatchString(repository) ||
		owner == "." || owner == ".." || repository == "." || repository == ".." {
		return "", "", false
	}
	return owner, repository, true
}

func isGitHubRepositoryURL(raw string) bool {
	_, _, ok := githubRepositoryName(raw)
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
	Owner          string
	Repo           string
	Findings       []gitPRFinding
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
		owner, repo, ok := githubRepositoryName(report.RepositoryURL)
		if !ok {
			_, err = tx.Exec(ctx, `UPDATE heemalscan.git_pr_reports
				SET status='failed',attempts=attempts+1,last_error='unsupported_repository_host',updated_at=clock_timestamp()
				WHERE scan_id=$1`, report.ScanID)
			return err
		}
		report.Owner, report.Repo = owner, repo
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
		commentID, sendErr := s.sendGitHubPRReport(ctx, secret, report)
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
		if _, err := s.db.Exec(ctx, `UPDATE heemalscan.git_pr_reports
			SET status='sent',last_error='',comment_id=$2,updated_at=clock_timestamp() WHERE scan_id=$1`,
			report.ScanID, commentID); err != nil {
			return sent, err
		}
		_, _ = s.db.Exec(ctx, `INSERT INTO heemalscan.audit_events
			(correlation_id,action,object_type,object_id,outcome,redacted_details)
			VALUES($1,'git.pr.reported','git_repository',$2,'success',
			       jsonb_build_object('scan_id',$3::text,'pull_request',$4::integer))`,
			agentlink.NewID(), report.RepositoryID, report.ScanID, report.PullRequest)
		sent++
	}
	return sent, nil
}

func (s *Service) sendGitHubPRReport(ctx context.Context, token string, report gitPRReport) (int64, error) {
	base := strings.TrimRight(s.githubAPI, "/")
	client := s.githubClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	findings := len(report.Findings)
	state, description := "success", "HeemalScan: no findings"
	if report.Status == "failed" || report.Status == "canceled" {
		state, description = "failure", "HeemalScan: scan "+report.Status
	} else if findings > 0 {
		state, description = "failure", fmt.Sprintf("HeemalScan: %d findings", findings)
	} else if report.Status == "partial" || report.Coverage == "partial" {
		description = "HeemalScan: scan completed with partial coverage"
	}
	statusPayload := map[string]any{
		"state": state, "context": "heemalscan/git-scan", "description": description,
	}
	if err := githubRequest(ctx, client, http.MethodPost,
		fmt.Sprintf("%s/repos/%s/%s/statuses/%s", base, url.PathEscape(report.Owner), url.PathEscape(report.Repo), report.Commit),
		token, statusPayload, nil); err != nil {
		return 0, err
	}
	body := renderGitPRComment(report)
	var response struct {
		ID int64 `json:"id"`
	}
	if report.CommentID != nil && *report.CommentID > 0 {
		if err := githubRequest(ctx, client, http.MethodPatch,
			fmt.Sprintf("%s/repos/%s/%s/issues/comments/%d", base, url.PathEscape(report.Owner),
				url.PathEscape(report.Repo), *report.CommentID),
			token, map[string]string{"body": body}, &response); err != nil {
			return 0, err
		}
		if response.ID == 0 {
			response.ID = *report.CommentID
		}
		return response.ID, nil
	}
	if err := githubRequest(ctx, client, http.MethodPost,
		fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments", base, url.PathEscape(report.Owner),
			url.PathEscape(report.Repo), report.PullRequest),
		token, map[string]string{"body": body}, &response); err != nil {
		return 0, err
	}
	if response.ID <= 0 {
		return 0, errors.New("github_comment_response_invalid")
	}
	return response.ID, nil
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

func githubRequest(ctx context.Context, client *http.Client, method, endpoint, token string, input, output any) error {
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
		return errors.New("github_request_invalid")
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	request.Header.Set("User-Agent", "HeemalScan/"+buildinfo.Current().Version)
	if input != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(request)
	if err != nil {
		return errors.New("github_request_failed")
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return errors.New("github_response_unreadable")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("github_api_status_%d", response.StatusCode)
	}
	if output != nil && len(data) > 0 {
		if err := json.Unmarshal(data, output); err != nil {
			return errors.New("github_response_invalid")
		}
	}
	return nil
}
