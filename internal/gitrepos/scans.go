package gitrepos

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/inventory"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"github.com/herayafpm/heemalscan/internal/vulnerabilities"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Scan struct {
	ID                string     `json:"id"`
	RepositoryID      string     `json:"repository_id"`
	Ref               string     `json:"ref"`
	BaseRef           string     `json:"base_ref,omitempty"`
	BaseSHA           string     `json:"base_sha,omitempty"`
	HeadSHA           string     `json:"head_sha,omitempty"`
	PullRequestNumber int        `json:"pull_request_number,omitempty"`
	IncludeHistory    bool       `json:"include_history"`
	Status            string     `json:"status"`
	ErrorCode         string     `json:"error_code,omitempty"`
	ResolvedCommit    string     `json:"resolved_commit,omitempty"`
	Coverage          string     `json:"coverage,omitempty"`
	FilesProcessed    int64      `json:"files_processed"`
	FindingsCount     int        `json:"findings_count"`
	CreatedAt         time.Time  `json:"created_at"`
	StartedAt         *time.Time `json:"started_at,omitempty"`
	FinishedAt        *time.Time `json:"finished_at,omitempty"`
}

type ScanComponent struct {
	Ecosystem      string `json:"ecosystem"`
	PackageName    string `json:"package_name"`
	Version        string `json:"version"`
	Location       string `json:"location"`
	DependencyKind string `json:"dependency_kind"`
	EvidenceSource string `json:"evidence_source"`
}

type ScanVulnerability struct {
	Ecosystem      string   `json:"ecosystem"`
	PackageName    string   `json:"package_name"`
	PackageVersion string   `json:"package_version"`
	Location       string   `json:"location"`
	DependencyKind string   `json:"dependency_kind"`
	AdvisoryID     string   `json:"advisory_id"`
	Aliases        []string `json:"aliases"`
	Summary        string   `json:"summary"`
	Severity       string   `json:"severity"`
	Applicability  string   `json:"applicability"`
	Confidence     string   `json:"confidence"`
	FixedVersion   string   `json:"fixed_version,omitempty"`
}

type ScanFinding struct {
	CommitSHA   string `json:"commit_sha,omitempty"`
	Path        string `json:"path"`
	BlobSHA256  string `json:"blob_sha256"`
	RuleID      string `json:"rule_id"`
	RuleVersion string `json:"rule_version"`
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	Confidence  string `json:"confidence"`
	Line        int    `json:"line"`
}

type ScanCreateRequest struct {
	Ref            string `json:"ref"`
	IncludeHistory bool   `json:"include_history"`
}

type ScanListQuery struct {
	Limit          int
	Offset         int
	Status         string
	IncludeHistory *bool
}

type ScanList struct {
	Items  []Scan `json:"items"`
	Total  int    `json:"total"`
	Limit  int    `json:"limit"`
	Offset int    `json:"offset"`
}

type FindingQuery struct {
	Limit     int
	Offset    int
	Severity  string
	Category  string
	CommitSHA string
}

type ScanDetail struct {
	Scan
	Findings        []ScanFinding       `json:"findings"`
	TotalFindings   int                 `json:"total_findings"`
	Limit           int                 `json:"limit"`
	Offset          int                 `json:"offset"`
	Components      []ScanComponent     `json:"components"`
	Vulnerabilities []ScanVulnerability `json:"vulnerabilities"`
}

type ScanReport struct {
	Attempt           int                   `json:"attempt"`
	Token             string                `json:"token"`
	Status            string                `json:"status"`
	ErrorCode         string                `json:"error_code,omitempty"`
	ResolvedCommit    string                `json:"resolved_commit"`
	Coverage          string                `json:"coverage,omitempty"`
	FilesProcessed    int64                 `json:"files_processed"`
	Findings          []ScanFinding         `json:"findings"`
	Components        []agentlink.Component `json:"components,omitempty"`
	InventoryIssues   []string              `json:"inventory_issues,omitempty"`
	InventoryCoverage string                `json:"inventory_coverage,omitempty"`
}

type ScanLease struct {
	ScanID            string    `json:"scan_id"`
	RepositoryID      string    `json:"repository_id"`
	Name              string    `json:"name"`
	URL               string    `json:"url"`
	DefaultBranch     string    `json:"default_branch"`
	Ref               string    `json:"ref"`
	BaseRef           string    `json:"base_ref,omitempty"`
	BaseSHA           string    `json:"base_sha,omitempty"`
	HeadSHA           string    `json:"head_sha,omitempty"`
	PullRequestNumber int       `json:"pull_request_number,omitempty"`
	IncludeHistory    bool      `json:"include_history"`
	HistoryLimit      int       `json:"history_limit"`
	CredentialKind    string    `json:"credential_kind,omitempty"`
	Username          string    `json:"username,omitempty"`
	Secret            string    `json:"secret,omitempty"`
	KnownHosts        string    `json:"known_hosts,omitempty"`
	AllowPrivate      bool      `json:"allow_private"`
	Attempt           int       `json:"attempt"`
	Token             string    `json:"token"`
	ExpiresAt         time.Time `json:"lease_expires_at"`
	Deadline          time.Time `json:"deadline"`
}

type gitScanQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

var _ gitScanQuerier = (*pgxpool.Pool)(nil)

func requireScanAdmin(actor auth.Principal) error { return requireAdmin(actor) }

func scanCommit(value string) bool {
	if value == "" {
		return false
	}
	if len(value) != 40 && len(value) != 64 {
		return false
	}
	for _, char := range value {
		if !((char >= '0' && char <= '9') || (char >= 'a' && char <= 'f')) {
			return false
		}
	}
	return true
}

func validFinding(item ScanFinding) bool {
	if !targetpath.Relative(item.Path) || len(item.Path) > 4096 ||
		len(item.BlobSHA256) != 64 || strings.Trim(item.BlobSHA256, "0123456789abcdef") != "" ||
		(item.CommitSHA != "" && !scanCommit(item.CommitSHA)) {
		return false
	}
	if len(item.RuleID) < 1 || len(item.RuleID) > 128 || len(item.RuleVersion) > 64 ||
		len(item.Category) < 1 || len(item.Category) > 64 || item.Line < 0 {
		return false
	}
	switch item.Severity {
	case "info", "low", "medium", "high", "critical":
	default:
		return false
	}
	switch item.Confidence {
	case "low", "medium", "high":
	default:
		return false
	}
	return strings.IndexFunc(item.RuleID+item.Category+item.RuleVersion, func(r rune) bool {
		return r < 0x20 || r == 0x7f
	}) < 0
}

const scanColumns = `id::text,repository_id::text,ref,include_history,status,COALESCE(error_code,''),
	resolved_commit,coverage,files_processed,findings_count,created_at,started_at,finished_at,
	base_ref,base_sha,head_sha,COALESCE(pull_request_number,0)`

const scanColumnsAliased = `s.id::text,s.repository_id::text,s.ref,s.include_history,s.status,
	COALESCE(s.error_code,''),s.resolved_commit,s.coverage,s.files_processed,s.findings_count,
	s.created_at,s.started_at,s.finished_at,s.base_ref,s.base_sha,s.head_sha,
	COALESCE(s.pull_request_number,0)`

func scanFromRow(row pgx.Row) (Scan, error) {
	var item Scan
	var started, finished *time.Time
	err := row.Scan(&item.ID, &item.RepositoryID, &item.Ref, &item.IncludeHistory, &item.Status,
		&item.ErrorCode, &item.ResolvedCommit, &item.Coverage, &item.FilesProcessed,
		&item.FindingsCount, &item.CreatedAt, &started, &finished,
		&item.BaseRef, &item.BaseSHA, &item.HeadSHA, &item.PullRequestNumber)
	if errors.Is(err, pgx.ErrNoRows) {
		return Scan{}, ErrNotFound
	}
	if err != nil {
		return Scan{}, err
	}
	item.StartedAt = started
	item.FinishedAt = finished
	return item, nil
}

func (s *Service) CreateScan(ctx context.Context, actor auth.Principal, repositoryID string, request ScanCreateRequest, correlation string) (Scan, error) {
	if err := requireScanAdmin(actor); err != nil {
		return Scan{}, err
	}
	if !agentlink.IDPattern.MatchString(repositoryID) {
		return Scan{}, ErrInvalid
	}
	ref, ok := normalizeBranch(request.Ref)
	if !ok {
		return Scan{}, ErrInvalid
	}
	var result Scan
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := activeAdmin(ctx, tx, actor); err != nil {
			return err
		}
		var exists bool
		var rawURL, agentID string
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.git_repositories
			WHERE id=$1 AND disabled_at IS NULL), COALESCE((SELECT normalized_url FROM heemalscan.git_repositories
			WHERE id=$1 AND disabled_at IS NULL),''), COALESCE((SELECT agent_id::text FROM heemalscan.git_repositories
			WHERE id=$1 AND disabled_at IS NULL),'')`, repositoryID).Scan(&exists, &rawURL, &agentID); err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		if parsed, err := ParseRepositoryURL(rawURL); err != nil {
			return ErrInvalid
		} else if parsed.RequiresAllowlist {
			var allowed bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.git_agent_allowed_hosts
				WHERE agent_id=$1 AND host=$2)`, agentID, parsed.Host).Scan(&allowed); err != nil {
				return err
			}
			if !allowed {
				return ErrHostNotAllowed
			}
		}
		var err error
		result, err = scanFromRow(tx.QueryRow(ctx, `INSERT INTO heemalscan.git_repository_scans
			(repository_id,requested_by,ref,include_history)
			VALUES($1,$2,$3,$4)
			RETURNING `+scanColumns,
			repositoryID, actor.UserID, ref, request.IncludeHistory))
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events
			(correlation_id,actor_id,action,object_type,object_id,outcome)
			VALUES($1,$2,'git.scan.queued','git_repository',$3,'success')`,
			correlation, actor.UserID, repositoryID)
		return err
	})
	return result, err
}

func validScanStatus(status string) bool {
	switch status {
	case "queued", "running", "completed", "partial", "failed", "canceled":
		return true
	default:
		return false
	}
}

func normalizeScanListQuery(query ScanListQuery) (ScanListQuery, error) {
	if query.Limit == 0 {
		query.Limit = 50
	}
	if query.Limit < 1 || query.Limit > 100 || query.Offset < 0 {
		return ScanListQuery{}, ErrInvalid
	}
	if query.Status != "" && !validScanStatus(query.Status) {
		return ScanListQuery{}, ErrInvalid
	}
	return query, nil
}

func (s *Service) ListScans(ctx context.Context, actor auth.Principal, repositoryID string) (ScanList, error) {
	return s.ListScansQuery(ctx, actor, repositoryID, ScanListQuery{})
}

func (s *Service) ListScansQuery(ctx context.Context, actor auth.Principal, repositoryID string, query ScanListQuery) (ScanList, error) {
	if err := requireScanAdmin(actor); err != nil {
		return ScanList{}, err
	}
	if !agentlink.IDPattern.MatchString(repositoryID) {
		return ScanList{}, ErrInvalid
	}
	query, err := normalizeScanListQuery(query)
	if err != nil {
		return ScanList{}, err
	}
	var exists bool
	if err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.git_repositories WHERE id=$1)`, repositoryID).Scan(&exists); err != nil {
		return ScanList{}, err
	}
	if !exists {
		return ScanList{}, ErrNotFound
	}
	filters := []string{"repository_id=$1"}
	args := []any{repositoryID}
	if query.Status != "" {
		args = append(args, query.Status)
		filters = append(filters, fmt.Sprintf("status=$%d", len(args)))
	}
	if query.IncludeHistory != nil {
		args = append(args, *query.IncludeHistory)
		filters = append(filters, fmt.Sprintf("include_history=$%d", len(args)))
	}
	where := strings.Join(filters, " AND ")
	result := ScanList{Items: []Scan{}, Limit: query.Limit, Offset: query.Offset}
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM heemalscan.git_repository_scans WHERE `+where, args...).Scan(&result.Total); err != nil {
		return ScanList{}, err
	}
	args = append(args, query.Limit, query.Offset)
	rows, err := s.db.Query(ctx, `SELECT `+scanColumns+`
		FROM heemalscan.git_repository_scans WHERE `+where+`
		ORDER BY created_at DESC, id DESC LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return ScanList{}, err
	}
	defer rows.Close()
	for rows.Next() {
		item, err := scanFromRow(rows)
		if err != nil {
			return ScanList{}, err
		}
		result.Items = append(result.Items, item)
	}
	return result, rows.Err()
}

func normalizeFindingQuery(query FindingQuery) (FindingQuery, error) {
	if query.Limit == 0 {
		query.Limit = 5000
	}
	if query.Limit < 1 || query.Limit > 5000 || query.Offset < 0 {
		return FindingQuery{}, ErrInvalid
	}
	if query.Severity != "" {
		switch query.Severity {
		case "info", "low", "medium", "high", "critical":
		default:
			return FindingQuery{}, ErrInvalid
		}
	}
	if query.CommitSHA != "" && !scanCommit(query.CommitSHA) {
		return FindingQuery{}, ErrInvalid
	}
	if len(query.Category) > 64 || strings.IndexFunc(query.Category, func(r rune) bool {
		return r < 0x20 || r == 0x7f
	}) >= 0 {
		return FindingQuery{}, ErrInvalid
	}
	return query, nil
}

func (s *Service) GetScan(ctx context.Context, actor auth.Principal, repositoryID, scanID string) (ScanDetail, error) {
	return s.GetScanQuery(ctx, actor, repositoryID, scanID, FindingQuery{})
}

func (s *Service) GetScanQuery(ctx context.Context, actor auth.Principal, repositoryID, scanID string, query FindingQuery) (ScanDetail, error) {
	if err := requireScanAdmin(actor); err != nil {
		return ScanDetail{}, err
	}
	if !agentlink.IDPattern.MatchString(repositoryID) || !agentlink.IDPattern.MatchString(scanID) {
		return ScanDetail{}, ErrInvalid
	}
	query, err := normalizeFindingQuery(query)
	if err != nil {
		return ScanDetail{}, err
	}
	scan, err := scanFromRow(s.db.QueryRow(ctx, `SELECT `+scanColumns+`
		FROM heemalscan.git_repository_scans WHERE id=$1 AND repository_id=$2`, scanID, repositoryID))
	if err != nil {
		return ScanDetail{}, err
	}
	filters := []string{"scan_id=$1"}
	args := []any{scanID}
	if query.Severity != "" {
		args = append(args, query.Severity)
		filters = append(filters, fmt.Sprintf("severity=$%d", len(args)))
	}
	if query.Category != "" {
		args = append(args, query.Category)
		filters = append(filters, fmt.Sprintf("category=$%d", len(args)))
	}
	if query.CommitSHA != "" {
		args = append(args, query.CommitSHA)
		filters = append(filters, fmt.Sprintf("commit_sha=$%d", len(args)))
	}
	where := strings.Join(filters, " AND ")
	detail := ScanDetail{Scan: scan, Findings: []ScanFinding{}, Limit: query.Limit, Offset: query.Offset,
		Components: []ScanComponent{}, Vulnerabilities: []ScanVulnerability{}}
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM heemalscan.git_scan_findings WHERE `+where, args...).Scan(&detail.TotalFindings); err != nil {
		return ScanDetail{}, err
	}
	args = append(args, query.Limit, query.Offset)
	rows, err := s.db.Query(ctx, `SELECT commit_sha,path,blob_sha256,rule_id,rule_version,category,severity,confidence,line
		FROM heemalscan.git_scan_findings WHERE `+where+`
		ORDER BY ordinal,path,rule_id,line LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return ScanDetail{}, err
	}
	for rows.Next() {
		var item ScanFinding
		if err := rows.Scan(&item.CommitSHA, &item.Path, &item.BlobSHA256, &item.RuleID, &item.RuleVersion,
			&item.Category, &item.Severity, &item.Confidence, &item.Line); err != nil {
			rows.Close()
			return ScanDetail{}, err
		}
		detail.Findings = append(detail.Findings, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return ScanDetail{}, err
	}
	componentRows, err := s.db.Query(ctx, `SELECT ecosystem,package_name,version,location,dependency_kind,evidence_source
		FROM heemalscan.git_scan_components WHERE scan_id=$1 ORDER BY ecosystem,package_name,version,location`, scanID)
	if err != nil {
		return ScanDetail{}, err
	}
	for componentRows.Next() {
		var item ScanComponent
		if err := componentRows.Scan(&item.Ecosystem, &item.PackageName, &item.Version, &item.Location,
			&item.DependencyKind, &item.EvidenceSource); err != nil {
			componentRows.Close()
			return ScanDetail{}, err
		}
		detail.Components = append(detail.Components, item)
	}
	err = componentRows.Err()
	componentRows.Close()
	if err != nil {
		return ScanDetail{}, err
	}
	vulnerabilityRows, err := s.db.Query(ctx, `SELECT ecosystem,package_name,package_version,location,dependency_kind,
		advisory_id,aliases,summary,severity,applicability,confidence,fixed_version
		FROM heemalscan.git_scan_vulnerabilities WHERE scan_id=$1
		ORDER BY applicability,severity,package_name,package_version,location,advisory_id`, scanID)
	if err != nil {
		return ScanDetail{}, err
	}
	defer vulnerabilityRows.Close()
	for vulnerabilityRows.Next() {
		var item ScanVulnerability
		if err := vulnerabilityRows.Scan(&item.Ecosystem, &item.PackageName, &item.PackageVersion, &item.Location,
			&item.DependencyKind, &item.AdvisoryID, &item.Aliases, &item.Summary, &item.Severity,
			&item.Applicability, &item.Confidence, &item.FixedVersion); err != nil {
			return ScanDetail{}, err
		}
		detail.Vulnerabilities = append(detail.Vulnerabilities, item)
	}
	return detail, vulnerabilityRows.Err()
}

func (s *Service) CancelScan(ctx context.Context, actor auth.Principal, repositoryID, scanID, correlation string) (Scan, error) {
	if err := requireScanAdmin(actor); err != nil {
		return Scan{}, err
	}
	if !agentlink.IDPattern.MatchString(repositoryID) || !agentlink.IDPattern.MatchString(scanID) {
		return Scan{}, ErrInvalid
	}
	var result Scan
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := activeAdmin(ctx, tx, actor); err != nil {
			return err
		}
		var err error
		result, err = scanFromRow(tx.QueryRow(ctx, `UPDATE heemalscan.git_repository_scans s
			SET status='canceled', finished_at=clock_timestamp(),
			    lease_token_hash=NULL, lease_expires_at=NULL, error_code=NULL
			FROM heemalscan.git_repositories r
			WHERE s.id=$1 AND s.repository_id=$2 AND r.id=s.repository_id
			  AND s.status IN ('queued','running')
			RETURNING `+scanColumnsAliased,
			scanID, repositoryID))
		if errors.Is(err, ErrNotFound) {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.git_repository_scans
				WHERE id=$1 AND repository_id=$2)`, scanID, repositoryID).Scan(&exists); err != nil {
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
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events
			(correlation_id,actor_id,action,object_type,object_id,outcome)
			VALUES($1,$2,'git.scan.canceled','git_repository',$3,'success')`,
			correlation, actor.UserID, repositoryID)
		return err
	})
	return result, err
}

func (s *Service) RetryScan(ctx context.Context, actor auth.Principal, repositoryID, scanID, correlation string) (Scan, error) {
	if err := requireScanAdmin(actor); err != nil {
		return Scan{}, err
	}
	if !agentlink.IDPattern.MatchString(repositoryID) || !agentlink.IDPattern.MatchString(scanID) {
		return Scan{}, ErrInvalid
	}
	var result Scan
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := activeAdmin(ctx, tx, actor); err != nil {
			return err
		}
		var ref, baseRef, baseSHA, headSHA, status string
		var includeHistory bool
		var pullRequestNumber int
		err := tx.QueryRow(ctx, `SELECT ref,base_ref,base_sha,head_sha,COALESCE(pull_request_number,0),
			include_history,status FROM heemalscan.git_repository_scans
			WHERE id=$1 AND repository_id=$2 FOR SHARE`, scanID, repositoryID).
			Scan(&ref, &baseRef, &baseSHA, &headSHA, &pullRequestNumber, &includeHistory, &status)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if status == "queued" || status == "running" {
			return ErrConflict
		}
		var active bool
		var rawURL, agentID string
		if err := tx.QueryRow(ctx, `SELECT r.disabled_at IS NULL, r.normalized_url, r.agent_id::text
			FROM heemalscan.git_repositories r
			JOIN heemalscan.agents a ON a.id=r.agent_id
			WHERE r.id=$1 AND r.disabled_at IS NULL AND a.revoked_at IS NULL`, repositoryID).
			Scan(&active, &rawURL, &agentID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if !active {
			return ErrNotFound
		}
		if parsed, err := ParseRepositoryURL(rawURL); err != nil {
			return ErrInvalid
		} else if parsed.RequiresAllowlist {
			var allowed bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.git_agent_allowed_hosts
				WHERE agent_id=$1 AND host=$2)`, agentID, parsed.Host).Scan(&allowed); err != nil {
				return err
			}
			if !allowed {
				return ErrHostNotAllowed
			}
		}
		result, err = scanFromRow(tx.QueryRow(ctx, `INSERT INTO heemalscan.git_repository_scans
			(repository_id,requested_by,ref,include_history,base_ref,base_sha,head_sha,pull_request_number)
			VALUES($1,$2,$3,$4,$5,$6,$7,NULLIF($8,0))
			RETURNING `+scanColumns,
			repositoryID, actor.UserID, ref, includeHistory, baseRef, baseSHA, headSHA, pullRequestNumber))
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events
			(correlation_id,actor_id,action,object_type,object_id,outcome,redacted_details)
			VALUES($1,$2,'git.scan.retried','git_repository',$3,'success',jsonb_build_object('scan_id',$4::text))`,
			correlation, actor.UserID, repositoryID, result.ID)
		return err
	})
	return result, err
}

func (s *Service) ClaimScan(ctx context.Context, agentID string) (ScanLease, error) {
	if !agentlink.IDPattern.MatchString(agentID) {
		return ScanLease{}, ErrInvalid
	}
	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		return ScanLease{}, err
	}
	tokenText := hex.EncodeToString(token[:])
	tokenHash := sha256.Sum256([]byte(tokenText))
	var lease ScanLease
	var credentialID string
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE heemalscan.git_repository_scans s
			SET status='failed', error_code='scan_timeout', finished_at=clock_timestamp()
			FROM heemalscan.git_repositories r
			WHERE s.repository_id=r.id AND r.agent_id=$1 AND s.status='running'
			  AND s.lease_expires_at IS NOT NULL AND s.lease_expires_at<=clock_timestamp()`, agentID); err != nil {
			return err
		}
		var scanID, repoID, name, rawURL, branch, ref, baseRef, baseSHA, headSHA string
		var includeHistory bool
		var historyLimit, pullRequestNumber int
		err := tx.QueryRow(ctx, `SELECT s.id::text,s.repository_id::text,r.name,r.normalized_url,r.default_branch,
			COALESCE(NULLIF(s.head_sha,''),NULLIF(s.ref,''),r.default_branch),
			s.include_history,r.history_commit_limit,s.base_ref,s.base_sha,s.head_sha,
			COALESCE(s.pull_request_number,0)
			FROM heemalscan.git_repository_scans s
			JOIN heemalscan.git_repositories r ON r.id=s.repository_id
			JOIN heemalscan.agents a ON a.id=r.agent_id
			WHERE r.agent_id=$1 AND r.disabled_at IS NULL AND a.revoked_at IS NULL
			  AND s.status='queued' AND s.deadline_at>clock_timestamp()
			ORDER BY s.created_at,s.id LIMIT 1 FOR UPDATE OF s SKIP LOCKED`, agentID).
			Scan(&scanID, &repoID, &name, &rawURL, &branch, &ref, &includeHistory, &historyLimit,
				&baseRef, &baseSHA, &headSHA, &pullRequestNumber)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var attempt int
		var expires, deadline time.Time
		if err := tx.QueryRow(ctx, `UPDATE heemalscan.git_repository_scans
			SET status='running', attempt=attempt+1, lease_token_hash=$2,
			    lease_expires_at=clock_timestamp()+interval '15 minutes',
			    deadline_at=clock_timestamp()+interval '10 minutes',
			    started_at=COALESCE(started_at,clock_timestamp()), error_code=NULL
			WHERE id=$1
			RETURNING attempt,lease_expires_at,deadline_at`, scanID, tokenHash[:]).
			Scan(&attempt, &expires, &deadline); err != nil {
			return err
		}
		var credentialKind, username string
		var ciphertext []byte
		err = tx.QueryRow(ctx, `SELECT COALESCE(r.credential_id::text,''), COALESCE(c.kind,''),
			COALESCE(c.username,''), c.secret_ciphertext
			FROM heemalscan.git_repositories r
			LEFT JOIN heemalscan.git_credentials c ON c.id=r.credential_id AND c.revoked_at IS NULL
			WHERE r.id=$1`, repoID).Scan(&credentialID, &credentialKind, &username, &ciphertext)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var knownHosts string
		if err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT known_hosts FROM heemalscan.git_agent_known_hosts
			WHERE agent_id=$1),'')`, agentID).Scan(&knownHosts); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.audit_events
			(correlation_id,agent_id,action,object_type,object_id,outcome)
			VALUES($1,$2,'git.scan.claimed','git_repository',$3,'success')`,
			agentlink.NewID(), agentID, repoID); err != nil {
			return err
		}
		parsedURL, parseErr := ParseRepositoryURL(rawURL)
		if parseErr != nil {
			return parseErr
		}
		lease = ScanLease{
			ScanID: scanID, RepositoryID: repoID, Name: name, URL: rawURL,
			DefaultBranch: branch, Ref: ref, BaseRef: baseRef, BaseSHA: baseSHA, HeadSHA: headSHA,
			PullRequestNumber: pullRequestNumber, IncludeHistory: includeHistory, HistoryLimit: historyLimit,
			AllowPrivate: parsedURL.RequiresAllowlist, KnownHosts: knownHosts,
			Attempt: attempt, Token: tokenText, ExpiresAt: expires, Deadline: deadline,
		}
		if credentialID != "" && credentialKind != "" {
			secret, err := s.open(credentialKind, ciphertext)
			if err != nil {
				return err
			}
			lease.CredentialKind, lease.Username, lease.Secret = credentialKind, username, secret
		}
		return nil
	})
	if err != nil {
		return ScanLease{}, err
	}
	return lease, nil
}

func (s *Service) CompleteScan(ctx context.Context, agentID, scanID string, report ScanReport, correlation string) error {
	if !agentlink.IDPattern.MatchString(agentID) || !agentlink.IDPattern.MatchString(scanID) ||
		report.Attempt < 1 || len(report.Token) != 64 || strings.Trim(report.Token, "0123456789abcdef") != "" {
		return ErrInvalid
	}
	switch report.Status {
	case "completed", "partial", "failed", "canceled":
	default:
		return ErrInvalid
	}
	if len(report.ErrorCode) > 64 || report.FilesProcessed < 0 || report.FilesProcessed > 100_000_000 {
		return ErrInvalid
	}
	switch report.Coverage {
	case "", "complete", "partial", "failed":
	default:
		return ErrInvalid
	}
	if report.ResolvedCommit != "" && !scanCommit(report.ResolvedCommit) {
		return ErrInvalid
	}
	if len(report.Findings) > 5000 || len(report.Components) > agentlink.MaxInventoryComponents {
		return ErrInvalid
	}
	for _, finding := range report.Findings {
		if !validFinding(finding) {
			return ErrInvalid
		}
	}
	for _, component := range report.Components {
		if !inventory.ValidComponent(component) {
			return ErrInvalid
		}
	}
	var matches []vulnerabilities.ComponentMatch
	if len(report.Components) > 0 {
		var err error
		matches, err = vulnerabilities.MatchComponents(ctx, s.db, report.Components)
		if err != nil {
			return err
		}
	}
	tokenHash := sha256.Sum256([]byte(report.Token))
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var repositoryID string
		var currentAttempt int
		var leaseHash []byte
		var pullRequestNumber int
		var normalizedURL, credentialKind, prProvider string
		var scanStarted time.Time
		err := tx.QueryRow(ctx, `SELECT s.repository_id::text,s.attempt,s.lease_token_hash,
			COALESCE(s.pull_request_number,0),r.normalized_url,r.pr_provider,COALESCE(c.kind,''),
			COALESCE(s.started_at,s.created_at)
			FROM heemalscan.git_repository_scans s
			JOIN heemalscan.git_repositories r ON r.id=s.repository_id
			LEFT JOIN heemalscan.git_credentials c ON c.id=r.credential_id AND c.revoked_at IS NULL
			WHERE s.id=$1 AND r.agent_id=$2 AND s.status='running'
			  AND s.deadline_at>clock_timestamp() AND s.lease_expires_at>clock_timestamp()
			FOR UPDATE OF s`, scanID, agentID).
			Scan(&repositoryID, &currentAttempt, &leaseHash, &pullRequestNumber, &normalizedURL,
				&prProvider, &credentialKind, &scanStarted)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		if currentAttempt != report.Attempt || !bytesEqual(leaseHash, tokenHash[:]) {
			return ErrConflict
		}
		_, err = tx.Exec(ctx, `UPDATE heemalscan.git_repository_scans
			SET status=$2, error_code=NULLIF($3,''), resolved_commit=$4,
			    coverage=$5, files_processed=$6, findings_count=$7,
			    finished_at=clock_timestamp(), lease_token_hash=NULL,
			    lease_expires_at=NULL
			WHERE id=$1`, scanID, report.Status, report.ErrorCode, report.ResolvedCommit,
			report.Coverage, report.FilesProcessed, len(report.Findings))
		if err != nil {
			return err
		}
		commit := report.ResolvedCommit
		for index, finding := range report.Findings {
			findingCommit := finding.CommitSHA
			if findingCommit == "" {
				findingCommit = commit
			}
			if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.git_scan_findings
				(scan_id,repository_id,commit_sha,path,blob_sha256,rule_id,rule_version,
				 category,severity,confidence,line,ordinal)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
				scanID, repositoryID, findingCommit, finding.Path, finding.BlobSHA256,
				finding.RuleID, finding.RuleVersion, finding.Category, finding.Severity,
				finding.Confidence, finding.Line, index); err != nil {
				return err
			}
			fingerprint := sha256.Sum256([]byte("gitfinding|" + repositoryID + "|" + finding.Path + "|" +
				finding.RuleID + "|" + finding.Category))
			var findingID string
			if err := tx.QueryRow(ctx, `INSERT INTO heemalscan.git_repository_findings
				(repository_id,fingerprint,path,rule_id,rule_version,category,severity,confidence,
				 first_commit_sha,last_commit_sha,first_seen_at,last_seen_at)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$9,clock_timestamp(),clock_timestamp())
				ON CONFLICT (repository_id,fingerprint) DO UPDATE SET
					rule_version=EXCLUDED.rule_version,severity=EXCLUDED.severity,confidence=EXCLUDED.confidence,
					last_commit_sha=EXCLUDED.last_commit_sha,last_seen_at=clock_timestamp()
				RETURNING id::text`, repositoryID, fingerprint[:], finding.Path, finding.RuleID,
				finding.RuleVersion, finding.Category, finding.Severity, finding.Confidence, findingCommit).
				Scan(&findingID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.git_finding_occurrences
				(finding_id,repository_id,scan_id,commit_sha,path,line)
				VALUES($1,$2,$3,$4,$5,$6)
				ON CONFLICT (scan_id,finding_id,commit_sha,path) DO NOTHING`,
				findingID, repositoryID, scanID, findingCommit, finding.Path, finding.Line); err != nil {
				return err
			}
		}
		for _, component := range report.Components {
			if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.git_scan_components
				(scan_id,repository_id,ecosystem,package_name,version,location,dependency_kind,evidence_source)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`,
				scanID, repositoryID, component.Ecosystem, component.Name, component.Version,
				component.Location, component.Kind, component.Source); err != nil {
				return err
			}
		}
		for _, match := range matches {
			aliases := match.Aliases
			if aliases == nil {
				aliases = []string{}
			}
			if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.git_scan_vulnerabilities
				(scan_id,repository_id,ecosystem,package_name,package_version,location,dependency_kind,
				 advisory_id,aliases,summary,severity,applicability,confidence,fixed_version)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
				ON CONFLICT DO NOTHING`,
				scanID, repositoryID, match.Ecosystem, match.PackageName, match.PackageVersion,
				match.Location, match.DependencyKind, match.AdvisoryID, aliases, match.Summary,
				match.Severity, match.Applicability, match.Confidence, match.FixedVersion); err != nil {
				return err
			}
			if match.Applicability != "affected" || match.AdvisoryID == "" || !targetpath.Relative(match.Location) {
				continue
			}
			ruleID := "vuln:" + match.AdvisoryID
			if len(ruleID) > 128 {
				ruleID = ruleID[:128]
			}
			details, err := json.Marshal(map[string]any{
				"ecosystem": match.Ecosystem, "package_name": match.PackageName,
				"version": match.PackageVersion, "location": match.Location,
				"advisory_id": match.AdvisoryID, "aliases": aliases,
				"summary": match.Summary, "fixed_version": match.FixedVersion,
			})
			if err != nil {
				return err
			}
			fingerprint := sha256.Sum256([]byte("gitfinding|" + repositoryID + "|" + match.Location + "|" +
				ruleID + "|vulnerability"))
			var findingID string
			if err := tx.QueryRow(ctx, `INSERT INTO heemalscan.git_repository_findings
				(repository_id,fingerprint,path,rule_id,rule_version,category,severity,confidence,
				 first_commit_sha,last_commit_sha,first_seen_at,last_seen_at,details)
				VALUES($1,$2,$3,$4,'osv','vulnerability',$5,$6,$7,$7,clock_timestamp(),clock_timestamp(),$8::jsonb)
				ON CONFLICT (repository_id,fingerprint) DO UPDATE SET
					rule_version=EXCLUDED.rule_version,severity=EXCLUDED.severity,confidence=EXCLUDED.confidence,
					last_commit_sha=EXCLUDED.last_commit_sha,last_seen_at=clock_timestamp(),details=EXCLUDED.details
				RETURNING id::text`, repositoryID, fingerprint[:], match.Location, ruleID,
				match.Severity, match.Confidence, commit, string(details)).Scan(&findingID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.git_finding_occurrences
				(finding_id,repository_id,scan_id,commit_sha,path,line)
				VALUES($1,$2,$3,$4,$5,0)
				ON CONFLICT (scan_id,finding_id,commit_sha,path) DO NOTHING`,
				findingID, repositoryID, scanID, commit, match.Location); err != nil {
				return err
			}
		}
		if pullRequestNumber > 0 && credentialKind == "token" && s.isSupportedPRRepositoryURL(normalizedURL, prProvider) {
			if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.git_pr_reports
				(scan_id,repository_id,pull_request_number) VALUES($1,$2,$3)
				ON CONFLICT(scan_id) DO NOTHING`, scanID, repositoryID, pullRequestNumber); err != nil {
				return err
			}
		}
		if err := refreshGitPlanVerification(ctx, tx, scanID, repositoryID, scanStarted, report, correlation); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events
			(correlation_id,agent_id,action,object_type,object_id,outcome,redacted_details)
			VALUES($1,$2,'git.scan.completed','git_repository',$3,'success',
			       jsonb_build_object('status',$4::text,'findings',$5::integer,'vulnerabilities',$6::integer,'components',$7::integer))`,
			correlation, agentID, repositoryID, report.Status, len(report.Findings), len(matches), len(report.Components))
		return err
	})
}

func bytesEqual(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var diff byte
	for index := range left {
		diff |= left[index] ^ right[index]
	}
	return diff == 0
}
