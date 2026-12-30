package gitrepos

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Scan struct {
	ID             string     `json:"id"`
	RepositoryID   string     `json:"repository_id"`
	Ref            string     `json:"ref"`
	IncludeHistory bool       `json:"include_history"`
	Status         string     `json:"status"`
	ErrorCode      string     `json:"error_code,omitempty"`
	ResolvedCommit string     `json:"resolved_commit,omitempty"`
	Coverage       string     `json:"coverage,omitempty"`
	FilesProcessed int64      `json:"files_processed"`
	FindingsCount  int        `json:"findings_count"`
	CreatedAt      time.Time  `json:"created_at"`
	StartedAt      *time.Time `json:"started_at,omitempty"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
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

type ScanList struct {
	Items []Scan `json:"items"`
}

type ScanDetail struct {
	Scan
	Findings []ScanFinding `json:"findings"`
}

type ScanReport struct {
	Attempt        int           `json:"attempt"`
	Token          string        `json:"token"`
	Status         string        `json:"status"`
	ErrorCode      string        `json:"error_code,omitempty"`
	ResolvedCommit string        `json:"resolved_commit"`
	Coverage       string        `json:"coverage,omitempty"`
	FilesProcessed int64         `json:"files_processed"`
	Findings       []ScanFinding `json:"findings"`
}

type ScanLease struct {
	ScanID         string    `json:"scan_id"`
	RepositoryID   string    `json:"repository_id"`
	Name           string    `json:"name"`
	URL            string    `json:"url"`
	DefaultBranch  string    `json:"default_branch"`
	Ref            string    `json:"ref"`
	IncludeHistory bool      `json:"include_history"`
	CredentialKind string    `json:"credential_kind,omitempty"`
	Username       string    `json:"username,omitempty"`
	Secret         string    `json:"secret,omitempty"`
	AllowPrivate   bool      `json:"allow_private"`
	Attempt        int       `json:"attempt"`
	Token          string    `json:"token"`
	ExpiresAt      time.Time `json:"lease_expires_at"`
	Deadline       time.Time `json:"deadline"`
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

func scanFromRow(row pgx.Row) (Scan, error) {
	var item Scan
	var started, finished *time.Time
	err := row.Scan(&item.ID, &item.RepositoryID, &item.Ref, &item.IncludeHistory, &item.Status,
		&item.ErrorCode, &item.ResolvedCommit, &item.Coverage, &item.FilesProcessed,
		&item.FindingsCount, &item.CreatedAt, &started, &finished)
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
			RETURNING id::text,repository_id::text,ref,include_history,status,COALESCE(error_code,''),
				resolved_commit,coverage,files_processed,findings_count,created_at,started_at,finished_at`,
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

func (s *Service) ListScans(ctx context.Context, actor auth.Principal, repositoryID string) (ScanList, error) {
	if err := requireScanAdmin(actor); err != nil {
		return ScanList{}, err
	}
	if !agentlink.IDPattern.MatchString(repositoryID) {
		return ScanList{}, ErrInvalid
	}
	var exists bool
	if err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.git_repositories WHERE id=$1)`, repositoryID).Scan(&exists); err != nil {
		return ScanList{}, err
	}
	if !exists {
		return ScanList{}, ErrNotFound
	}
	rows, err := s.db.Query(ctx, `SELECT id::text,repository_id::text,ref,include_history,status,
		COALESCE(error_code,''),resolved_commit,coverage,files_processed,findings_count,created_at,started_at,finished_at
		FROM heemalscan.git_repository_scans WHERE repository_id=$1
		ORDER BY created_at DESC, id DESC LIMIT 50`, repositoryID)
	if err != nil {
		return ScanList{}, err
	}
	defer rows.Close()
	result := ScanList{Items: []Scan{}}
	for rows.Next() {
		item, err := scanFromRow(rows)
		if err != nil {
			return ScanList{}, err
		}
		result.Items = append(result.Items, item)
	}
	return result, rows.Err()
}

func (s *Service) GetScan(ctx context.Context, actor auth.Principal, repositoryID, scanID string) (ScanDetail, error) {
	if err := requireScanAdmin(actor); err != nil {
		return ScanDetail{}, err
	}
	if !agentlink.IDPattern.MatchString(repositoryID) || !agentlink.IDPattern.MatchString(scanID) {
		return ScanDetail{}, ErrInvalid
	}
	scan, err := scanFromRow(s.db.QueryRow(ctx, `SELECT id::text,repository_id::text,ref,include_history,status,
		COALESCE(error_code,''),resolved_commit,coverage,files_processed,findings_count,created_at,started_at,finished_at
		FROM heemalscan.git_repository_scans WHERE id=$1 AND repository_id=$2`, scanID, repositoryID))
	if err != nil {
		return ScanDetail{}, err
	}
	rows, err := s.db.Query(ctx, `SELECT commit_sha,path,blob_sha256,rule_id,rule_version,category,severity,confidence,line
		FROM heemalscan.git_scan_findings WHERE scan_id=$1 ORDER BY ordinal,path,rule_id,line LIMIT 5000`, scanID)
	if err != nil {
		return ScanDetail{}, err
	}
	defer rows.Close()
	detail := ScanDetail{Scan: scan, Findings: []ScanFinding{}}
	for rows.Next() {
		var item ScanFinding
		if err := rows.Scan(&item.CommitSHA, &item.Path, &item.BlobSHA256, &item.RuleID, &item.RuleVersion,
			&item.Category, &item.Severity, &item.Confidence, &item.Line); err != nil {
			return ScanDetail{}, err
		}
		detail.Findings = append(detail.Findings, item)
	}
	return detail, rows.Err()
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
		var scanID, repoID, name, rawURL, branch, ref string
		var includeHistory bool
		err := tx.QueryRow(ctx, `SELECT s.id::text,s.repository_id::text,r.name,r.normalized_url,r.default_branch,
			COALESCE(NULLIF(s.ref,''),r.default_branch),s.include_history
			FROM heemalscan.git_repository_scans s
			JOIN heemalscan.git_repositories r ON r.id=s.repository_id
			JOIN heemalscan.agents a ON a.id=r.agent_id
			WHERE r.agent_id=$1 AND r.disabled_at IS NULL AND a.revoked_at IS NULL
			  AND s.status='queued' AND s.deadline_at>clock_timestamp()
			ORDER BY s.created_at,s.id LIMIT 1 FOR UPDATE OF s SKIP LOCKED`, agentID).
			Scan(&scanID, &repoID, &name, &rawURL, &branch, &ref, &includeHistory)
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
			DefaultBranch: branch, Ref: ref, IncludeHistory: includeHistory,
			AllowPrivate: parsedURL.RequiresAllowlist,
			Attempt:      attempt, Token: tokenText, ExpiresAt: expires, Deadline: deadline,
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
	if len(report.Findings) > 5000 {
		return ErrInvalid
	}
	for _, finding := range report.Findings {
		if !validFinding(finding) {
			return ErrInvalid
		}
	}
	tokenHash := sha256.Sum256([]byte(report.Token))
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var repositoryID string
		var currentAttempt int
		var leaseHash []byte
		err := tx.QueryRow(ctx, `SELECT s.repository_id::text,s.attempt,s.lease_token_hash
			FROM heemalscan.git_repository_scans s
			JOIN heemalscan.git_repositories r ON r.id=s.repository_id
			WHERE s.id=$1 AND r.agent_id=$2 AND s.status='running'
			  AND s.deadline_at>clock_timestamp() AND s.lease_expires_at>clock_timestamp()
			FOR UPDATE OF s`, scanID, agentID).Scan(&repositoryID, &currentAttempt, &leaseHash)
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
		for index, finding := range report.Findings {
			commit := finding.CommitSHA
			if commit == "" {
				commit = report.ResolvedCommit
			}
			if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.git_scan_findings
				(scan_id,repository_id,commit_sha,path,blob_sha256,rule_id,rule_version,
				 category,severity,confidence,line,ordinal)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
				scanID, repositoryID, commit, finding.Path, finding.BlobSHA256,
				finding.RuleID, finding.RuleVersion, finding.Category, finding.Severity,
				finding.Confidence, finding.Line, index); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events
			(correlation_id,agent_id,action,object_type,object_id,outcome,redacted_details)
			VALUES($1,$2,'git.scan.completed','git_repository',$3,'success',
			       jsonb_build_object('status',$4::text,'findings',$5::integer))`,
			correlation, agentID, repositoryID, report.Status, len(report.Findings))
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
