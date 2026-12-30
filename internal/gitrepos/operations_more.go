package gitrepos

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type WebhookDelivery struct {
	DeliveryID string    `json:"delivery_id"`
	Event      string    `json:"event"`
	Ref        string    `json:"ref"`
	Outcome    string    `json:"outcome"`
	ScanID     string    `json:"scan_id,omitempty"`
	ReceivedAt time.Time `json:"received_at"`
}

type GitFindingDetails struct {
	Ecosystem    string   `json:"ecosystem,omitempty"`
	PackageName  string   `json:"package_name,omitempty"`
	Version      string   `json:"version,omitempty"`
	Location     string   `json:"location,omitempty"`
	AdvisoryID   string   `json:"advisory_id,omitempty"`
	Aliases      []string `json:"aliases,omitempty"`
	Summary      string   `json:"summary,omitempty"`
	FixedVersion string   `json:"fixed_version,omitempty"`
}

type GitFinding struct {
	ID             string             `json:"id"`
	RepositoryID   string             `json:"repository_id"`
	RepositoryName string             `json:"repository_name"`
	Path           string             `json:"path"`
	RuleID         string             `json:"rule_id"`
	RuleVersion    string             `json:"rule_version"`
	Category       string             `json:"category"`
	Severity       string             `json:"severity"`
	Confidence     string             `json:"confidence"`
	FirstCommitSHA string             `json:"first_commit_sha,omitempty"`
	LastCommitSHA  string             `json:"last_commit_sha,omitempty"`
	Status         string             `json:"status"`
	Version        int                `json:"version"`
	Occurrences    int                `json:"occurrences"`
	FirstSeenAt    time.Time          `json:"first_seen_at"`
	LastSeenAt     time.Time          `json:"last_seen_at"`
	Details        *GitFindingDetails `json:"details,omitempty"`
	Plan           *GitPlan           `json:"plan,omitempty"`
}

type GitPlan struct {
	FindingID     string     `json:"finding_id"`
	Status        string     `json:"status"`
	OwnerID       string     `json:"owner_id,omitempty"`
	Owner         string     `json:"owner,omitempty"`
	Reason        string     `json:"reason,omitempty"`
	DueAt         *time.Time `json:"due_at,omitempty"`
	RiskExpiresAt *time.Time `json:"risk_expires_at,omitempty"`
	VerifiedAt    *time.Time `json:"verified_at,omitempty"`
	Version       int        `json:"version"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

type GitPlanInput struct {
	Status        string     `json:"status"`
	OwnerID       string     `json:"owner_id,omitempty"`
	Reason        string     `json:"reason,omitempty"`
	DueAt         *time.Time `json:"due_at,omitempty"`
	RiskExpiresAt *time.Time `json:"risk_expires_at,omitempty"`
}

type GitOwner struct {
	ID    string `json:"id"`
	Login string `json:"login"`
}

type GitFindingList struct {
	Items  []GitFinding `json:"items"`
	Total  int          `json:"total"`
	Limit  int          `json:"limit"`
	Offset int          `json:"offset"`
	Owners []GitOwner   `json:"owners"`
}

type GitFindingQuery struct {
	Limit        int
	Offset       int
	Status       string
	Severity     string
	RepositoryID string
}

func validRepoSettings(request UpdateRepositoryRequest) (UpdateRepositoryRequest, bool) {
	if request.HistoryCommitLimit == 0 {
		request.HistoryCommitLimit = 100
	}
	if request.HistoryCommitLimit < 1 || request.HistoryCommitLimit > 100 ||
		(request.ScanIntervalMin != 0 && (request.ScanIntervalMin < 5 || request.ScanIntervalMin > 10080)) ||
		request.ScanRetentionDays < 0 || request.ScanRetentionDays > 3650 {
		return UpdateRepositoryRequest{}, false
	}
	return request, true
}

func (s *Service) UpdateRepository(ctx context.Context, actor auth.Principal, id string, request UpdateRepositoryRequest, correlation string) (Repository, error) {
	if err := requireAdmin(actor); err != nil {
		return Repository{}, err
	}
	if !agentlink.IDPattern.MatchString(id) {
		return Repository{}, ErrInvalid
	}
	name, ok := validName(request.Name)
	if !ok {
		return Repository{}, ErrInvalid
	}
	request, ok = validRepoSettings(request)
	if !ok {
		return Repository{}, ErrInvalid
	}
	branch, ok := normalizeBranch(request.DefaultBranch)
	if !ok || !validPRProvider(request.PRProvider) {
		return Repository{}, ErrInvalid
	}
	if request.CredentialID != "" && !agentlink.IDPattern.MatchString(request.CredentialID) {
		return Repository{}, ErrInvalid
	}
	parsed, err := ParseRepositoryURL(request.URL)
	if err != nil {
		return Repository{}, ErrInvalid
	}
	var result Repository
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := activeAdmin(ctx, tx, actor); err != nil {
			return err
		}
		var agentID string
		err := tx.QueryRow(ctx, `SELECT agent_id::text FROM heemalscan.git_repositories
			WHERE id=$1 AND disabled_at IS NULL FOR UPDATE`, id).Scan(&agentID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var agentActive bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.agents WHERE id=$1 AND revoked_at IS NULL)`, agentID).Scan(&agentActive); err != nil {
			return err
		}
		if !agentActive {
			return ErrNotFound
		}
		if request.CredentialID != "" {
			var kind string
			var revoked *time.Time
			err := tx.QueryRow(ctx, `SELECT kind,revoked_at FROM heemalscan.git_credentials WHERE id=$1 FOR SHARE`, request.CredentialID).Scan(&kind, &revoked)
			if errors.Is(err, pgx.ErrNoRows) || (err == nil && revoked != nil) {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
			if (kind == "token" && parsed.Scheme != "https") || (kind == "ssh_key" && parsed.Scheme != "ssh") {
				return ErrInvalid
			}
		}
		if parsed.RequiresAllowlist {
			var allowed bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.git_agent_allowed_hosts
				WHERE agent_id=$1 AND host=$2)`, agentID, parsed.Host).Scan(&allowed); err != nil {
				return err
			}
			if !allowed {
				return ErrHostNotAllowed
			}
		}
		var credentialID any
		if request.CredentialID != "" {
			credentialID = request.CredentialID
		}
		provider := request.PRProvider
		if provider == "" {
			provider = "auto"
		}
		result, err = scanRepository(tx.QueryRow(ctx, `UPDATE heemalscan.git_repositories
			SET name=$2,url=$3,normalized_url=$4,credential_id=$5,default_branch=$6,pr_provider=$7,
			    scan_interval_minutes=$8,history_commit_limit=$9,scan_retention_days=$10,
			    updated_at=clock_timestamp()
			WHERE id=$1 AND disabled_at IS NULL
			RETURNING id::text,agent_id::text,name,url,default_branch,COALESCE(credential_id::text,''),
				pr_provider,webhook_enabled,scan_interval_minutes,history_commit_limit,scan_retention_days,created_at,updated_at,disabled_at`,
			id, name, request.URL, parsed.NormalizedURL, credentialID, branch, provider,
			request.ScanIntervalMin, request.HistoryCommitLimit, request.ScanRetentionDays))
		var postgres *pgconn.PgError
		if errors.As(err, &postgres) && postgres.Code == "23505" {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events(correlation_id,actor_id,action,object_type,object_id,outcome,redacted_details)
			VALUES($1,$2,'git.repository.updated','git_repository',$3,'success',jsonb_build_object('host',$4::text))`,
			correlation, actor.UserID, id, parsed.Host)
		return err
	})
	return result, err
}

func (s *Service) TestRepository(ctx context.Context, actor auth.Principal, repositoryID, correlation string) (Scan, error) {
	if err := requireAdmin(actor); err != nil {
		return Scan{}, err
	}
	return s.CreateScan(ctx, actor, repositoryID, ScanCreateRequest{}, correlation)
}

// RunScheduledScans enqueues current-tree scans for repositories whose
// configured interval elapsed and that have no active scan.
func (s *Service) RunScheduledScans(ctx context.Context) (int, error) {
	created := 0
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var locked bool
		if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('git.scan.schedule',0))`).Scan(&locked); err != nil || !locked {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT r.id::text,r.agent_id::text,r.normalized_url,r.default_branch
			FROM heemalscan.git_repositories r
			JOIN heemalscan.agents a ON a.id=r.agent_id
			WHERE r.disabled_at IS NULL AND a.revoked_at IS NULL AND r.scan_interval_minutes>0
			  AND NOT EXISTS (SELECT 1 FROM heemalscan.git_repository_scans s
			      WHERE s.repository_id=r.id AND s.status IN ('queued','running'))
			  AND COALESCE((SELECT max(s.created_at) FROM heemalscan.git_repository_scans s
			      WHERE s.repository_id=r.id),'-infinity'::timestamptz)
			      < clock_timestamp() - make_interval(mins => r.scan_interval_minutes)
			ORDER BY r.id`)
		if err != nil {
			return err
		}
		type due struct{ id, agent, url, branch string }
		var list []due
		for rows.Next() {
			var item due
			if err := rows.Scan(&item.id, &item.agent, &item.url, &item.branch); err != nil {
				rows.Close()
				return err
			}
			list = append(list, item)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, item := range list {
			parsed, err := ParseRepositoryURL(item.url)
			if err != nil {
				continue
			}
			if parsed.RequiresAllowlist {
				var allowed bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.git_agent_allowed_hosts
					WHERE agent_id=$1 AND host=$2)`, item.agent, parsed.Host).Scan(&allowed); err != nil {
					return err
				}
				if !allowed {
					continue
				}
			}
			var scanID string
			if err := tx.QueryRow(ctx, `INSERT INTO heemalscan.git_repository_scans
				(repository_id,requested_by,ref,include_history) VALUES($1,NULL,$2,false)
				RETURNING id::text`, item.id, item.branch).Scan(&scanID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.audit_events
				(correlation_id,action,object_type,object_id,outcome,redacted_details)
				VALUES($1,'git.scan.scheduled','git_repository',$2,'success',jsonb_build_object('scan_id',$3::text))`,
				agentlink.NewID(), item.id, scanID); err != nil {
				return err
			}
			created++
		}
		if _, err := tx.Exec(ctx, `DELETE FROM heemalscan.git_blob_cache
			WHERE updated_at < clock_timestamp() - interval '30 days'`); err != nil {
			return err
		}
		return nil
	})
	return created, err
}

func (s *Service) ListWebhookDeliveries(ctx context.Context, actor auth.Principal, repositoryID string, limit int) ([]WebhookDelivery, error) {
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
	rows, err := s.db.Query(ctx, `SELECT delivery_id,event,ref,outcome,COALESCE(scan_id::text,''),received_at
		FROM heemalscan.git_webhook_deliveries WHERE repository_id=$1
		ORDER BY received_at DESC,delivery_id DESC LIMIT $2`, repositoryID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []WebhookDelivery{}
	for rows.Next() {
		var item WebhookDelivery
		if err := rows.Scan(&item.DeliveryID, &item.Event, &item.Ref, &item.Outcome, &item.ScanID, &item.ReceivedAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Service) RetryWebhookDelivery(ctx context.Context, actor auth.Principal, repositoryID, deliveryID, correlation string) (WebhookResult, error) {
	if err := requireAdmin(actor); err != nil {
		return WebhookResult{}, err
	}
	if !agentlink.IDPattern.MatchString(repositoryID) || !validDeliveryID(deliveryID) {
		return WebhookResult{}, ErrInvalid
	}
	var result WebhookResult
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := activeAdmin(ctx, tx, actor); err != nil {
			return err
		}
		var event, ref, baseRef, baseSHA, headSHA string
		var pullRequestNumber int
		var disabled bool
		err := tx.QueryRow(ctx, `SELECT d.event,d.ref,COALESCE(s.base_ref,''),COALESCE(s.base_sha,''),
			COALESCE(s.head_sha,''),COALESCE(s.pull_request_number,0),
			(r.disabled_at IS NOT NULL OR a.revoked_at IS NOT NULL)
			FROM heemalscan.git_webhook_deliveries d
			JOIN heemalscan.git_repositories r ON r.id=d.repository_id
			JOIN heemalscan.agents a ON a.id=r.agent_id
			LEFT JOIN heemalscan.git_repository_scans s ON s.id=d.scan_id
			WHERE d.repository_id=$1 AND d.delivery_id=$2 FOR SHARE OF d`, repositoryID, deliveryID).
			Scan(&event, &ref, &baseRef, &baseSHA, &headSHA, &pullRequestNumber, &disabled)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if disabled || ref == "" {
			return ErrConflict
		}
		var normalizedURL, agentID string
		if err := tx.QueryRow(ctx, `SELECT normalized_url,agent_id::text FROM heemalscan.git_repositories
			WHERE id=$1`, repositoryID).Scan(&normalizedURL, &agentID); err != nil {
			return err
		}
		parsed, err := ParseRepositoryURL(normalizedURL)
		if err != nil {
			return ErrInvalid
		}
		if parsed.RequiresAllowlist {
			var allowed bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.git_agent_allowed_hosts
				WHERE agent_id=$1 AND host=$2)`, agentID, parsed.Host).Scan(&allowed); err != nil {
				return err
			}
			if !allowed {
				return ErrHostNotAllowed
			}
		}
		if err := tx.QueryRow(ctx, `INSERT INTO heemalscan.git_repository_scans
			(repository_id,requested_by,ref,include_history,base_ref,base_sha,head_sha,pull_request_number)
			VALUES($1,$2,$3,false,$4,$5,$6,NULLIF($7,0))
			RETURNING id::text`, repositoryID, actor.UserID, ref, baseRef, baseSHA, headSHA,
			pullRequestNumber).Scan(&result.ScanID); err != nil {
			return err
		}
		result.Queued = true
		result.Ref = ref
		retryID := "retry-" + agentlink.NewID()
		if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.git_webhook_deliveries
			(repository_id,delivery_id,event,ref,outcome,scan_id) VALUES($1,$2,$3,$4,'retried',$5)`,
			repositoryID, retryID, event, ref, result.ScanID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events
			(correlation_id,actor_id,action,object_type,object_id,outcome,redacted_details)
			VALUES($1,$2,'git.webhook.retried','git_repository',$3,'success',jsonb_build_object('delivery_id',$4::text,'scan_id',$5::text))`,
			correlation, actor.UserID, repositoryID, deliveryID, result.ScanID)
		return err
	})
	return result, err
}

func itoaArg(value int) string            { return strconv.Itoa(value) }
func joinFilters(filters []string) string { return strings.Join(filters, " AND ") }

func samePlanTime(a, b *time.Time) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && a.Equal(*b))
}

const gitFindingColumns = `f.id::text,f.repository_id::text,r.name,f.path,f.rule_id,f.rule_version,f.category,f.severity,
	f.confidence,f.first_commit_sha,f.last_commit_sha,f.status,f.version,
	(SELECT count(*)::integer FROM heemalscan.git_finding_occurrences o WHERE o.finding_id=f.id),
	f.first_seen_at,f.last_seen_at,f.details,
	COALESCE((SELECT to_jsonb(p) FROM heemalscan.git_remediation_plans p WHERE p.finding_id=f.id),'{}'::jsonb)`

func scanGitFinding(row pgx.Row) (GitFinding, error) {
	var item GitFinding
	var rawDetails, rawPlan []byte
	err := row.Scan(&item.ID, &item.RepositoryID, &item.RepositoryName, &item.Path, &item.RuleID,
		&item.RuleVersion, &item.Category, &item.Severity, &item.Confidence,
		&item.FirstCommitSHA, &item.LastCommitSHA, &item.Status, &item.Version,
		&item.Occurrences, &item.FirstSeenAt, &item.LastSeenAt, &rawDetails, &rawPlan)
	if errors.Is(err, pgx.ErrNoRows) {
		return GitFinding{}, ErrNotFound
	}
	if err != nil {
		return item, err
	}
	if len(rawDetails) > 0 && string(rawDetails) != "{}" {
		var details GitFindingDetails
		if json.Unmarshal(rawDetails, &details) == nil {
			item.Details = &details
		}
	}
	if len(rawPlan) > 0 && string(rawPlan) != "{}" {
		var plan GitPlan
		if json.Unmarshal(rawPlan, &plan) == nil && plan.FindingID != "" {
			item.Plan = &plan
		}
	}
	return item, nil
}

func (s *Service) SaveGitPlan(ctx context.Context, actor auth.Principal, findingID string, input GitPlanInput, version int, correlation string) (GitPlan, error) {
	if actor.Role != auth.Admin && actor.Role != auth.Operator {
		return GitPlan{}, ErrForbidden
	}
	input.Reason = strings.TrimSpace(input.Reason)
	if !agentlink.IDPattern.MatchString(findingID) || version < 0 || len(input.Reason) > 2048 {
		return GitPlan{}, ErrInvalid
	}
	switch input.Status {
	case "risk_accepted":
		if input.RiskExpiresAt == nil || input.Reason == "" {
			return GitPlan{}, ErrInvalid
		}
	case "mitigated":
		if input.Reason == "" || input.RiskExpiresAt != nil {
			return GitPlan{}, ErrInvalid
		}
	case "needs_review", "planned", "awaiting_verification", "verified_fixed":
		if input.RiskExpiresAt != nil {
			return GitPlan{}, ErrInvalid
		}
	default:
		return GitPlan{}, ErrInvalid
	}
	if input.OwnerID != "" && !agentlink.IDPattern.MatchString(input.OwnerID) {
		return GitPlan{}, ErrInvalid
	}
	var result GitPlan
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		repoID, err := gitFindingRepository(ctx, tx, findingID)
		if err != nil {
			return err
		}
		if err := authorizeGitRepo(ctx, tx, actor, repoID, true); err != nil {
			return err
		}
		var current int
		var currentStatus string
		var oldDue, oldRisk, oldRequested *time.Time
		err = tx.QueryRow(ctx, `SELECT version,status,due_at,risk_expires_at,verification_requested_at
			FROM heemalscan.git_remediation_plans WHERE finding_id=$1 FOR UPDATE`, findingID).
			Scan(&current, &currentStatus, &oldDue, &oldRisk, &oldRequested)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if (version == 0 && err == nil) || (version != 0 && (err != nil || current != version)) {
			return ErrConflict
		}
		if currentStatus == "verified_fixed" {
			return ErrConflict
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		if input.RiskExpiresAt != nil && !input.RiskExpiresAt.After(now) {
			return ErrInvalid
		}
		var owner any
		if input.OwnerID != "" {
			var active bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.users WHERE id=$1 AND disabled_at IS NULL)`, input.OwnerID).Scan(&active); err != nil {
				return err
			}
			if !active {
				return ErrInvalid
			}
			owner = input.OwnerID
		}
		var verified, requested any
		if input.Status == "verified_fixed" {
			verified = now
		}
		if input.Status == "awaiting_verification" {
			if oldRequested != nil {
				requested = *oldRequested
			} else {
				requested = now
			}
		}
		err = tx.QueryRow(ctx, `INSERT INTO heemalscan.git_remediation_plans
			(finding_id,owner_id,status,reason,due_at,risk_expires_at,verified_at,verification_requested_at)
			VALUES($1,$2,$3,NULLIF($4,''),$5,$6,$7,$8)
			ON CONFLICT(finding_id) DO UPDATE SET owner_id=EXCLUDED.owner_id,status=EXCLUDED.status,
				reason=EXCLUDED.reason,due_at=EXCLUDED.due_at,risk_expires_at=EXCLUDED.risk_expires_at,
				verified_at=EXCLUDED.verified_at,verification_requested_at=EXCLUDED.verification_requested_at,
				version=git_remediation_plans.version+1,updated_at=clock_timestamp()
			RETURNING finding_id::text,status,COALESCE(owner_id::text,''),
				COALESCE((SELECT login FROM heemalscan.users WHERE id=git_remediation_plans.owner_id),''),
				COALESCE(reason,''),due_at,risk_expires_at,verified_at,version,updated_at`,
			findingID, owner, input.Status, input.Reason, input.DueAt, input.RiskExpiresAt, verified, requested).
			Scan(&result.FindingID, &result.Status, &result.OwnerID, &result.Owner, &result.Reason,
				&result.DueAt, &result.RiskExpiresAt, &result.VerifiedAt, &result.Version, &result.UpdatedAt)
		if err != nil {
			return err
		}
		if err = auditGitPlan(ctx, tx, findingID, actor.UserID, correlation,
			"git.remediation.saved", input.Status); err != nil {
			return err
		}
		if !samePlanTime(oldDue, result.DueAt) {
			if err = notifyGitPlan(ctx, tx, findingID, "deadline_changed",
				strconv.Itoa(result.Version)); err != nil {
				return err
			}
		}
		if (currentStatus == "risk_accepted") != (result.Status == "risk_accepted") ||
			!samePlanTime(oldRisk, result.RiskExpiresAt) {
			if err = notifyGitPlan(ctx, tx, findingID, "risk_changed",
				strconv.Itoa(result.Version)); err != nil {
				return err
			}
		}
		if result.Status == "verified_fixed" {
			if err = notifyGitPlan(ctx, tx, findingID, "verified",
				strconv.Itoa(result.Version)); err != nil {
				return err
			}
		}
		return nil
	})
	return result, err
}

func (s *Service) ListGitFindings(ctx context.Context, actor auth.Principal, query GitFindingQuery) (GitFindingList, error) {
	if actor.Role != auth.Admin && actor.Role != auth.Operator {
		return GitFindingList{}, ErrForbidden
	}
	if query.Limit == 0 {
		query.Limit = 50
	}
	if query.Limit < 1 || query.Limit > 100 || query.Offset < 0 {
		return GitFindingList{}, ErrInvalid
	}
	if query.Status != "" && query.Status != "new" && query.Status != "reviewed" && query.Status != "ignored" {
		return GitFindingList{}, ErrInvalid
	}
	if query.Severity != "" {
		switch query.Severity {
		case "info", "low", "medium", "high", "critical":
		default:
			return GitFindingList{}, ErrInvalid
		}
	}
	if query.RepositoryID != "" && !agentlink.IDPattern.MatchString(query.RepositoryID) {
		return GitFindingList{}, ErrInvalid
	}
	filters := []string{"true"}
	var args []any
	accessFilter, err := s.gitFindingAccessFilter(ctx, actor, "f", &args)
	if err != nil {
		return GitFindingList{}, err
	}
	filters = append(filters, accessFilter)
	if query.Status != "" {
		args = append(args, query.Status)
		filters = append(filters, "f.status=$"+itoaArg(len(args)))
	}
	if query.Severity != "" {
		args = append(args, query.Severity)
		filters = append(filters, "f.severity=$"+itoaArg(len(args)))
	}
	if query.RepositoryID != "" {
		args = append(args, query.RepositoryID)
		filters = append(filters, "f.repository_id=$"+itoaArg(len(args)))
	}
	where := joinFilters(filters)
	out := GitFindingList{Items: []GitFinding{}, Limit: query.Limit, Offset: query.Offset, Owners: []GitOwner{}}
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM heemalscan.git_repository_findings f WHERE `+where, args...).Scan(&out.Total); err != nil {
		return out, err
	}
	args = append(args, query.Limit, query.Offset)
	rows, err := s.db.Query(ctx, `SELECT `+gitFindingColumns+`
		FROM heemalscan.git_repository_findings f JOIN heemalscan.git_repositories r ON r.id=f.repository_id
		WHERE `+where+` ORDER BY array_position(ARRAY['critical','high','medium','low','info'],f.severity),
		f.last_seen_at DESC,f.id DESC LIMIT $`+itoaArg(len(args)-1)+` OFFSET $`+itoaArg(len(args)), args...)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		item, err := scanGitFinding(rows)
		if err != nil {
			rows.Close()
			return out, err
		}
		out.Items = append(out.Items, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return out, err
	}
	owners, err := s.db.Query(ctx, `SELECT id::text,login FROM heemalscan.users
		WHERE disabled_at IS NULL ORDER BY login,id LIMIT 100`)
	if err != nil {
		return out, err
	}
	defer owners.Close()
	for owners.Next() {
		var item GitOwner
		if err := owners.Scan(&item.ID, &item.Login); err != nil {
			return out, err
		}
		out.Owners = append(out.Owners, item)
	}
	return out, owners.Err()
}

func (s *Service) UpdateGitFindingStatus(ctx context.Context, actor auth.Principal, id, status string, version int, correlation string) (GitFinding, error) {
	if actor.Role != auth.Admin && actor.Role != auth.Operator {
		return GitFinding{}, ErrForbidden
	}
	if !agentlink.IDPattern.MatchString(id) || version < 1 {
		return GitFinding{}, ErrInvalid
	}
	switch status {
	case "new", "reviewed", "ignored":
	default:
		return GitFinding{}, ErrInvalid
	}
	var result GitFinding
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		repoID, err := gitFindingRepository(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := authorizeGitRepo(ctx, tx, actor, repoID, true); err != nil {
			return err
		}
		result, err = scanGitFinding(tx.QueryRow(ctx, `UPDATE heemalscan.git_repository_findings f
			SET status=$2,version=version+1
			FROM heemalscan.git_repositories r
			WHERE f.id=$1 AND r.id=f.repository_id AND f.version=$3
			RETURNING `+gitFindingColumns, id, status, version))
		if errors.Is(err, ErrNotFound) {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.git_repository_findings WHERE id=$1)`, id).Scan(&exists); err != nil {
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
			(correlation_id,actor_id,action,object_type,object_id,outcome,redacted_details)
			VALUES($1,$2,'git.finding.updated','git_repository_finding',$3,'success',jsonb_build_object('status',$4::text))`,
			correlation, actor.UserID, id, status)
		return err
	})
	return result, err
}
