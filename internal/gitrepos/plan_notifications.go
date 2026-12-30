package gitrepos

import (
	"context"
	"strconv"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
)

type GitPlanNotice struct {
	ID        string     `json:"id"`
	Kind      string     `json:"kind"`
	FindingID string     `json:"finding_id"`
	CreatedAt time.Time  `json:"created_at"`
	ReadAt    *time.Time `json:"read_at,omitempty"`
}

const gitPlanRecipient = `u.disabled_at IS NULL AND (
	(p.owner_id IS NOT NULL AND u.id=p.owner_id AND (
		u.role_code='admin' OR (u.role_code='operator' AND EXISTS(
			SELECT 1 FROM heemalscan.git_repository_grants g
			WHERE g.user_id=u.id AND g.repository_id=f.repository_id AND g.capability='triage')
		)
	)) OR
	((p.owner_id IS NULL OR NOT EXISTS(
		SELECT 1 FROM heemalscan.users o WHERE o.id=p.owner_id AND o.disabled_at IS NULL AND (
			o.role_code='admin' OR (o.role_code='operator' AND EXISTS(
				SELECT 1 FROM heemalscan.git_repository_grants g2
				WHERE g2.user_id=o.id AND g2.repository_id=f.repository_id AND g2.capability='triage')
			)
		)
	)) AND u.role_code='admin')
)`

func notifyGitPlan(ctx context.Context, tx pgx.Tx, findingID, kind, stamp string) error {
	event := "remediation." + kind
	if stamp == "" {
		stamp = strconv.Itoa(int(time.Now().UnixNano()))
	}
	_, err := tx.Exec(ctx, `INSERT INTO heemalscan.notifications(user_id,dedup_key,kind,git_finding_id)
		SELECT u.id,'gitplan:'||p.finding_id::text||'|'||$3||'|'||$2,$4,p.finding_id
		FROM heemalscan.git_remediation_plans p
		JOIN heemalscan.git_repository_findings f ON f.id=p.finding_id
		JOIN heemalscan.users u ON true
		WHERE p.finding_id=$1 AND `+gitPlanRecipient+`
		ON CONFLICT(user_id,dedup_key) DO NOTHING`, findingID, stamp, event, event)
	return err
}

func auditGitPlan(ctx context.Context, tx pgx.Tx, findingID, actor, correlation, action, status string) error {
	_, err := tx.Exec(ctx, `INSERT INTO heemalscan.audit_events
		(correlation_id,actor_id,action,object_type,object_id,outcome,redacted_details)
		VALUES(COALESCE(NULLIF($1,'')::uuid,gen_random_uuid()),NULLIF($2,'')::uuid,$3,
		       'git_repository_finding',$4,'success',jsonb_build_object('status',$5::text))`,
		correlation, actor, action, findingID, status)
	return err
}

// RefreshGitPlanNotifications expires risk acceptance and emits deadline notices
// even when no scan is running.
func (s *Service) RefreshGitPlanNotifications(ctx context.Context) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `WITH overdue AS (
			SELECT finding_id FROM heemalscan.git_remediation_plans
			WHERE status='risk_accepted' AND risk_expires_at<=statement_timestamp()
			ORDER BY risk_expires_at,finding_id LIMIT 100 FOR UPDATE SKIP LOCKED
		), expired AS (
			UPDATE heemalscan.git_remediation_plans p
			SET status='needs_review',version=version+1,updated_at=clock_timestamp()
			FROM overdue WHERE p.finding_id=overdue.finding_id
			RETURNING p.finding_id::text,p.risk_expires_at,p.version
		)
		SELECT finding_id,risk_expires_at,version FROM expired`)
		if err != nil {
			return err
		}
		type expiredPlan struct {
			findingID string
			risk      time.Time
			version   int
		}
		var expired []expiredPlan
		for rows.Next() {
			var item expiredPlan
			if err := rows.Scan(&item.findingID, &item.risk, &item.version); err != nil {
				rows.Close()
				return err
			}
			expired = append(expired, item)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		for _, item := range expired {
			if err := notifyGitPlan(ctx, tx, item.findingID, "risk_expired",
				item.risk.UTC().Format(time.RFC3339Nano)); err != nil {
				return err
			}
			if err := auditGitPlan(ctx, tx, item.findingID, "", "",
				"git.remediation.risk_expired", "needs_review"); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.notifications(user_id,dedup_key,kind,git_finding_id)
			SELECT u.id,notice.key,'remediation.deadline_reached',p.finding_id
			FROM heemalscan.git_remediation_plans p
			JOIN heemalscan.git_repository_findings f ON f.id=p.finding_id
			JOIN heemalscan.users u ON true
			CROSS JOIN LATERAL (
				SELECT 'gitplan:'||p.finding_id::text||'|remediation.deadline_reached|'||
					extract(epoch from p.due_at)::text AS key
			) notice
			WHERE p.status<>'verified_fixed' AND p.due_at<=statement_timestamp()
			  AND `+gitPlanRecipient+`
			  AND NOT EXISTS(SELECT 1 FROM heemalscan.notifications n
			      WHERE n.user_id=u.id AND n.dedup_key=notice.key)
			ORDER BY p.due_at,p.finding_id,u.id LIMIT 100
			ON CONFLICT(user_id,dedup_key) DO NOTHING`)
		return err
	})
}

func refreshGitPlanVerification(ctx context.Context, tx pgx.Tx, scanID, repositoryID string,
	scanStarted time.Time, report ScanReport, correlation string) error {
	rows, err := tx.Query(ctx, `UPDATE heemalscan.git_remediation_plans p
		SET status='needs_review',verified_at=NULL,verification_requested_at=NULL,
		    version=version+1,updated_at=clock_timestamp()
		WHERE p.status='verified_fixed'
		  AND EXISTS(SELECT 1 FROM heemalscan.git_finding_occurrences o
		      JOIN heemalscan.git_repository_findings f ON f.id=o.finding_id
		      WHERE o.finding_id=p.finding_id AND o.scan_id=$1 AND f.repository_id=$2)
		RETURNING p.finding_id::text`, scanID, repositoryID)
	if err != nil {
		return err
	}
	var reopened []string
	for rows.Next() {
		var findingID string
		if err := rows.Scan(&findingID); err != nil {
			rows.Close()
			return err
		}
		reopened = append(reopened, findingID)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, findingID := range reopened {
		if err := notifyGitPlan(ctx, tx, findingID, "reopened", strconv.FormatInt(time.Now().UnixNano(), 10)); err != nil {
			return err
		}
		if err := auditGitPlan(ctx, tx, findingID, "", correlation, "git.remediation.reopened", "needs_review"); err != nil {
			return err
		}
	}
	if report.Status != "completed" || report.Coverage != "complete" {
		return nil
	}
	rows, err = tx.Query(ctx, `UPDATE heemalscan.git_remediation_plans p
		SET status='verified_fixed',verified_at=clock_timestamp(),version=version+1,
		    updated_at=clock_timestamp()
		WHERE p.status='awaiting_verification' AND p.verification_requested_at IS NOT NULL
		  AND p.verification_requested_at<=$3
		  AND EXISTS(SELECT 1 FROM heemalscan.git_repository_findings f
		      WHERE f.id=p.finding_id AND f.repository_id=$2)
		  AND NOT EXISTS(SELECT 1 FROM heemalscan.git_finding_occurrences o
		      WHERE o.finding_id=p.finding_id AND o.scan_id=$1)
		RETURNING p.finding_id::text`, scanID, repositoryID, scanStarted)
	if err != nil {
		return err
	}
	var verified []string
	for rows.Next() {
		var findingID string
		if err := rows.Scan(&findingID); err != nil {
			rows.Close()
			return err
		}
		verified = append(verified, findingID)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, findingID := range verified {
		if err := notifyGitPlan(ctx, tx, findingID, "verified", strconv.FormatInt(time.Now().UnixNano(), 10)); err != nil {
			return err
		}
		if err := auditGitPlan(ctx, tx, findingID, "", correlation, "git.remediation.verified", "verified_fixed"); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) ListGitPlanNotices(ctx context.Context, actor auth.Principal, limit int) ([]GitPlanNotice, error) {
	if actor.Role != auth.Admin && actor.Role != auth.Operator {
		return nil, ErrForbidden
	}
	if err := gitOperatorActive(ctx, s.db, actor.UserID); err != nil {
		return nil, err
	}
	if limit == 0 {
		limit = 30
	}
	if limit < 1 || limit > 100 {
		return nil, ErrInvalid
	}
	rows, err := s.db.Query(ctx, `SELECT id::text,kind,git_finding_id::text,created_at,read_at
		FROM heemalscan.notifications
		WHERE user_id=$1 AND git_finding_id IS NOT NULL AND kind LIKE 'remediation.%'
		ORDER BY (read_at IS NULL) DESC,created_at DESC,id DESC LIMIT $2`, actor.UserID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GitPlanNotice{}
	for rows.Next() {
		var item GitPlanNotice
		if err := rows.Scan(&item.ID, &item.Kind, &item.FindingID, &item.CreatedAt, &item.ReadAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Service) ReadGitPlanNotice(ctx context.Context, actor auth.Principal, id string) error {
	if actor.Role != auth.Admin && actor.Role != auth.Operator {
		return ErrForbidden
	}
	if err := gitOperatorActive(ctx, s.db, actor.UserID); err != nil {
		return err
	}
	if !agentlink.IDPattern.MatchString(id) {
		return ErrInvalid
	}
	result, err := s.db.Exec(ctx, `UPDATE heemalscan.notifications
		SET read_at=COALESCE(read_at,clock_timestamp())
		WHERE id=$1 AND user_id=$2 AND git_finding_id IS NOT NULL AND kind LIKE 'remediation.%'`,
		id, actor.UserID)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
