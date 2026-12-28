package vulnerabilities

import (
	"context"
	"strconv"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
)

// Notify the active owner with target access, or active administrators when unassigned.
const recipientSQL = `JOIN LATERAL (
	SELECT u.id FROM heemalscan.users u
	WHERE u.disabled_at IS NULL AND (
		(u.id=p.owner_id AND (u.role_code='admin' OR (u.role_code='operator' AND EXISTS(
			SELECT 1 FROM heemalscan.target_grants g WHERE g.user_id=u.id AND g.target_id=f.target_id AND g.capability='read'))))
		OR (u.role_code='admin' AND NOT EXISTS(
			SELECT 1 FROM heemalscan.users o WHERE o.id=p.owner_id AND o.disabled_at IS NULL AND
			(o.role_code='admin' OR (o.role_code='operator' AND EXISTS(
			 SELECT 1 FROM heemalscan.target_grants g WHERE g.user_id=o.id AND g.target_id=f.target_id AND g.capability='read')))))
	)
) receiver ON true`

func notifyPlan(ctx context.Context, tx pgx.Tx, target string, plan Plan, kind, stamp string) error {
	if stamp == "" {
		stamp = strconv.Itoa(plan.Version)
	}
	_, err := tx.Exec(ctx, `INSERT INTO heemalscan.notifications(user_id,dedup_key,kind,finding_id)
		SELECT receiver.id,$3,$4,f.id FROM heemalscan.remediation_plans p JOIN heemalscan.findings f ON f.id=p.finding_id `+recipientSQL+`
		WHERE p.id=$1 AND f.target_id=$2 ON CONFLICT(user_id,dedup_key) DO NOTHING`,
		plan.ID, target, plan.ID+"|"+kind+"|"+stamp, "remediation."+kind)
	return err
}

// RefreshPlanNotifications handles time-based transitions even if no scan ran.
func (s *Service) RefreshPlanNotifications(ctx context.Context) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `WITH overdue AS (
			SELECT id FROM heemalscan.remediation_plans
			WHERE status='risk_accepted' AND risk_expires_at<=statement_timestamp()
			ORDER BY risk_expires_at,id LIMIT 100 FOR UPDATE SKIP LOCKED
		), expired AS (
			UPDATE heemalscan.remediation_plans p SET status='needs_review',version=version+1,updated_at=clock_timestamp()
			FROM overdue WHERE p.id=overdue.id RETURNING p.*
		)
		SELECT p.id::text,p.risk_expires_at,f.target_id::text FROM expired p JOIN heemalscan.findings f ON f.id=p.finding_id`)
		if err != nil {
			return err
		}
		type endedRisk struct {
			plan   Plan
			target string
		}
		var expired []endedRisk
		for rows.Next() {
			var ended endedRisk
			if err := rows.Scan(&ended.plan.ID, &ended.plan.RiskExpiresAt, &ended.target); err != nil {
				rows.Close()
				return err
			}
			expired = append(expired, ended)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		for _, ended := range expired {
			if err = notifyPlan(ctx, tx, ended.target, ended.plan, "risk_expired", ended.plan.RiskExpiresAt.UTC().Format(time.RFC3339Nano)); err != nil {
				return err
			}
			if err = auditPlan(ctx, tx, ended.plan.ID, "", "", "remediation.risk_expired", "needs_review"); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.notifications(user_id,dedup_key,kind,finding_id)
			SELECT receiver.id,notice.key,'remediation.deadline_reached',f.id
			FROM heemalscan.remediation_plans p JOIN heemalscan.findings f ON f.id=p.finding_id `+recipientSQL+`
			CROSS JOIN LATERAL (SELECT p.id::text||'|deadline_reached|'||extract(epoch from p.due_at)::text AS key) notice
			WHERE p.status<>'verified_fixed' AND p.due_at<=statement_timestamp()
			AND NOT EXISTS(SELECT 1 FROM heemalscan.notifications n WHERE n.user_id=receiver.id AND n.dedup_key=notice.key)
			ORDER BY p.due_at,p.id,receiver.id LIMIT 100 ON CONFLICT(user_id,dedup_key) DO NOTHING`)
		return err
	})
}

func (s *Service) ReadPlanNotification(ctx context.Context, actor auth.Principal, target, id string) error {
	if !agentlink.IDPattern.MatchString(target) || !agentlink.IDPattern.MatchString(id) {
		return ErrInvalid
	}
	result, err := s.db.Exec(ctx, `UPDATE heemalscan.notifications n SET read_at=COALESCE(read_at,clock_timestamp())
		FROM heemalscan.findings f WHERE n.id=$3 AND n.user_id=$1 AND n.finding_id=f.id AND f.target_id=$2
		AND n.kind LIKE 'remediation.%' AND EXISTS(SELECT 1 FROM heemalscan.users u WHERE u.id=$1 AND `+planReadScope+`)`,
		actor.UserID, target, id)
	if err == nil && result.RowsAffected() == 0 {
		return auth.ErrNotFound
	}
	return err
}
