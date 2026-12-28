package vulnerabilities

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
)

type Plan struct {
	ID               string     `json:"id"`
	FindingID        string     `json:"finding_id"`
	Status           string     `json:"status"`
	Version          int        `json:"version"`
	OwnerID          string     `json:"owner_id,omitempty"`
	Owner            string     `json:"owner,omitempty"`
	Reason           string     `json:"reason,omitempty"`
	DueAt            *time.Time `json:"due_at,omitempty"`
	RiskExpiresAt    *time.Time `json:"risk_expires_at,omitempty"`
	RequestedAt      *time.Time `json:"verification_requested_at,omitempty"`
	VerifiedAt       *time.Time `json:"verified_at,omitempty"`
	VerifiedSnapshot string     `json:"verified_snapshot_id,omitempty"`
	Ecosystem        string     `json:"ecosystem"`
	Package          string     `json:"package_name"`
	Advisory         string     `json:"advisory_id"`
	Applicability    string     `json:"applicability,omitempty"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

type PlanInput struct {
	OwnerID       string     `json:"owner_id,omitempty"`
	Status        string     `json:"status"`
	Reason        string     `json:"reason,omitempty"`
	DueAt         *time.Time `json:"due_at,omitempty"`
	RiskExpiresAt *time.Time `json:"risk_expires_at,omitempty"`
}

const planColumns = `p.id::text,p.finding_id::text,p.status,p.version,COALESCE(p.owner_id::text,''),
	COALESCE((SELECT u.login FROM heemalscan.users u WHERE u.id=p.owner_id),''),
	COALESCE(p.reason,''),p.due_at,p.risk_expires_at,p.verification_requested_at,p.verified_at,
	COALESCE(p.verified_snapshot_id::text,''),COALESCE(p.ecosystem,''),COALESCE(p.package_name,''),
	COALESCE(p.advisory_id,''),p.updated_at`

func (p *Plan) scan(row pgx.Row, tail ...any) error {
	destination := []any{&p.ID, &p.FindingID, &p.Status, &p.Version, &p.OwnerID, &p.Owner, &p.Reason, &p.DueAt, &p.RiskExpiresAt,
		&p.RequestedAt, &p.VerifiedAt, &p.VerifiedSnapshot, &p.Ecosystem, &p.Package, &p.Advisory, &p.UpdatedAt}
	return row.Scan(append(destination, tail...)...)
}

// $2 is the target and u is the account being evaluated.
const triageScope = `u.disabled_at IS NULL AND (u.role_code='admin' OR
	(u.role_code='operator' AND (SELECT count(*) FROM heemalscan.target_grants x
	 WHERE x.user_id=u.id AND x.target_id=$2 AND x.capability IN ('read','triage'))=2))`

var planKey = regexp.MustCompile(`^[A-Za-z0-9._~-]{16,128}$`)

func validPlan(in PlanInput) bool {
	if in.OwnerID != "" && !agentlink.IDPattern.MatchString(in.OwnerID) ||
		!utf8.ValidString(in.Reason) || utf8.RuneCountInString(in.Reason) > 2048 ||
		strings.IndexFunc(in.Reason, func(r rune) bool { return unicode.IsControl(r) && r != '\r' && r != '\n' && r != '\t' }) >= 0 {
		return false
	}
	switch in.Status {
	case "risk_accepted":
		return in.RiskExpiresAt != nil && in.Reason != ""
	case "mitigated":
		return in.RiskExpiresAt == nil && in.Reason != ""
	case "needs_review", "planned", "awaiting_verification":
		return in.RiskExpiresAt == nil
	default:
		return false
	}
}

// SavePlan accepts version zero for creation and requires the current version for edits.
func (s *Service) SavePlan(ctx context.Context, actor auth.Principal, target, finding string, version int, key, correlation string, in PlanInput) (Plan, error) {
	var plan Plan
	in.Reason = strings.TrimSpace(in.Reason)
	if actor.Role == auth.Viewer {
		return plan, auth.ErrForbidden
	}
	if !agentlink.IDPattern.MatchString(finding) || (target != "" && !agentlink.IDPattern.MatchString(target)) ||
		!validPlan(in) || version < 0 || (version == 0 && !planKey.MatchString(key)) {
		return plan, ErrInvalid
	}
	data, _ := json.Marshal(in)
	digest := sha256.Sum256(append([]byte(finding+"\n"), data...))
	keyHash := sha256.Sum256([]byte(key))
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var actual string
		err := tx.QueryRow(ctx, `SELECT target_id::text FROM heemalscan.findings WHERE id=$1 AND category='vulnerability'
			AND ($2='' OR target_id=NULLIF($2,'')::uuid) FOR UPDATE`, finding, target).Scan(&actual)
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.ErrNotFound
		}
		if err != nil {
			return err
		}
		if err = lockTriageAccount(ctx, tx, actor.UserID, actual); err != nil {
			return err
		}
		if version == 0 {
			if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,8434269))`, actor.UserID+"|"+key); err != nil {
				return err
			}
			var prior []byte
			err = tx.QueryRow(ctx, `SELECT request_hash,response_body FROM heemalscan.idempotency_records
				WHERE actor_scope=$1 AND operation='remediation.create' AND key_hash=$2`, actor.UserID, keyHash[:]).Scan(&prior, &plan)
			if err == nil {
				if !bytes.Equal(prior, digest[:]) {
					return ErrConflict
				}
				return nil
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		if in.OwnerID != "" {
			if err := lockTriageAccount(ctx, tx, in.OwnerID, actual); errors.Is(err, auth.ErrNotFound) {
				return ErrInvalid
			} else if err != nil {
				return err
			}
		}
		var old Plan
		var ids, versions []string
		err = old.scan(tx.QueryRow(ctx, `SELECT `+planColumns+`,p.evidence_ids,p.evidence_versions FROM heemalscan.remediation_plans p WHERE finding_id=$1 FOR UPDATE`, finding), &ids, &versions)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if version != old.Version {
			return ErrConflict
		}
		var current *Group
		err = tx.QueryRow(ctx, `SELECT result FROM heemalscan.vulnerability_groups WHERE finding_id=$1`, finding).Scan(&current)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if old.ID == "" && current == nil {
			return auth.ErrNotFound
		}
		if current != nil {
			old.Ecosystem, old.Package, old.Advisory = current.Ecosystem, current.Package, current.Advisory
		}
		var now time.Time
		if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		if in.RiskExpiresAt != nil && !in.RiskExpiresAt.After(now) {
			return ErrInvalid
		}
		if old.Status == "verified_fixed" {
			return ErrConflict
		}
		requested := old.RequestedAt
		if in.Status != "awaiting_verification" {
			requested = nil
		} else if requested == nil {
			requested = &now
		}
		if current != nil && (len(ids) == 0 ||
			(in.Status == "awaiting_verification" && old.RequestedAt == nil && current.Status == affected)) {
			var activeIDs, activeVersions []string
			err = tx.QueryRow(ctx, `SELECT COALESCE(array_agg(DISTINCT r.external_id),'{}'),COALESCE(array_agg(DISTINCT c.version),'{}')
				FROM heemalscan.vulnerability_matches m JOIN heemalscan.advisory_revisions r ON r.id=m.advisory_revision_id
				JOIN heemalscan.components c ON c.id=m.component_id WHERE m.finding_id=$1 AND m.applicability='affected'`, finding).Scan(&activeIDs, &activeVersions)
			if err != nil {
				return err
			}
			ids = append(ids, activeIDs...)
			versions = append(versions, activeVersions...)
			slices.Sort(ids)
			slices.Sort(versions)
			ids = slices.Compact(ids)
			versions = slices.Compact(versions)
		}
		if ids == nil {
			ids = []string{}
			versions = []string{}
		}
		if err = plan.scan(tx.QueryRow(ctx, `INSERT INTO heemalscan.remediation_plans AS p
			(finding_id,owner_id,status,reason,due_at,risk_expires_at,verification_requested_at,ecosystem,package_name,advisory_id,evidence_ids,evidence_versions)
			VALUES($1,NULLIF($2,'')::uuid,$3,NULLIF($4,''),$5,$6,$7,$8,$9,$10,$11,$12)
			ON CONFLICT(finding_id) DO UPDATE SET owner_id=excluded.owner_id,status=excluded.status,reason=excluded.reason,
			 due_at=excluded.due_at,risk_expires_at=excluded.risk_expires_at,verification_requested_at=excluded.verification_requested_at,
			 ecosystem=excluded.ecosystem,package_name=excluded.package_name,advisory_id=excluded.advisory_id,
			 evidence_ids=excluded.evidence_ids,evidence_versions=excluded.evidence_versions,
			 verified_at=NULL,verified_snapshot_id=NULL,version=p.version+1,updated_at=clock_timestamp()
			RETURNING `+planColumns, finding, in.OwnerID, in.Status, in.Reason, in.DueAt, in.RiskExpiresAt, requested,
			old.Ecosystem, old.Package, old.Advisory, ids, versions)); err != nil {
			return err
		}
		if current != nil {
			plan.Applicability = current.Status
		}
		if version == 0 {
			if _, err = tx.Exec(ctx, `INSERT INTO heemalscan.idempotency_records(actor_scope,operation,key_hash,request_hash,response_status,response_body,expires_at)
				VALUES($1,'remediation.create',$2,$3,201,$4,clock_timestamp()+interval '24 hours')`, actor.UserID, keyHash[:], digest[:], plan); err != nil {
				return err
			}
		}
		if err = auditPlan(ctx, tx, plan.ID, actor.UserID, correlation, "remediation.saved", plan.Status); err != nil {
			return err
		}
		if !sameTime(old.DueAt, plan.DueAt) {
			if err = notifyPlan(ctx, tx, actual, plan, "deadline_changed", ""); err != nil {
				return err
			}
		}
		if (old.Status == "risk_accepted") != (plan.Status == "risk_accepted") || !sameTime(old.RiskExpiresAt, plan.RiskExpiresAt) {
			return notifyPlan(ctx, tx, actual, plan, "risk_changed", "")
		}
		return nil
	})
	return plan, err
}

func sameTime(a, b *time.Time) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && a.Equal(*b))
}

func lockTriageAccount(ctx context.Context, tx pgx.Tx, user, target string) error {
	var id string
	err := tx.QueryRow(ctx, `SELECT u.id::text FROM heemalscan.users u WHERE u.id=$1 AND `+triageScope+` FOR SHARE OF u`, user, target).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.ErrNotFound
	}
	return err
}

func auditPlan(ctx context.Context, tx pgx.Tx, id, actor, correlation, action, status string) error {
	_, err := tx.Exec(ctx, `INSERT INTO heemalscan.audit_events(correlation_id,actor_id,action,object_type,object_id,outcome,redacted_details)
		VALUES(COALESCE(NULLIF($1,'')::uuid,gen_random_uuid()),NULLIF($2,'')::uuid,$3,'remediation_plan',$4,'success',jsonb_build_object('status',$5::text))`, correlation, actor, action, id, status)
	return err
}
