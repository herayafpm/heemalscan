package agents

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"github.com/jackc/pgx/v5"
)

var observationReason = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
var findingRule = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
var findingVersion = regexp.MustCompile(`^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$`)

type ObservationEntry struct {
	agentlink.FileObservation
	ID         string     `json:"id"`
	TargetID   string     `json:"target_id"`
	TargetName string     `json:"target_name"`
	FindingsAt *time.Time `json:"findings_at,omitempty"`
}

type ObservationPage struct {
	Items      []ObservationEntry `json:"items"`
	NextCursor string             `json:"next_cursor,omitempty"`
}

func (s *Service) RequireOperationsSchema(ctx context.Context) error {
	var version int
	return s.pool.QueryRow(ctx, `SELECT version FROM heemalscan.schema_migrations WHERE version=9 AND name='0009_operations.sql'`).Scan(&version)
}

func validObservation(item agentlink.FileObservation) bool {
	if !targetpath.Relative(item.Path) || item.ObservedAt.IsZero() || item.ObservedAt.Year() < 2000 || item.ObservedAt.Year() > 9999 ||
		!slices.Contains([]string{"complete", "partial", "skipped", "failed", "missing"}, item.Coverage) ||
		(item.Reason != "" && !observationReason.MatchString(item.Reason)) || len(item.Findings) > 12 ||
		(item.Coverage == "missing" && len(item.Findings) != 0) {
		return false
	}
	for _, f := range item.Findings {
		if !findingRule.MatchString(f.RuleID) || !findingVersion.MatchString(f.RuleVersion) ||
			!slices.Contains([]string{"malware", "backdoor", "secret", "obfuscation", "diagnostic"}, f.Category) ||
			!slices.Contains([]string{"low", "medium", "high", "critical"}, f.Severity) ||
			!slices.Contains([]string{"low", "medium", "high"}, f.Confidence) || f.Line < 0 || f.Member < 0 {
			return false
		}
	}
	return true
}

func (s *Service) ReportObservations(ctx context.Context, agent Principal, target string, batch agentlink.ObservationBatch) error {
	if !agentlink.IDPattern.MatchString(target) || len(batch.Items) == 0 || len(batch.Items) > 16 {
		return ErrInvalid
	}
	for _, item := range batch.Items {
		if !validObservation(item) {
			return ErrInvalid
		}
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var id string
		err := tx.QueryRow(ctx, `SELECT t.id::text FROM heemalscan.targets t JOIN heemalscan.agents a ON a.id=t.agent_id
			WHERE t.id=$1 AND a.id=$2 AND a.installation_id=$3 AND a.revoked_at IS NULL AND t.status='active' FOR SHARE OF t,a`,
			target, agent.ID, s.installation).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		for _, item := range batch.Items {
			if err := reportObservation(ctx, tx, target, item); err != nil {
				return err
			}
		}
		return nil
	})
}

func reportObservation(ctx context.Context, tx pgx.Tx, target string, item agentlink.FileObservation) error {
	findings, err := json.Marshal(append([]agentlink.ScanFinding{}, item.Findings...))
	if err != nil {
		return err
	}
	var at *time.Time
	if len(item.Findings) != 0 {
		at = &item.ObservedAt
	}
	_, err = tx.Exec(ctx, `INSERT INTO heemalscan.agent_scan_observations AS old
		(target_id,relative_path,observed_at,coverage,reason,findings,findings_at)
		SELECT $1::uuid,$2::text,$3::timestamptz,$4::text,$5::text,$6::jsonb,$7::timestamptz
		WHERE $4 NOT IN ('complete','missing') OR $7 IS NOT NULL OR
			EXISTS(SELECT 1 FROM heemalscan.agent_scan_observations WHERE target_id=$1 AND relative_path=$2)
		ON CONFLICT(target_id,relative_path) DO UPDATE SET observed_at=excluded.observed_at,
		coverage=excluded.coverage,reason=excluded.reason,
		findings=CASE WHEN excluded.findings_at IS NOT NULL OR excluded.coverage IN ('complete','missing')
			THEN excluded.findings ELSE old.findings END,
		findings_at=CASE WHEN excluded.findings_at IS NOT NULL OR excluded.coverage IN ('complete','missing')
			THEN excluded.findings_at ELSE old.findings_at END
		WHERE excluded.observed_at>old.observed_at`, target, item.Path, item.ObservedAt, item.Coverage, item.Reason, findings, at)
	return err
}

func (s *Service) ListObservations(ctx context.Context, actor auth.Principal, cursor string) (ObservationPage, error) {
	out := ObservationPage{Items: []ObservationEntry{}}
	if cursor != "" && !agentlink.IDPattern.MatchString(cursor) {
		return out, ErrInvalid
	}
	const visible = ` EXISTS(SELECT 1 FROM heemalscan.users u WHERE u.id=$1 AND u.disabled_at IS NULL AND
		(u.role_code='admin' OR EXISTS(SELECT 1 FROM heemalscan.target_grants g
			WHERE g.user_id=u.id AND g.target_id=t.id AND g.capability='read')))`
	rows, err := s.pool.Query(ctx, `SELECT o.id::text,t.id::text,t.name,o.relative_path,o.observed_at,o.coverage,o.reason,o.findings,o.findings_at
		FROM heemalscan.agent_scan_observations o JOIN heemalscan.targets t ON t.id=o.target_id
		JOIN heemalscan.agents a ON a.id=t.agent_id WHERE a.installation_id=$3 AND `+visible+`
		AND (o.coverage NOT IN ('complete','missing') OR jsonb_array_length(o.findings)>0)
		AND ($2='' OR (o.observed_at,o.id)<(SELECT cursor.observed_at,cursor.id
			FROM heemalscan.agent_scan_observations cursor JOIN heemalscan.targets t ON t.id=cursor.target_id
			WHERE cursor.id=NULLIF($2,'')::uuid AND `+visible+`))
		ORDER BY o.observed_at DESC,o.id DESC LIMIT 26`, actor.UserID, cursor, s.installation)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		if len(out.Items) == 25 {
			out.NextCursor = out.Items[24].ID
			break
		}
		var entry ObservationEntry
		if err := rows.Scan(&entry.ID, &entry.TargetID, &entry.TargetName, &entry.Path, &entry.ObservedAt,
			&entry.Coverage, &entry.Reason, &entry.Findings, &entry.FindingsAt); err != nil {
			return out, err
		}
		out.Items = append(out.Items, entry)
	}
	return out, rows.Err()
}
