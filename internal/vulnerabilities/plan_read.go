package vulnerabilities

import (
	"context"
	"errors"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
)

type PlanOwner struct {
	ID    string `json:"id"`
	Login string `json:"login"`
}

type PlanNotice struct {
	ID        string     `json:"id"`
	Kind      string     `json:"kind"`
	FindingID string     `json:"finding_id"`
	CreatedAt time.Time  `json:"created_at"`
	ReadAt    *time.Time `json:"read_at,omitempty"`
}

type PlanWorkspace struct {
	CanEdit  bool         `json:"can_edit"`
	Items    []Plan       `json:"items"`
	Next     string       `json:"next_cursor,omitempty"`
	Finding  *Group       `json:"finding,omitempty"`
	Selected *Plan        `json:"selected_plan,omitempty"`
	Owners   []PlanOwner  `json:"owners"`
	Notices  []PlanNotice `json:"notices"`
}

const planReadScope = `u.disabled_at IS NULL AND (u.role_code='admin' OR EXISTS(
	SELECT 1 FROM heemalscan.target_grants g WHERE g.user_id=u.id AND g.target_id=$2 AND g.capability='read'))`

func (s *Service) Plans(ctx context.Context, actor auth.Principal, target, finding, cursor string) (PlanWorkspace, error) {
	out := PlanWorkspace{Items: []Plan{}, Owners: []PlanOwner{}, Notices: []PlanNotice{}}
	for _, id := range []string{target, finding, cursor} {
		if id != "" && !agentlink.IDPattern.MatchString(id) {
			return out, ErrInvalid
		}
	}
	if target == "" {
		return out, ErrInvalid
	}
	var staleAfter time.Duration
	if finding != "" {
		var err error
		staleAfter, err = s.staleAfter(ctx)
		if err != nil {
			return out, err
		}
	}
	err := pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT `+triageScope+` FROM heemalscan.users u WHERE u.id=$1 AND `+planReadScope+`
		 AND EXISTS(SELECT 1 FROM heemalscan.targets t WHERE t.id=$2)`, actor.UserID, target).Scan(&out.CanEdit)
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.ErrNotFound
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+planColumns+`,COALESCE(g.applicability,'')
			FROM heemalscan.remediation_plans p JOIN heemalscan.findings f ON f.id=p.finding_id
			LEFT JOIN heemalscan.vulnerability_groups g ON g.finding_id=f.id
			WHERE f.target_id=$1 AND ($2='' OR p.id>NULLIF($2,'')::uuid) ORDER BY p.id LIMIT $3`, target, cursor, pageSize+1)
		if err != nil {
			return err
		}
		for rows.Next() {
			if len(out.Items) == pageSize {
				out.Next = out.Items[len(out.Items)-1].ID
				break
			}
			var item Plan
			if err := item.scan(rows, &item.Applicability); err != nil {
				rows.Close()
				return err
			}
			out.Items = append(out.Items, item)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if finding != "" {
			if err = selectedPlan(ctx, tx, target, finding, staleAfter, &out); err != nil {
				return err
			}
		}
		if finding != "" && out.CanEdit {
			rows, err = tx.Query(ctx, `SELECT u.id::text,u.login FROM heemalscan.users u
				WHERE `+triageScope+` ORDER BY u.id<>$1,u.login,u.id`, actor.UserID, target)
			if err != nil {
				return err
			}
			for rows.Next() {
				var item PlanOwner
				if err := rows.Scan(&item.ID, &item.Login); err != nil {
					rows.Close()
					return err
				}
				out.Owners = append(out.Owners, item)
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				return err
			}
		}
		rows, err = tx.Query(ctx, `SELECT n.id::text,n.kind,n.finding_id::text,n.created_at,n.read_at
			FROM heemalscan.notifications n JOIN heemalscan.findings f ON f.id=n.finding_id
			WHERE n.user_id=$1 AND f.target_id=$2 AND n.kind LIKE 'remediation.%'
			ORDER BY (n.read_at IS NULL) DESC,n.created_at DESC,n.id DESC LIMIT 30`, actor.UserID, target)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item PlanNotice
			if err := rows.Scan(&item.ID, &item.Kind, &item.FindingID, &item.CreatedAt, &item.ReadAt); err != nil {
				return err
			}
			out.Notices = append(out.Notices, item)
		}
		return rows.Err()
	})
	return out, err
}

func selectedPlan(ctx context.Context, tx pgx.Tx, target, finding string, staleAfter time.Duration, out *PlanWorkspace) error {
	var item Plan
	err := item.scan(tx.QueryRow(ctx, `SELECT `+planColumns+`,COALESCE(g.applicability,'')
		FROM heemalscan.remediation_plans p JOIN heemalscan.findings f ON f.id=p.finding_id
		LEFT JOIN heemalscan.vulnerability_groups g ON g.finding_id=f.id
		WHERE f.id=$1 AND f.target_id=$2`, finding, target), &item.Applicability)
	if err == nil {
		out.Selected = &item
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var stored Group
	err = tx.QueryRow(ctx, `SELECT result FROM heemalscan.vulnerability_groups WHERE finding_id=$1 AND target_id=$2`, finding, target).Scan(&stored)
	if errors.Is(err, pgx.ErrNoRows) {
		if out.Selected == nil {
			return auth.ErrNotFound
		}
		return nil
	}
	if err != nil {
		return err
	}
	out.Finding = &stored
	if stored.FixedVersion == "" {
		return nil
	}
	catalog, generation, err := catalogState(ctx, tx, staleAfter, false)
	if err != nil {
		return err
	}
	for _, source := range catalog {
		if source.Ecosystem == stored.Ecosystem && source.Status == "available" {
			var current bool
			err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1`+latestSnapshot+` JOIN heemalscan.vulnerability_checks v
				ON v.target_id=t.id AND v.snapshot_id=s.id WHERE t.id=$1 AND NOT v.limited AND NOT `+staleSnapshot+`
				AND v.generation=$2 AND s.coverage='complete')`, target, generation).Scan(&current)
			if err != nil || current {
				return err
			}
			break
		}
	}
	stored.FixedVersion = ""
	return nil
}
