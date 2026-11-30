package auth

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
)

type Role string
type Capability string

const (
	Admin    Role = "admin"
	Operator Role = "operator"
	Viewer   Role = "viewer"

	Read               Capability = "read"
	Scan               Capability = "scan"
	Triage             Capability = "triage"
	Restore            Capability = "restore"
	Whitelist          Capability = "whitelist"
	DeleteQuarantine   Capability = "delete_quarantine"
	DownloadQuarantine Capability = "download_quarantine"
)

var idPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func permits(role Role, capability Capability) bool {
	switch capability {
	case Read:
		return role == Admin || role == Operator || role == Viewer
	case Scan, Triage, Restore, Whitelist, DeleteQuarantine, DownloadQuarantine:
		return role == Admin || role == Operator
	default:
		return false
	}
}

// RequireTarget is the access check for a handler acting on a target resource.
// Mutations should check access again within the transaction that changes data.
func (s *Service) RequireTarget(ctx context.Context, actor Principal, targetID string, capability Capability) error {
	if !idPattern.MatchString(targetID) {
		return ErrInvalid
	}
	if !permits(actor.Role, capability) {
		return ErrForbidden
	}
	var exists bool
	err := s.db.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM heemalscan.targets t WHERE t.id=$1 AND
		($2 OR EXISTS (SELECT 1 FROM heemalscan.target_grants g
		 WHERE g.target_id=t.id AND g.user_id=$3 AND g.capability=$4))
	)`, targetID, actor.Role == Admin, actor.UserID, capability).Scan(&exists)
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	return nil
}

type Target struct {
	ID               string     `json:"id"`
	Name             string     `json:"name"`
	Kind             string     `json:"kind"`
	Status           string     `json:"status"`
	Version          int        `json:"version"`
	AgentID          string     `json:"agent_id,omitempty"`
	RootPath         string     `json:"root_path,omitempty"`
	ValidationReason string     `json:"validation_reason,omitempty"`
	ValidatedAt      *time.Time `json:"validated_at,omitempty"`
}

type TargetPage struct {
	Items      []Target `json:"items"`
	NextCursor string   `json:"next_cursor,omitempty"`
}

func (s *Service) Target(ctx context.Context, actor Principal, id string) (Target, error) {
	if err := s.RequireTarget(ctx, actor, id, Read); err != nil {
		return Target{}, err
	}
	var target Target
	err := s.db.QueryRow(ctx, `SELECT t.id::text,t.name,t.kind,t.status,t.version,COALESCE(t.validation_reason,''),t.validated_at,
		CASE WHEN $2 THEN COALESCE(t.agent_id::text,'') ELSE '' END,
		CASE WHEN $2 THEN COALESCE(t.root_path,'') ELSE '' END
		FROM heemalscan.targets t WHERE t.id=$1 AND ($2 OR EXISTS (
			SELECT 1 FROM heemalscan.target_grants g
			WHERE g.target_id=t.id AND g.user_id=$3 AND g.capability='read'
		))`, id, actor.Role == Admin, actor.UserID).Scan(&target.ID, &target.Name, &target.Kind, &target.Status, &target.Version,
		&target.ValidationReason, &target.ValidatedAt, &target.AgentID, &target.RootPath)
	if errors.Is(err, pgx.ErrNoRows) {
		return Target{}, ErrNotFound
	}
	return target, err
}

func (s *Service) Targets(ctx context.Context, actor Principal, cursor string, limit int) (TargetPage, error) {
	if !permits(actor.Role, Read) {
		return TargetPage{}, ErrForbidden
	}
	if limit < 1 || limit > 100 || (cursor != "" && !idPattern.MatchString(cursor)) {
		return TargetPage{}, ErrInvalid
	}
	rows, err := s.db.Query(ctx, `SELECT t.id::text,t.name,t.kind,t.status,t.version,COALESCE(t.validation_reason,''),t.validated_at,
		CASE WHEN $2 THEN COALESCE(t.agent_id::text,'') ELSE '' END,
		CASE WHEN $2 THEN COALESCE(t.root_path,'') ELSE '' END
		FROM heemalscan.targets t
		WHERE (NULLIF($1,'') IS NULL OR t.id > NULLIF($1,'')::uuid)
		AND ($2 OR EXISTS (SELECT 1 FROM heemalscan.target_grants g
			WHERE g.target_id=t.id AND g.user_id=$3 AND g.capability='read'))
		ORDER BY t.id LIMIT $4`, cursor, actor.Role == Admin, actor.UserID, limit+1)
	if err != nil {
		return TargetPage{}, err
	}
	defer rows.Close()
	page := TargetPage{Items: make([]Target, 0, limit)}
	for rows.Next() {
		var target Target
		if err := rows.Scan(&target.ID, &target.Name, &target.Kind, &target.Status, &target.Version,
			&target.ValidationReason, &target.ValidatedAt, &target.AgentID, &target.RootPath); err != nil {
			return TargetPage{}, err
		}
		if len(page.Items) == limit {
			page.NextCursor = page.Items[len(page.Items)-1].ID
			break
		}
		page.Items = append(page.Items, target)
	}
	return page, rows.Err()
}

func (s *Service) SetGrants(ctx context.Context, actor Principal, userID, targetID string, capabilities []Capability) error {
	if actor.Role != Admin {
		return ErrForbidden
	}
	if !idPattern.MatchString(userID) || !idPattern.MatchString(targetID) || capabilities == nil || len(capabilities) > 7 {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var role Role
		err := tx.QueryRow(ctx, `SELECT role_code FROM heemalscan.users
			WHERE id=$1 AND disabled_at IS NULL FOR UPDATE`, userID).Scan(&role)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var authorized bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM heemalscan.users
			WHERE id=$1 AND disabled_at IS NULL AND role_code='admin')`, actor.UserID).Scan(&authorized); err != nil {
			return err
		}
		if !authorized || role == Admin {
			return ErrForbidden
		}
		seen := make(map[Capability]bool, len(capabilities))
		for _, capability := range capabilities {
			if !permits(role, capability) || seen[capability] {
				return ErrInvalid
			}
			seen[capability] = true
		}

		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM heemalscan.targets WHERE id=$1)`, targetID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		if _, err := tx.Exec(ctx, "DELETE FROM heemalscan.target_grants WHERE user_id=$1 AND target_id=$2", userID, targetID); err != nil {
			return err
		}
		for _, capability := range capabilities {
			if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.target_grants (user_id,target_id,capability)
				VALUES ($1,$2,$3)`, userID, targetID, capability); err != nil {
				return err
			}
		}
		return nil
	})
}
