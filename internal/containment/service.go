// Package containment authorizes and queues lifecycle operations for quarantined files.
package containment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalid   = errors.New("quarantine request invalid")
	ErrNotFound  = errors.New("quarantine resource not found")
	ErrForbidden = errors.New("quarantine access denied")
	ErrConflict  = errors.New("quarantine version conflict")
)

var digest = regexp.MustCompile(`^[a-f0-9]{64}$`)
var replayKey = regexp.MustCompile(`^[A-Za-z0-9._~-]{16,128}$`)
var reasonCode = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

type Service struct{ db *pgxpool.Pool }

func New(db *pgxpool.Pool) *Service { return &Service{db: db} }

func (s *Service) RequireSchema(ctx context.Context) error {
	var v int
	return s.db.QueryRow(ctx, `SELECT version FROM heemalscan.schema_migrations WHERE version=8 AND name='0008_quarantine_lifecycle.sql'`).Scan(&v)
}

type Item struct {
	ID         string    `json:"id"`
	TargetID   string    `json:"target_id"`
	TargetName string    `json:"target_name"`
	Path       string    `json:"relative_path"`
	SHA256     string    `json:"sha256"`
	Size       int64     `json:"size_bytes"`
	Status     string    `json:"status"`
	Version    int       `json:"version"`
	CreatedAt  time.Time `json:"created_at"`
	Latest     *Action   `json:"latest_action,omitempty"`
}

type Action struct {
	ID     string `json:"id"`
	Action string `json:"action"`
	Status string `json:"status"`
	Code   string `json:"result_reason,omitempty"`
}

type ActionInput struct {
	Action  string     `json:"action"`
	Reason  string     `json:"reason"`
	Version int        `json:"expected_item_version"`
	Expires *time.Time `json:"whitelist_expires_at,omitempty"`
}

func validReason(value string) bool {
	return len(value) <= 512 && strings.TrimSpace(value) != "" && utf8.ValidString(value) && strings.IndexFunc(value, unicode.IsControl) < 0
}

// permission is checked against current account and grants inside each mutating transaction.
func permission(ctx context.Context, tx pgx.Tx, user, target string, capability auth.Capability) error {
	var role string
	err := tx.QueryRow(ctx, `SELECT role_code FROM heemalscan.users WHERE id=$1 AND disabled_at IS NULL FOR SHARE`, user).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrForbidden
	}
	if err != nil {
		return err
	}
	if role == string(auth.Admin) {
		return nil
	}
	if role != string(auth.Operator) {
		return ErrForbidden
	}
	var allowed bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.target_grants WHERE user_id=$1 AND target_id=$2 AND capability=$3)`,
		user, target, capability).Scan(&allowed)
	if err != nil {
		return err
	}
	if !allowed {
		return ErrNotFound
	}
	return nil
}

func actionPermission(ctx context.Context, tx pgx.Tx, user, target, action string) error {
	capability := auth.Restore
	if action == "delete" {
		capability = auth.DeleteQuarantine
	}
	if err := permission(ctx, tx, user, target, capability); err != nil {
		return err
	}
	if action == "restore_with_whitelist" {
		return permission(ctx, tx, user, target, auth.Whitelist)
	}
	return nil
}

func (s *Service) Request(ctx context.Context, actor auth.Principal, item, key, correlation string, in ActionInput) (Action, error) {
	in.Reason = strings.TrimSpace(in.Reason)
	if !agentlink.IDPattern.MatchString(item) || !replayKey.MatchString(key) || !validReason(in.Reason) ||
		in.Version < 1 || (in.Action != "restore" && in.Action != "restore_with_whitelist" && in.Action != "delete") ||
		(in.Expires != nil && in.Action != "restore_with_whitelist") {
		return Action{}, ErrInvalid
	}
	keyHash := sha256.Sum256([]byte(key))
	payload, err := json.Marshal(in)
	if err != nil {
		return Action{}, err
	}
	fingerprint := sha256.Sum256(append([]byte(item), payload...))
	var result Action
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var target, status string
		var version int
		err := tx.QueryRow(ctx, `SELECT q.target_id::text,q.status,q.version FROM heemalscan.quarantine_items q
			JOIN heemalscan.targets t ON t.id=q.target_id
			WHERE q.id=$1 AND t.status='active' AND t.agent_id IS NOT NULL FOR UPDATE OF q`, item).Scan(&target, &status, &version)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := actionPermission(ctx, tx, actor.UserID, target, in.Action); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,8210433))`, actor.UserID+"|"+key); err != nil {
			return err
		}
		var prior []byte
		err = tx.QueryRow(ctx, `SELECT request_hash,response_body FROM heemalscan.idempotency_records
			WHERE actor_scope=$1 AND operation='quarantine.action' AND key_hash=$2`, actor.UserID, keyHash[:]).Scan(&prior, &result)
		if err == nil {
			if !bytes.Equal(prior, fingerprint[:]) {
				return ErrConflict
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if version != in.Version || (status != "quarantined" && !(status == "restored" && in.Action == "delete")) {
			return ErrConflict
		}
		var busy, validExpiry bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.quarantine_actions WHERE item_id=$1 AND status IN ('pending','running')),
			($2::timestamptz IS NULL OR $2>clock_timestamp())`, item, in.Expires).Scan(&busy, &validExpiry)
		if err != nil {
			return err
		}
		if busy {
			return ErrConflict
		}
		if !validExpiry {
			return ErrInvalid
		}
		err = tx.QueryRow(ctx, `INSERT INTO heemalscan.quarantine_actions(item_id,actor_id,action,reason,expected_item_version,whitelist_expires_at)
			VALUES($1,$2,$3,$4,$5,$6) RETURNING id::text,action,status`, item, actor.UserID, in.Action, in.Reason, in.Version, in.Expires).
			Scan(&result.ID, &result.Action, &result.Status)
		if err != nil {
			return err
		}
		response, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.idempotency_records(actor_scope,operation,key_hash,request_hash,response_status,response_body,expires_at)
			VALUES($1,'quarantine.action',$2,$3,202,$4,clock_timestamp()+interval '24 hours')`, actor.UserID, keyHash[:], fingerprint[:], response); err != nil {
			return err
		}
		return audit(ctx, tx, actor.UserID, "", "quarantine."+in.Action, "quarantine_item", item, "queued", correlation)
	})
	return result, err
}

func audit(ctx context.Context, tx pgx.Tx, actor, agent, action, objectType, id, outcome, correlation string) error {
	_, err := tx.Exec(ctx, `INSERT INTO heemalscan.audit_events(correlation_id,actor_id,agent_id,action,object_type,object_id,outcome,redacted_details)
		VALUES($1,NULLIF($2,'')::uuid,CASE WHEN $2='' THEN NULLIF($3,'')::uuid END,$4,$5,$6,$7,
		CASE WHEN $2<>'' AND $3<>'' THEN jsonb_build_object('executing_agent_id',$3::text) ELSE '{}'::jsonb END)`,
		correlation, actor, agent, action, objectType, id, outcome)
	return err
}

type Page[T any] struct {
	Items []T    `json:"items"`
	Next  string `json:"next_cursor,omitempty"`
}

const readScope = ` EXISTS(SELECT 1 FROM heemalscan.users ru WHERE ru.id=$1 AND ru.disabled_at IS NULL AND (ru.role_code='admin'
	OR EXISTS(SELECT 1 FROM heemalscan.target_grants rg WHERE rg.user_id=ru.id AND rg.target_id=t.id AND rg.capability='read')))`

func (s *Service) Items(ctx context.Context, actor auth.Principal, cursor string) (Page[Item], error) {
	page := Page[Item]{Items: []Item{}}
	if cursor != "" && !agentlink.IDPattern.MatchString(cursor) {
		return page, ErrInvalid
	}
	rows, err := s.db.Query(ctx, `SELECT q.id::text,q.target_id::text,t.name,q.original_relative_path,encode(q.sha256,'hex'),q.size_bytes,
		q.status,q.version,q.created_at,COALESCE(a.id::text,''),COALESCE(a.action,''),COALESCE(a.status,''),COALESCE(a.result_reason,'')
		FROM heemalscan.quarantine_items q JOIN heemalscan.targets t ON t.id=q.target_id
		LEFT JOIN LATERAL(SELECT id,action,status,result_reason FROM heemalscan.quarantine_actions
			WHERE item_id=q.id AND action IN ('restore','restore_with_whitelist','delete')
			ORDER BY created_at DESC,id DESC LIMIT 1) a ON true
		WHERE `+readScope+` AND ($2='' OR (q.created_at,q.id)<(
			SELECT pivot.created_at,pivot.id FROM heemalscan.quarantine_items pivot
			JOIN heemalscan.targets t ON t.id=pivot.target_id WHERE pivot.id=NULLIF($2,'')::uuid AND `+readScope+`
		)) ORDER BY q.created_at DESC,q.id DESC LIMIT 26`, actor.UserID, cursor)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		var item Item
		var action Action
		if err := rows.Scan(&item.ID, &item.TargetID, &item.TargetName, &item.Path, &item.SHA256, &item.Size, &item.Status, &item.Version, &item.CreatedAt,
			&action.ID, &action.Action, &action.Status, &action.Code); err != nil {
			return page, err
		}
		if len(page.Items) == 25 {
			page.Next = page.Items[24].ID
			break
		}
		if action.ID != "" {
			item.Latest = &action
		}
		page.Items = append(page.Items, item)
	}
	return page, rows.Err()
}
