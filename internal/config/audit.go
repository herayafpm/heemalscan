package config

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
)

type Change struct {
	Field          string          `json:"field"`
	Before         json.RawMessage `json:"before,omitempty"`
	After          json.RawMessage `json:"after,omitempty"`
	BeforeOverride bool            `json:"before_override"`
	AfterOverride  bool            `json:"after_override"`
	Redacted       bool            `json:"redacted"`
}

type configurationChange struct {
	Scope            Scope    `json:"scope"`
	PreviousRevision int      `json:"previous_revision"`
	Revision         int      `json:"revision"`
	Changes          []Change `json:"changes"`
}

func (s *Schema) diff(previous, current Revision) []Change {
	var changes []Change
	for _, field := range s.Fields {
		before, had := previous.Overrides[field.Name]
		after, has := current.Overrides[field.Name]
		if had == has && bytes.Equal(before, after) {
			continue
		}
		change := Change{Field: field.Name, BeforeOverride: had, AfterOverride: has, Redacted: field.private}
		if !field.private {
			change.Before, change.After = previous.Effective[field.Name], current.Effective[field.Name]
		}
		changes = append(changes, change)
	}
	return changes
}

func recordChange(ctx context.Context, tx pgx.Tx, actor string, resource Resource, correlation string, details configurationChange) error {
	body, err := json.Marshal(details)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events
		(correlation_id, actor_id, action, object_type, object_id, outcome, redacted_details, created_at)
		VALUES ($1,$2,'configuration.changed','configuration',NULLIF($3,'')::uuid,'success',$4,clock_timestamp())`,
		correlation, actor, resource.ID, body)
	return err
}

type Event struct {
	ID            string              `json:"id"`
	CorrelationID string              `json:"correlation_id"`
	ActorID       string              `json:"actor_id"`
	ObjectID      string              `json:"object_id,omitempty"`
	Action        string              `json:"action"`
	Outcome       string              `json:"outcome"`
	CreatedAt     time.Time           `json:"created_at"`
	Details       configurationChange `json:"details"`
}

type AuditPage struct {
	Items      []Event `json:"items"`
	NextCursor string  `json:"next_cursor,omitempty"`
}

func (s *Service) Audit(ctx context.Context, actor auth.Principal, cursor string, limit int) (AuditPage, error) {
	if limit < 1 || limit > 100 {
		return AuditPage{}, ErrInvalid
	}
	var before any
	var beforeID any
	if cursor != "" {
		if len(cursor) > 140 {
			return AuditPage{}, ErrInvalid
		}
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
		if err != nil || len(decoded) > 100 {
			return AuditPage{}, ErrInvalid
		}
		stamp, id, ok := strings.Cut(string(decoded), "|")
		when, err := time.Parse(time.RFC3339Nano, stamp)
		if !ok || err != nil || !uuidPattern.MatchString(id) {
			return AuditPage{}, ErrInvalid
		}
		before, beforeID = when, id
	}
	var result AuditPage
	err := pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := requireAdmin(ctx, tx, actor, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id::text, correlation_id::text, actor_id::text, COALESCE(object_id::text,''),
			action, outcome, created_at, redacted_details FROM heemalscan.audit_events
			WHERE action='configuration.changed'
			AND ($1::timestamptz IS NULL OR (created_at,id) < ($1,$2::uuid))
			ORDER BY created_at DESC, id DESC LIMIT $3`, before, beforeID, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		result.Items = make([]Event, 0, limit)
		for rows.Next() {
			var item Event
			if err := rows.Scan(&item.ID, &item.CorrelationID, &item.ActorID, &item.ObjectID, &item.Action, &item.Outcome, &item.CreatedAt, &item.Details); err != nil {
				return err
			}
			if len(result.Items) == limit {
				last := result.Items[len(result.Items)-1]
				result.NextCursor = base64.RawURLEncoding.EncodeToString([]byte(last.CreatedAt.UTC().Format(time.RFC3339Nano) + "|" + last.ID))
				break
			}
			result.Items = append(result.Items, item)
		}
		return rows.Err()
	})
	return result, err
}
