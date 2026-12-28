package containment

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
)

type WhitelistInput struct {
	TargetID string     `json:"target_id"`
	SHA256   string     `json:"sha256"`
	Reason   string     `json:"reason"`
	Expires  *time.Time `json:"expires_at,omitempty"`
}

type Whitelist struct {
	WhitelistInput
	ID        string     `json:"id"`
	ActorID   string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	Revoked   *time.Time `json:"revoked_at,omitempty"`
	Active    bool       `json:"active"`
}

const whitelistFields = `w.id::text,w.target_id::text,encode(w.sha256,'hex'),w.reason,w.expires_at,w.created_by::text,w.created_at,
	w.revoked_at,(w.revoked_at IS NULL AND (w.expires_at IS NULL OR w.expires_at>clock_timestamp()))`

type row interface{ Scan(...any) error }

func readWhitelist(r row) (Whitelist, error) {
	var entry Whitelist
	err := r.Scan(&entry.ID, &entry.TargetID, &entry.SHA256, &entry.Reason, &entry.Expires, &entry.ActorID, &entry.CreatedAt, &entry.Revoked, &entry.Active)
	return entry, err
}

func addWhitelist(ctx context.Context, tx pgx.Tx, target, hash, actor, reason string, expiry *time.Time, skipExpired bool) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `INSERT INTO heemalscan.whitelist_entries(target_id,sha256,created_by,reason,expires_at)
		SELECT $1,decode($2,'hex'),$3,$4,$5 WHERE ($5::timestamptz IS NULL OR $5>clock_timestamp())
		RETURNING id::text`, target, hash, actor, reason, expiry).Scan(&id)
	if skipExpired && errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrInvalid
	}
	return id, err
}

func (s *Service) AddWhitelist(ctx context.Context, actor auth.Principal, correlation string, in WhitelistInput) (Whitelist, error) {
	in.Reason = strings.TrimSpace(in.Reason)
	if !agentlink.IDPattern.MatchString(in.TargetID) || !digest.MatchString(in.SHA256) || !validReason(in.Reason) {
		return Whitelist{}, ErrInvalid
	}
	var entry Whitelist
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var target string
		err := tx.QueryRow(ctx, `SELECT id::text FROM heemalscan.targets WHERE id=$1 AND agent_id IS NOT NULL FOR SHARE`, in.TargetID).Scan(&target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := permission(ctx, tx, actor.UserID, in.TargetID, auth.Whitelist); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,6432109))`, in.TargetID+"|"+in.SHA256); err != nil {
			return err
		}
		entry, err = readWhitelist(tx.QueryRow(ctx, `SELECT `+whitelistFields+` FROM heemalscan.whitelist_entries w
			WHERE w.target_id=$1 AND w.sha256=decode($2,'hex') AND w.created_by=$3 AND w.reason=$4
			AND w.expires_at IS NOT DISTINCT FROM $5::timestamptz AND w.revoked_at IS NULL
			AND (w.expires_at IS NULL OR w.expires_at>clock_timestamp()) ORDER BY w.created_at DESC LIMIT 1`,
			in.TargetID, in.SHA256, actor.UserID, in.Reason, in.Expires))
		if err == nil {
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		id, err := addWhitelist(ctx, tx, in.TargetID, in.SHA256, actor.UserID, in.Reason, in.Expires, false)
		if err != nil {
			return err
		}
		entry, err = readWhitelist(tx.QueryRow(ctx, `SELECT `+whitelistFields+` FROM heemalscan.whitelist_entries w WHERE id=$1`, id))
		if err != nil {
			return err
		}
		return audit(ctx, tx, actor.UserID, "", "whitelist.created", "whitelist_entry", id, "success", correlation)
	})
	return entry, err
}

func (s *Service) Revoke(ctx context.Context, actor auth.Principal, id, correlation string) error {
	if !agentlink.IDPattern.MatchString(id) {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var target string
		var revoked bool
		err := tx.QueryRow(ctx, `SELECT target_id::text,revoked_at IS NOT NULL FROM heemalscan.whitelist_entries WHERE id=$1 FOR UPDATE`, id).
			Scan(&target, &revoked)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := permission(ctx, tx, actor.UserID, target, auth.Whitelist); err != nil {
			return err
		}
		if revoked {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE heemalscan.whitelist_entries SET revoked_at=clock_timestamp() WHERE id=$1`, id); err != nil {
			return err
		}
		return audit(ctx, tx, actor.UserID, "", "whitelist.revoked", "whitelist_entry", id, "success", correlation)
	})
}

func (s *Service) Whitelist(ctx context.Context, actor auth.Principal, cursor string) (Page[Whitelist], error) {
	page := Page[Whitelist]{Items: []Whitelist{}}
	if cursor != "" && !agentlink.IDPattern.MatchString(cursor) {
		return page, ErrInvalid
	}
	rows, err := s.db.Query(ctx, `SELECT `+whitelistFields+` FROM heemalscan.whitelist_entries w
		JOIN heemalscan.targets t ON t.id=w.target_id WHERE `+readScope+` AND ($2='' OR (w.created_at,w.id)<(
			SELECT pivot.created_at,pivot.id FROM heemalscan.whitelist_entries pivot
			JOIN heemalscan.targets t ON t.id=pivot.target_id WHERE pivot.id=NULLIF($2,'')::uuid AND `+readScope+`
		)) ORDER BY w.created_at DESC,w.id DESC LIMIT 26`, actor.UserID, cursor)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		entry, err := readWhitelist(rows)
		if err != nil {
			return page, err
		}
		if len(page.Items) == 25 {
			page.Next = page.Items[24].ID
			break
		}
		page.Items = append(page.Items, entry)
	}
	return page, rows.Err()
}
