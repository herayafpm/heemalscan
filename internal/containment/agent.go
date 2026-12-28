package containment

import (
	"context"
	"errors"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"github.com/jackc/pgx/v5"
)

func (s *Service) Report(ctx context.Context, agent, correlation string, in agentlink.QuarantineInventory) error {
	if !agentlink.IDPattern.MatchString(in.ObjectID) || !agentlink.IDPattern.MatchString(in.TargetID) ||
		!targetpath.Relative(in.Path) || !digest.MatchString(in.SHA256) || in.Size < 0 || in.Size > 2<<30 {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var target string
		err := tx.QueryRow(ctx, `SELECT t.id::text FROM heemalscan.targets t JOIN heemalscan.agents a ON a.id=t.agent_id
			WHERE t.id=$1 AND a.id=$2 AND a.revoked_at IS NULL FOR SHARE OF t,a`, in.TargetID, agent).Scan(&target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var id string
		err = tx.QueryRow(ctx, `INSERT INTO heemalscan.quarantine_items(target_id,object_id,original_relative_path,sha256,size_bytes,status)
			VALUES($1,$2,$3,decode($4,'hex'),$5,'quarantined') ON CONFLICT(object_id) DO NOTHING RETURNING id::text`,
			target, in.ObjectID, in.Path, in.SHA256, in.Size).Scan(&id)
		if err == nil {
			return audit(ctx, tx, "", agent, "quarantine.registered", "quarantine_item", id, "success", correlation)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var same bool
		err = tx.QueryRow(ctx, `SELECT target_id=$2 AND original_relative_path=$3 AND sha256=decode($4,'hex') AND size_bytes=$5
			FROM heemalscan.quarantine_items WHERE object_id=$1`, in.ObjectID, target, in.Path, in.SHA256, in.Size).Scan(&same)
		if err != nil {
			return err
		}
		if !same {
			return ErrConflict
		}
		return nil
	})
}

func (s *Service) Claim(ctx context.Context, agent, correlation string) (*agentlink.QuarantineCommand, error) {
	var cmd agentlink.QuarantineCommand
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var status, itemStatus string
		var validExpiry bool
		err := tx.QueryRow(ctx, `SELECT a.id::text,q.object_id::text,q.target_id::text,a.action,a.actor_id::text,encode(q.sha256,'hex'),a.reason,
			a.status,q.status,(a.whitelist_expires_at IS NULL OR a.whitelist_expires_at>clock_timestamp())
			FROM heemalscan.quarantine_actions a JOIN heemalscan.quarantine_items q ON q.id=a.item_id
			JOIN heemalscan.targets t ON t.id=q.target_id JOIN heemalscan.agents ag ON ag.id=t.agent_id
			WHERE ag.id=$1 AND ag.revoked_at IS NULL AND t.status='active' AND a.action IN ('restore','restore_with_whitelist','delete')
			  AND (a.status='pending' OR (a.status='running' AND a.lease_expires_at<=clock_timestamp()))
			  AND a.expected_item_version=q.version
			ORDER BY a.created_at,a.id LIMIT 1 FOR UPDATE OF a,q SKIP LOCKED`, agent).
			Scan(&cmd.ID, &cmd.ObjectID, &cmd.TargetID, &cmd.Action, &cmd.ActorID, &cmd.SHA256, &cmd.Reason, &status, &itemStatus, &validExpiry)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		err = actionPermission(ctx, tx, cmd.ActorID, cmd.TargetID, cmd.Action)
		code := ""
		switch {
		case errors.Is(err, ErrForbidden), errors.Is(err, ErrNotFound):
			code = "authorization_changed"
		case err != nil:
			return err
		case !validExpiry && status == "pending":
			code = "whitelist_expired"
		case itemStatus != "quarantined" && !(itemStatus == "restored" && cmd.Action == "delete"):
			code = "item_state_changed"
		}
		if code != "" {
			id := cmd.ID
			cmd.ID = ""
			terminal := "failed"
			if status == "running" {
				terminal = "partial"
			}
			_, err = tx.Exec(ctx, `UPDATE heemalscan.quarantine_actions SET status=$2,result_reason=$3,completed_at=clock_timestamp()
				WHERE id=$1`, id, terminal, code)
			if err != nil {
				return err
			}
			if terminal == "partial" {
				_, err = tx.Exec(ctx, `UPDATE heemalscan.quarantine_items SET status='partial',version=version+1
					WHERE id=(SELECT item_id FROM heemalscan.quarantine_actions WHERE id=$1)`, id)
				if err != nil {
					return err
				}
			}
			return audit(ctx, tx, "", agent, "quarantine.command_rejected", "quarantine_action", id, code, correlation)
		}
		return tx.QueryRow(ctx, `UPDATE heemalscan.quarantine_actions SET status='running',lease_id=gen_random_uuid(),
			lease_expires_at=clock_timestamp()+interval '90 seconds' WHERE id=$1 RETURNING lease_id::text`, cmd.ID).Scan(&cmd.Lease)
	})
	if err != nil || cmd.ID == "" {
		return nil, err
	}
	return &cmd, nil
}

func (s *Service) Complete(ctx context.Context, agent, id, correlation string, in agentlink.QuarantineReceipt) error {
	if !agentlink.IDPattern.MatchString(id) || !agentlink.IDPattern.MatchString(in.Lease) ||
		((in.Status == "partial" || in.Status == "failed") && !reasonCode.MatchString(in.Reason)) ||
		((in.Status == "restored" || in.Status == "deleted") && in.Reason != "") {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var item, target, kind, actor, reason, status, code, h string
		var expiry *time.Time
		var matching, live bool
		err := tx.QueryRow(ctx, `SELECT q.id::text,q.target_id::text,a.action,a.actor_id::text,a.reason,a.status,COALESCE(a.result_reason,''),
			encode(q.sha256,'hex'),a.whitelist_expires_at,COALESCE(a.lease_id=$3,false),
			(a.lease_expires_at IS NOT NULL AND a.lease_expires_at>clock_timestamp())
			FROM heemalscan.quarantine_actions a JOIN heemalscan.quarantine_items q ON q.id=a.item_id
			JOIN heemalscan.targets t ON t.id=q.target_id WHERE a.id=$1 AND t.agent_id=$2 FOR UPDATE OF a,q`, id, agent, in.Lease).
			Scan(&item, &target, &kind, &actor, &reason, &status, &code, &h, &expiry, &matching, &live)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !matching {
			return ErrConflict
		}
		next := in.Status
		switch {
		case (kind == "delete" && in.Status == "deleted") || ((kind == "restore" || kind == "restore_with_whitelist") && in.Status == "restored"):
			next = "succeeded"
		case in.Status == "partial" || in.Status == "failed":
		default:
			return ErrInvalid
		}
		if status == next && code == in.Reason {
			return nil
		}
		if status != "running" || !live {
			return ErrConflict
		}
		if kind == "restore_with_whitelist" && in.Status == "restored" {
			entry, err := addWhitelist(ctx, tx, target, h, actor, reason, expiry, true)
			if err != nil {
				return err
			}
			if entry != "" {
				if err := audit(ctx, tx, actor, agent, "whitelist.created", "whitelist_entry", entry, "success", correlation); err != nil {
					return err
				}
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE heemalscan.quarantine_actions SET status=$2,result_reason=NULLIF($3,''),
			completed_at=clock_timestamp() WHERE id=$1`, id, next, in.Reason); err != nil {
			return err
		}
		if in.Status != "failed" {
			if _, err := tx.Exec(ctx, `UPDATE heemalscan.quarantine_items SET status=$2,version=version+1 WHERE id=$1`, item, in.Status); err != nil {
				return err
			}
		}
		return audit(ctx, tx, actor, agent, "quarantine."+kind, "quarantine_item", item, in.Status, correlation)
	})
}

func (s *Service) Allowed(ctx context.Context, agent, target, hash string) (agentlink.QuarantineAllowance, error) {
	var result agentlink.QuarantineAllowance
	if !agentlink.IDPattern.MatchString(target) || !digest.MatchString(hash) {
		return result, ErrInvalid
	}
	err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.whitelist_entries w WHERE w.target_id=t.id
			AND w.sha256=decode($3,'hex') AND w.revoked_at IS NULL AND (w.expires_at IS NULL OR w.expires_at>clock_timestamp()))
		OR EXISTS(SELECT 1 FROM heemalscan.quarantine_actions a JOIN heemalscan.quarantine_items q ON q.id=a.item_id
			WHERE q.target_id=t.id AND q.sha256=decode($3,'hex') AND a.action='restore_with_whitelist'
				AND a.status IN ('pending','running'))
		FROM heemalscan.targets t JOIN heemalscan.agents a ON a.id=t.agent_id
		WHERE t.id=$1 AND a.id=$2 AND t.status='active' AND a.revoked_at IS NULL`, target, agent, hash).Scan(&result.Allowed)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, ErrNotFound
	}
	return result, err
}
