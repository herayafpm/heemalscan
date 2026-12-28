// Package targets manages directory proposals and mTLS approval.
package targets

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"unicode"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/config"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrInvalid = errors.New("invalid target")
var ErrConflict = errors.New("target conflict")
var ErrNotFound = errors.New("target not found")
var ErrForbidden = errors.New("target permission denied")

var keyPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{16,128}$`)

type Service struct {
	db       *pgxpool.Pool
	settings *config.Service
}

type CreateRequest struct {
	AgentID string `json:"agent_id"`
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Root    string `json:"root_path"`
}

func New(db *pgxpool.Pool, settings *config.Service) *Service {
	return &Service{db: db, settings: settings}
}

func (s *Service) RequireSchema(ctx context.Context) error {
	var version int
	return s.db.QueryRow(ctx, `SELECT version FROM heemalscan.schema_migrations
		WHERE version=6 AND name='0006_target_sandbox.sql'`).Scan(&version)
}

func activeAdmin(ctx context.Context, tx pgx.Tx, actor auth.Principal) error {
	if actor.Role != auth.Admin {
		return ErrForbidden
	}
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM heemalscan.users
		WHERE id=$1 AND role_code='admin' AND disabled_at IS NULL FOR SHARE`, actor.UserID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrForbidden
	}
	return err
}

func (s *Service) Create(ctx context.Context, actor auth.Principal, request CreateRequest, key, correlation string) (auth.Target, error) {
	request.Name = strings.TrimSpace(request.Name)
	if !agentlink.IDPattern.MatchString(request.AgentID) || request.Name == "" || len(request.Name) > 128 ||
		strings.IndexFunc(request.Name, unicode.IsControl) >= 0 || !targetpath.Absolute(request.Root) ||
		(request.Kind != "directory" && request.Kind != "project") || !keyPattern.MatchString(key) {
		return auth.Target{}, ErrInvalid
	}
	body, err := json.Marshal(request)
	if err != nil {
		return auth.Target{}, err
	}
	fingerprint := sha256.Sum256(body)
	keyHash := sha256.Sum256([]byte(key))
	var target auth.Target
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := activeAdmin(ctx, tx, actor); err != nil {
			return err
		}
		var id string
		err := tx.QueryRow(ctx, `SELECT id::text FROM heemalscan.agents WHERE id=$1 AND revoked_at IS NULL FOR SHARE`, request.AgentID).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,7856441))`, actor.UserID+"|"+key); err != nil {
			return err
		}
		const operation = "target.create"
		if _, err := tx.Exec(ctx, `DELETE FROM heemalscan.idempotency_records WHERE actor_scope=$1 AND operation=$2
			AND key_hash=$3 AND expires_at<=clock_timestamp()`, actor.UserID, operation, keyHash[:]); err != nil {
			return err
		}
		var prior []byte
		err = tx.QueryRow(ctx, `SELECT request_hash,response_body FROM heemalscan.idempotency_records
			WHERE actor_scope=$1 AND operation=$2 AND key_hash=$3`, actor.UserID, operation, keyHash[:]).Scan(&prior, &target)
		if err == nil {
			if !bytes.Equal(prior, fingerprint[:]) {
				return ErrConflict
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		err = tx.QueryRow(ctx, `INSERT INTO heemalscan.targets(agent_id,name,kind,root_path)
			VALUES($1,$2,$3,$4) RETURNING id::text,name,kind,status,version`,
			request.AgentID, request.Name, request.Kind, request.Root).Scan(&target.ID, &target.Name, &target.Kind, &target.Status, &target.Version)
		var postgres *pgconn.PgError
		if errors.As(err, &postgres) && postgres.Code == "23505" {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		result, err := json.Marshal(target)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.idempotency_records(actor_scope,operation,key_hash,request_hash,response_status,response_body,expires_at)
		    VALUES($1,$2,$3,$4,201,$5,clock_timestamp()+interval '24 hours')`,
			actor.UserID, operation, keyHash[:], fingerprint[:], result)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events(correlation_id,actor_id,action,object_type,object_id,outcome)
			VALUES($1,$2,'target.created','target',$3,'success')`, correlation, actor.UserID, target.ID)
		return err
	})
	return target, err
}

func (s *Service) Assigned(ctx context.Context, agent, id string) (agentlink.ScopedTarget, error) {
	if !agentlink.IDPattern.MatchString(id) {
		return agentlink.ScopedTarget{}, ErrInvalid
	}
	var result agentlink.ScopedTarget
	err := s.db.QueryRow(ctx, `SELECT t.id::text,t.name,t.kind,t.status,t.root_path,t.version
		FROM heemalscan.targets t JOIN heemalscan.agents a ON a.id=t.agent_id
		WHERE t.id=$1 AND a.id=$2 AND a.revoked_at IS NULL`, id, agent).
		Scan(&result.ID, &result.Name, &result.Kind, &result.Status, &result.RootPath, &result.Version)
	if errors.Is(err, pgx.ErrNoRows) {
		return agentlink.ScopedTarget{}, ErrNotFound
	}
	if err != nil {
		return agentlink.ScopedTarget{}, err
	}
	limits, err := s.settings.WorkerLimits(ctx, agent, id)
	if errors.Is(err, config.ErrNotFound) {
		return agentlink.ScopedTarget{}, ErrNotFound
	}
	if err != nil {
		return agentlink.ScopedTarget{}, err
	}
	result.Limits = limits
	return result, nil
}

func (s *Service) Validate(ctx context.Context, agent, id string, v agentlink.TargetValidation, correlation string) error {
	if !agentlink.IDPattern.MatchString(id) || v.Version < 1 || !validReason(v) {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var version int
		var status, reason string
		err := tx.QueryRow(ctx, `SELECT t.version,t.status,COALESCE(t.validation_reason,'')
			FROM heemalscan.targets t JOIN heemalscan.agents a ON a.id=t.agent_id
			WHERE t.id=$1 AND a.id=$2 AND a.revoked_at IS NULL FOR SHARE OF a FOR UPDATE OF t`, id, agent).Scan(&version, &status, &reason)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if version != v.Version || status == "disabled" || (status == "active" && !v.Accepted) {
			return ErrConflict
		}
		if status == "active" || (!v.Accepted && reason == v.Reason) {
			return nil
		}
		result := "rejected"
		if v.Accepted {
			status, result = "active", "accepted"
		}
		if _, err := tx.Exec(ctx, `UPDATE heemalscan.targets SET status=$2,validation_reason=NULLIF($3,''),validated_at=clock_timestamp()
			WHERE id=$1`, id, status, v.Reason); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events(correlation_id,agent_id,action,object_type,object_id,outcome,redacted_details)
			VALUES($1,$2,'target.validation','target',$3,$4,jsonb_build_object('reason',$5::text,'version',$6::integer))`,
			correlation, agent, id, result, v.Reason, version)
		return err
	})
}

func validReason(v agentlink.TargetValidation) bool {
	if v.Accepted {
		return v.Reason == ""
	}
	switch v.Reason {
	case "path_unavailable", "access_denied", "sandbox_unavailable", "disk_limit", "worker_limit":
		return true
	default:
		return false
	}
}

func (s *Service) Disable(ctx context.Context, actor auth.Principal, id, correlation string) error {
	if !agentlink.IDPattern.MatchString(id) {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := activeAdmin(ctx, tx, actor); err != nil {
			return err
		}
		var current string
		err := tx.QueryRow(ctx, `SELECT status FROM heemalscan.targets WHERE id=$1 AND agent_id IS NOT NULL FOR UPDATE`, id).Scan(&current)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if current == "disabled" {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE heemalscan.targets SET status='disabled',version=version+1 WHERE id=$1`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE heemalscan.jobs SET cancel_requested_at=COALESCE(cancel_requested_at,clock_timestamp())
			WHERE target_id=$1 AND status IN ('queued','running')`, id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events(correlation_id,actor_id,action,object_type,object_id,outcome)
			VALUES($1,$2,'target.disabled','target',$3,'success')`, correlation, actor.UserID, id)
		return err
	})
}
