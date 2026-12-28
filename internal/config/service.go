package config

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const writeLock = int64(1766159302)

var uuidPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

type Service struct {
	db     *pgxpool.Pool
	schema *Schema
}

type Resource struct {
	Scope Scope
	ID    string
}

type Revision struct {
	Scope       Scope  `json:"scope"`
	ID          string `json:"id,omitempty"`
	Revision    int    `json:"revision"`
	Version     string `json:"version"`
	Overrides   Values `json:"overrides"`
	Inherited   Values `json:"inherited"`
	Effective   Values `json:"effective"`
	BackupState string `json:"backup_state"`
}

type layer struct {
	revision int
	values   Values
}

type ancestry struct {
	global, agent, target   layer
	agentID, installationID string
}

func New(db *pgxpool.Pool) (*Service, error) {
	schema, err := NewSchema()
	if err != nil {
		return nil, err
	}
	return &Service{db: db, schema: schema}, nil
}

func (s *Service) RequireSchema(ctx context.Context) error {
	var version int
	return s.db.QueryRow(ctx, "SELECT version FROM heemalscan.schema_migrations WHERE version=3 AND name='0003_configuration.sql'").Scan(&version)
}

func (s *Service) Schema() *Schema { return s.schema }

func validateResource(r Resource) error {
	if r.Scope == Global && r.ID == "" {
		return nil
	}
	if (r.Scope == Agent || r.Scope == Target) && uuidPattern.MatchString(r.ID) {
		return nil
	}
	return ErrInvalid
}

func requireAdmin(ctx context.Context, tx pgx.Tx, actor auth.Principal, lock bool) error {
	if actor.Role != auth.Admin {
		return ErrForbidden
	}
	var id string
	query := "SELECT id::text FROM heemalscan.users WHERE id=$1 AND role_code='admin' AND disabled_at IS NULL"
	if lock {
		query += " FOR SHARE"
	}
	err := tx.QueryRow(ctx, query, actor.UserID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrForbidden
	}
	return err
}

func (s *Service) Get(ctx context.Context, actor auth.Principal, resource Resource) (Revision, error) {
	if err := validateResource(resource); err != nil {
		return Revision{}, err
	}
	var result Revision
	err := pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := requireAdmin(ctx, tx, actor, false); err != nil {
			return err
		}
		layers, err := s.loadAncestry(ctx, tx, resource)
		if err == nil {
			result = s.revision(resource, layers)
		}
		return err
	})
	return result, err
}

func (s *Service) Save(ctx context.Context, actor auth.Principal, resource Resource, expected, correlation string, values Values) (Revision, error) {
	if actor.Role != auth.Admin {
		return Revision{}, ErrForbidden
	}
	if err := validateResource(resource); err != nil || !validVersion(expected) {
		return Revision{}, ErrInvalid
	}
	normalized, err := s.schema.normalize(resource.Scope, values)
	if err != nil {
		return Revision{}, err
	}
	var result Revision
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", writeLock); err != nil {
			return err
		}
		if err := requireAdmin(ctx, tx, actor, true); err != nil {
			return err
		}
		layers, err := s.loadAncestry(ctx, tx, resource)
		if err != nil {
			return err
		}
		current := s.revision(resource, layers)
		if current.Version != expected {
			return ErrConflict
		}
		scope := layers.forScope(resource.Scope)
		scope.revision++
		scope.values = normalized
		updated := s.revision(resource, layers)
		changes := s.schema.diff(current, updated)
		if len(changes) == 0 {
			result = current
			return nil
		}
		if err := validateEffective(updated.Effective); err != nil {
			return err
		}
		if resource.Scope == Global {
			if err := s.validateAgentInheritance(ctx, tx, updated.Effective); err != nil {
				return err
			}
		}
		if bytes.Equal(bytes.TrimSpace(updated.Effective["backup.enabled"]), []byte("true")) {
			if bytes.Equal(bytes.TrimSpace(updated.Effective["backup.destination"]), []byte("null")) {
				return ErrBackup
			}
			var destination string
			if err := json.Unmarshal(updated.Effective["backup.destination"], &destination); err != nil || destination == "" {
				return ErrBackup
			}
			var verified bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.backup_verifications WHERE destination=$1)`, destination).Scan(&verified); err != nil {
				return err
			}
			if !verified {
				return ErrBackup
			}
		}
		var agentID, targetID string
		switch resource.Scope {
		case Agent:
			agentID = resource.ID
		case Target:
			targetID = resource.ID
		}
		settings, err := json.Marshal(normalized)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.configuration_revisions
			(installation_id, agent_id, target_id, revision, settings, created_by)
			VALUES (NULLIF($1,'')::uuid, NULLIF($2,'')::uuid, NULLIF($3,'')::uuid, $4, $5, $6)`,
			layers.installationID, agentID, targetID, updated.Revision, settings, actor.UserID); err != nil {
			return err
		}
		details := configurationChange{Scope: resource.Scope, PreviousRevision: current.Revision, Revision: updated.Revision, Changes: changes}
		if err := recordChange(ctx, tx, actor.UserID, resource, correlation, details); err != nil {
			return err
		}
		result = updated
		return nil
	})
	if err != nil {
		return Revision{}, err
	}
	return result, nil
}

func validVersion(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func (s *Service) loadAncestry(ctx context.Context, tx pgx.Tx, r Resource) (ancestry, error) {
	var tree ancestry
	var err error
	switch r.Scope {
	case Agent:
		tree.agentID = r.ID
		err = tx.QueryRow(ctx, "SELECT installation_id::text FROM heemalscan.agents WHERE id=$1", r.ID).Scan(&tree.installationID)
	case Target:
		err = tx.QueryRow(ctx, `SELECT COALESCE(a.id::text,''), COALESCE(a.installation_id::text,'')
			FROM heemalscan.targets t LEFT JOIN heemalscan.agents a ON a.id=t.agent_id WHERE t.id=$1`, r.ID).
			Scan(&tree.agentID, &tree.installationID)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ancestry{}, ErrNotFound
	}
	if err != nil {
		return ancestry{}, err
	}
	tree.global, err = s.loadLayer(ctx, tx, Global, "")
	if err != nil {
		return ancestry{}, err
	}
	if tree.agentID != "" {
		tree.agent, err = s.loadLayer(ctx, tx, Agent, tree.agentID)
		if err != nil {
			return ancestry{}, err
		}
	}
	if r.Scope == Target {
		tree.target, err = s.loadLayer(ctx, tx, Target, r.ID)
	}
	return tree, err
}

func (s *Service) loadLayer(ctx context.Context, tx pgx.Tx, scope Scope, id string) (layer, error) {
	var out layer
	const selectRevision = "SELECT revision, settings FROM heemalscan.configuration_revisions WHERE "
	const latest = " ORDER BY revision DESC LIMIT 1"
	var row pgx.Row
	switch scope {
	case Agent:
		row = tx.QueryRow(ctx, selectRevision+"agent_id=$1"+latest, id)
	case Target:
		row = tx.QueryRow(ctx, selectRevision+"target_id=$1"+latest, id)
	default:
		row = tx.QueryRow(ctx, selectRevision+"agent_id IS NULL AND target_id IS NULL"+latest)
	}
	err := row.Scan(&out.revision, &out.values)
	if errors.Is(err, pgx.ErrNoRows) {
		return layer{values: Values{}}, nil
	}
	if err != nil {
		return layer{}, err
	}
	out.values, err = s.schema.normalize(scope, out.values)
	if err != nil {
		return layer{}, errors.New("stored configuration failed validation")
	}
	return out, err
}

func (tree *ancestry) forScope(scope Scope) *layer {
	switch scope {
	case Agent:
		return &tree.agent
	case Target:
		return &tree.target
	default:
		return &tree.global
	}
}

func (s *Service) revision(r Resource, tree ancestry) Revision {
	layers := []Values{s.schema.builtIn}
	if r.Scope != Global {
		layers = append(layers, tree.global.values)
	}
	if r.Scope == Target {
		layers = append(layers, tree.agent.values)
	}
	inherited := merge(layers...)
	own := tree.forScope(r.Scope)
	effective := merge(inherited, own.values)
	digest := sha256.Sum256([]byte(fmt.Sprintf("v1/%x/%s/%s/%s/%d/%d/%d", s.schema.digest, r.Scope, r.ID, tree.agentID,
		tree.global.revision, tree.agent.revision, tree.target.revision)))
	backupState := "not_configured"
	if !bytes.Equal(effective["backup.destination"], []byte("null")) {
		backupState = "pending_verification"
	}
	return Revision{
		Scope: r.Scope, ID: r.ID, Revision: own.revision, Version: hex.EncodeToString(digest[:]),
		Overrides: merge(own.values), Inherited: inherited, Effective: effective, BackupState: backupState,
	}
}

// Target scopes cannot override the values involved in cross-field validation.
func (s *Service) validateAgentInheritance(ctx context.Context, tx pgx.Tx, global Values) error {
	rows, err := tx.Query(ctx, `SELECT DISTINCT ON (agent_id) settings
		FROM heemalscan.configuration_revisions
		WHERE agent_id IS NOT NULL ORDER BY agent_id, revision DESC`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var overrides Values
		if err := rows.Scan(&overrides); err != nil {
			return err
		}
		overrides, err := s.schema.normalize(Agent, overrides)
		if err != nil {
			return errors.New("stored agent configuration failed validation")
		}
		if err := validateEffective(merge(global, overrides)); err != nil {
			return err
		}
	}
	return rows.Err()
}
