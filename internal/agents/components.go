package agents

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/inventory"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const inventoryPageSize = 50

func (s *Service) RequireInventorySchema(ctx context.Context) error {
	var version int
	return s.pool.QueryRow(ctx, `SELECT version FROM heemalscan.schema_migrations
		WHERE version=10 AND name='0010_component_inventory.sql'`).Scan(&version)
}

func validInventory(report agentlink.InventoryReport) bool {
	switch report.Coverage {
	case "complete":
		if len(report.Issues) != 0 {
			return false
		}
	case "partial", "failed":
		if len(report.Issues) == 0 || (report.Coverage == "failed" && len(report.Components) != 0) {
			return false
		}
	default:
		return false
	}
	if !agentlink.IDPattern.MatchString(report.ID) || report.TargetVersion <= 0 || report.TargetVersion > math.MaxInt32 || report.ObservedAt.Year() < 2000 ||
		report.ObservedAt.After(time.Now().Add(5*time.Minute)) ||
		len(report.Issues) > 32 || len(report.Components) > agentlink.MaxInventoryComponents {
		return false
	}
	seen := map[agentlink.Component]bool{}
	for _, item := range report.Components {
		if !inventory.ValidComponent(item) {
			return false
		}
		item.Kind = ""
		if seen[item] {
			return false
		}
		seen[item] = true
	}
	codes := map[string]bool{}
	for _, issue := range report.Issues {
		if !inventory.ValidIssue(issue) || codes[issue] {
			return false
		}
		codes[issue] = true
	}
	return true
}

func (s *Service) ReportInventory(ctx context.Context, agent Principal, target string, report agentlink.InventoryReport) error {
	if !agentlink.IDPattern.MatchString(target) || !validInventory(report) {
		return ErrInvalid
	}
	if report.Issues == nil {
		report.Issues = []string{}
	}
	if report.Components == nil {
		report.Components = []agentlink.Component{}
	}
	report.ObservedAt = report.ObservedAt.UTC().Truncate(time.Microsecond)
	payload, err := json.Marshal(report)
	if err != nil || len(payload) > agentlink.MaxInventoryBytes {
		return ErrInvalid
	}
	digest := sha256.Sum256(payload)
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var version int
		err := tx.QueryRow(ctx, `SELECT t.version FROM heemalscan.targets t JOIN heemalscan.agents a ON a.id=t.agent_id
			WHERE t.id=$1 AND a.id=$2 AND a.installation_id=$3 AND a.revoked_at IS NULL AND t.status='active'
				AND t.kind IN ('directory','project') FOR UPDATE OF t FOR SHARE OF a`, target, agent.ID, s.installation).Scan(&version)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if report.TargetVersion != version {
			return ErrConflict
		}
		var existingTarget string
		var prior []byte
		err = tx.QueryRow(ctx, "SELECT target_id::text,request_hash FROM heemalscan.component_snapshots WHERE id=$1", report.ID).
			Scan(&existingTarget, &prior)
		if err == nil {
			if existingTarget != target || !bytes.Equal(prior, digest[:]) {
				return ErrConflict
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var latest bool
		err = tx.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM heemalscan.component_snapshots
			WHERE target_id=$1 AND target_version=$2 AND observed_at >= $3)`, target, version, report.ObservedAt).Scan(&latest)
		if err != nil || !latest {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO heemalscan.component_snapshots(id,target_id,target_version,coverage,observed_at,issues,request_hash)
			VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(id) DO NOTHING`,
			report.ID, target, version, report.Coverage, report.ObservedAt, report.Issues, digest[:])
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		if len(report.Components) != 0 {
			var sid, tid pgtype.UUID
			if sid.Scan(report.ID) != nil || tid.Scan(target) != nil {
				return ErrInvalid
			}
			_, err = tx.CopyFrom(ctx, pgx.Identifier{"heemalscan", "components"},
				[]string{"snapshot_id", "target_id", "ecosystem", "package_name", "version", "evidence_source", "evidence_location", "dependency_kind"},
				pgx.CopyFromSlice(len(report.Components), func(i int) ([]any, error) {
					item := report.Components[i]
					return []any{sid, tid, item.Ecosystem, item.Name, item.Version, item.Source, item.Location, item.Kind}, nil
				}))
			if err != nil {
				return err
			}
		}
		return pruneInventory(ctx, tx, target)
	})
}

func pruneInventory(ctx context.Context, tx pgx.Tx, target string) error {
	rows, err := tx.Query(ctx, `SELECT id FROM heemalscan.component_snapshots s
		WHERE target_id=$1 AND s.id NOT IN (SELECT id FROM heemalscan.component_snapshots
			WHERE target_id=$1 ORDER BY observed_at DESC,id DESC LIMIT 8)
		AND NOT EXISTS (SELECT 1 FROM heemalscan.components c JOIN heemalscan.vulnerability_matches v
			ON v.component_id=c.id AND v.target_id=c.target_id WHERE c.snapshot_id=s.id)
		ORDER BY observed_at,id LIMIT 8`, target)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[pgtype.UUID])
	if err != nil || len(ids) == 0 {
		return err
	}
	_, err = tx.Exec(ctx, `DELETE FROM heemalscan.components WHERE snapshot_id=ANY($1::uuid[])`, ids)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `DELETE FROM heemalscan.component_snapshots WHERE id=ANY($1::uuid[])`, ids)
	return err
}

func (s *Service) Inventory(ctx context.Context, target, snapshot string, offset int) (*agentlink.InventoryPage, error) {
	if !agentlink.IDPattern.MatchString(target) || (snapshot != "" && !agentlink.IDPattern.MatchString(snapshot)) ||
		offset < 0 || offset >= agentlink.MaxInventoryComponents || (offset > 0 && snapshot == "") {
		return nil, ErrInvalid
	}
	var page *agentlink.InventoryPage
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var result agentlink.InventoryPage
		err := tx.QueryRow(ctx, `SELECT s.id::text,s.observed_at,s.received_at,s.coverage,s.issues,
			s.observed_at < statement_timestamp()-interval '48 hours' OR s.target_version IS DISTINCT FROM t.version
				OR t.status<>'active' OR a.revoked_at IS NOT NULL,
			(SELECT count(*) FROM heemalscan.components c WHERE c.snapshot_id=s.id)
			FROM heemalscan.component_snapshots s JOIN heemalscan.targets t ON t.id=s.target_id
			JOIN heemalscan.agents a ON a.id=t.agent_id
			WHERE t.id=$1 AND a.installation_id=$3 AND ($2='' OR s.id=NULLIF($2,'')::uuid)
			ORDER BY s.target_version DESC NULLS LAST,s.observed_at DESC,s.id DESC LIMIT 1`, target, snapshot, s.installation).
			Scan(&result.ID, &result.ObservedAt, &result.ReceivedAt, &result.Coverage, &result.Issues, &result.Stale, &result.ComponentCount)
		if errors.Is(err, pgx.ErrNoRows) {
			if snapshot != "" {
				return ErrNotFound
			}
			return nil
		}
		if err != nil {
			return err
		}
		result.Items = []agentlink.Component{}
		rows, err := tx.Query(ctx, `SELECT ecosystem,package_name,version,evidence_source,evidence_location,dependency_kind
			FROM heemalscan.components WHERE snapshot_id=$1 ORDER BY ecosystem,package_name,version,evidence_source,evidence_location,id
			OFFSET $2 LIMIT $3`, result.ID, offset, inventoryPageSize)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item agentlink.Component
			if err := rows.Scan(&item.Ecosystem, &item.Name, &item.Version, &item.Source, &item.Location, &item.Kind); err != nil {
				return err
			}
			result.Items = append(result.Items, item)
		}
		if next := offset + len(result.Items); next < result.ComponentCount {
			result.NextOffset = &next
		}
		page = &result
		return rows.Err()
	})
	return page, err
}
