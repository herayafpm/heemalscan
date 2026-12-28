package vulnerabilities

import (
	"context"
	"errors"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/jackc/pgx/v5"
)

const pageSize = 30

type Page struct {
	State             string     `json:"state"`
	Catalog           []Catalog  `json:"catalog"`
	SnapshotID        string     `json:"snapshot_id,omitempty"`
	SnapshotAt        *time.Time `json:"snapshot_at,omitempty"`
	InventoryCoverage string     `json:"inventory_coverage,omitempty"`
	InventoryStale    bool       `json:"inventory_stale"`
	CheckID           string     `json:"check_id,omitempty"`
	CheckedAt         *time.Time `json:"checked_at,omitempty"`
	Uncovered         int        `json:"uncovered_packages"`
	Limited           bool       `json:"limited"`
	Affected          int        `json:"affected"`
	Unknown           int        `json:"unknown"`
	Runtimes          []Runtime  `json:"runtimes"`
	Items             []Group    `json:"items"`
	NextOffset        *int       `json:"next_offset,omitempty"`
}

func (s *Service) Target(ctx context.Context, target, check string, offset int) (Page, error) {
	out := Page{State: "waiting_inventory", Items: []Group{}, Runtimes: []Runtime{}}
	if !agentlink.IDPattern.MatchString(target) || (check != "" && !agentlink.IDPattern.MatchString(check)) ||
		offset < 0 || offset >= maxEvidence || (offset > 0 && check == "") {
		return out, ErrInvalid
	}
	staleAfter, err := s.staleAfter(ctx)
	if err != nil {
		return out, err
	}
	err = pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		catalog, generation, err := catalogState(ctx, tx, staleAfter, false)
		if err != nil {
			return err
		}
		out.Catalog = catalog
		var snap snapshot
		err = tx.QueryRow(ctx, `SELECT s.id::text,t.id::text,s.coverage,s.observed_at,`+staleSnapshot+latestSnapshot+` WHERE t.id=$1`, target).
			Scan(&snap.id, &snap.target, &snap.coverage, &snap.observed, &snap.stale)
		if errors.Is(err, pgx.ErrNoRows) {
			if check != "" {
				return ErrConflict
			}
			return nil
		}
		if err != nil {
			return err
		}
		out.State = "pending"
		out.SnapshotID, out.SnapshotAt, out.InventoryCoverage, out.InventoryStale = snap.id, &snap.observed, snap.coverage, snap.stale
		var evaluatedID, evaluatedGeneration string
		var evaluatedStale bool
		err = tx.QueryRow(ctx, `SELECT v.id::text,v.snapshot_id::text,v.generation,v.stale,v.checked_at,v.uncovered,v.limited,v.runtimes,
			(SELECT count(*) FROM heemalscan.vulnerability_groups g WHERE g.target_id=v.target_id AND g.applicability='affected'),
			(SELECT count(*) FROM heemalscan.vulnerability_groups g WHERE g.target_id=v.target_id AND g.applicability='unknown')
			FROM heemalscan.vulnerability_checks v WHERE v.target_id=$1`, target).
			Scan(&out.CheckID, &evaluatedID, &evaluatedGeneration, &evaluatedStale, &out.CheckedAt, &out.Uncovered, &out.Limited, &out.Runtimes, &out.Affected, &out.Unknown)
		if check != "" && (errors.Is(err, pgx.ErrNoRows) || (err == nil && check != out.CheckID)) {
			return ErrConflict
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if evaluatedID == snap.id && evaluatedGeneration == generation && evaluatedStale == snap.stale {
			out.State = "current"
		}
		now := time.Now()
		for i := range out.Runtimes {
			out.Runtimes[i] = markRuntime(out.Runtimes[i], now)
		}
		rows, err := tx.Query(ctx, `SELECT g.result FROM heemalscan.vulnerability_groups g JOIN heemalscan.findings f ON f.id=g.finding_id
			WHERE g.target_id=$1 ORDER BY g.applicability,
				CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
				g.finding_id OFFSET $2 LIMIT $3`, target, offset, pageSize)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item Group
			if err := rows.Scan(&item); err != nil {
				return err
			}
			if out.State != "current" || out.InventoryStale || out.Limited || out.InventoryCoverage != "complete" {
				item.FixedVersion = ""
			}
			for _, source := range catalog {
				if source.Ecosystem == item.Ecosystem && source.Status != "available" {
					item.FixedVersion = ""
				}
			}
			out.Items = append(out.Items, item)
		}
		if next := offset + len(out.Items); next < out.Affected+out.Unknown {
			out.NextOffset = &next
		}
		return rows.Err()
	})
	return out, err
}
