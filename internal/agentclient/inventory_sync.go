package agentclient

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/herayafpm/heemalscan/internal/agentlink"
)

func (s *Spool) saveInventory(ctx context.Context, target string, report agentlink.InventoryReport) error {
	payload, err := json.Marshal(report)
	if err != nil || len(payload) > agentlink.MaxInventoryBytes {
		return errors.New("laporan inventaris melampaui kapasitas")
	}
	return s.transact(ctx, func(tx *sql.Tx) error {
		var pending int64
		if err := tx.QueryRowContext(ctx, "SELECT COALESCE(SUM(length(payload)),0) FROM inventory_reports WHERE target_id<>?", target).Scan(&pending); err != nil {
			return err
		}
		if pending+int64(len(payload)) > 48<<20 {
			return errors.New("antrean inventaris lokal penuh")
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO inventory_reports(target_id,id,observed_at,payload) VALUES(?,?,?,?)
			ON CONFLICT(target_id) DO UPDATE SET id=excluded.id,observed_at=excluded.observed_at,payload=excluded.payload`,
			target, report.ID, report.ObservedAt, payload)
		return err
	})
}

func (s *Spool) syncInventory(ctx context.Context, state State, client *http.Client) error {
	return s.syncInventoryTarget(ctx, state, client, "")
}

func (s *Spool) syncInventoryTarget(ctx context.Context, state State, client *http.Client, onlyTarget string) error {
	var target, id string
	var payload []byte
	err := s.db.QueryRowContext(ctx, `SELECT target_id,id,payload FROM inventory_reports
		WHERE (?='' OR target_id=?) ORDER BY observed_at,target_id LIMIT 1`, onlyTarget, onlyTarget).
		Scan(&target, &id, &payload)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	status, exchangeErr := exchange(ctx, state.Server, http.MethodPost, "/agent/v1/targets/"+target+"/inventory", client, json.RawMessage(payload), nil)
	if status != http.StatusNoContent && status != http.StatusConflict && status != http.StatusNotFound {
		if exchangeErr != nil {
			return exchangeErr
		}
		return errors.New("konfirmasi inventaris tidak valid")
	}
	_, err = s.db.ExecContext(ctx, "DELETE FROM inventory_reports WHERE target_id=? AND id=?", target, id)
	if onlyTarget != "" {
		return errors.Join(err, exchangeErr)
	}
	return err
}
