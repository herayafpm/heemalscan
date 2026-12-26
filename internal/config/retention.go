package config

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
)

// StorageRetention groups the effective global retention periods in days.
type StorageRetention struct {
	ScanDetailDays     int
	OperationalLogDays int
	AuditDays          int
}

// StorageRetention reads the effective global retention settings.
func (s *Service) StorageRetention(ctx context.Context) (StorageRetention, error) {
	var retention StorageRetention
	err := pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		current, err := s.loadLayer(ctx, tx, Global, "")
		if err != nil {
			return err
		}
		values := s.revision(Resource{Scope: Global}, ancestry{global: current}).Effective
		var decoded StorageRetention
		if json.Unmarshal(values["storage.scan_detail_retention_days"], &decoded.ScanDetailDays) != nil ||
			json.Unmarshal(values["storage.operational_log_retention_days"], &decoded.OperationalLogDays) != nil ||
			json.Unmarshal(values["storage.audit_retention_days"], &decoded.AuditDays) != nil ||
			decoded.ScanDetailDays < 1 || decoded.ScanDetailDays > 3650 ||
			decoded.OperationalLogDays < 1 || decoded.OperationalLogDays > 3650 ||
			decoded.AuditDays < 1 || decoded.AuditDays > 3650 {
			return ErrInvalid
		}
		retention = decoded
		return nil
	})
	return retention, err
}
