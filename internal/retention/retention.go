// Package retention prunes stored records according to the global retention policy.
package retention

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
	"heemalscan.local/heemalscan/internal/config"
)

type Execer interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

type Settings interface {
	StorageRetention(context.Context) (config.StorageRetention, error)
}

// Service runs retention cleanup with the configured global periods.
type Service struct {
	db       Execer
	settings Settings
}

func New(db Execer, settings Settings) *Service {
	return &Service{db: db, settings: settings}
}

// Prune deletes audit events older than storage.audit_retention_days.
func (s *Service) Prune(ctx context.Context) error {
	if s == nil || s.db == nil || s.settings == nil {
		return errors.New("layanan retensi tidak tersedia")
	}
	policy, err := s.settings.StorageRetention(ctx)
	if err != nil {
		return err
	}
	if policy.AuditDays < 1 || policy.AuditDays > 3650 {
		return config.ErrInvalid
	}
	_, err = s.db.Exec(ctx, `DELETE FROM heemalscan.audit_events
		WHERE created_at < clock_timestamp() - make_interval(days => $1::integer)`, policy.AuditDays)
	return err
}
