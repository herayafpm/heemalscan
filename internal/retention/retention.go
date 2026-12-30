// Package retention prunes stored records according to the global retention policy.
package retention

import (
	"context"
	"errors"

	"github.com/herayafpm/heemalscan/internal/config"
	"github.com/jackc/pgx/v5/pgconn"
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

// Prune removes records older than the configured retention periods. Clean scan
// details age out while observations carrying findings stay as evidence; outbound
// notification delivery history only drops terminal entries so pending retries survive.
func (s *Service) Prune(ctx context.Context) error {
	if s == nil || s.db == nil || s.settings == nil {
		return errors.New("layanan retensi tidak tersedia")
	}
	policy, err := s.settings.StorageRetention(ctx)
	if err != nil {
		return err
	}
	if policy.AuditDays < 1 || policy.AuditDays > 3650 || policy.ScanDetailDays < 1 || policy.ScanDetailDays > 3650 ||
		policy.OperationalLogDays < 1 || policy.OperationalLogDays > 3650 {
		return config.ErrInvalid
	}
	statements := []struct {
		query string
		days  int
	}{
		{`DELETE FROM heemalscan.audit_events
			WHERE created_at < clock_timestamp() - make_interval(days => $1::integer)`, policy.AuditDays},
		{`DELETE FROM heemalscan.agent_scan_observations
			WHERE observed_at < clock_timestamp() - make_interval(days => $1::integer)
			AND jsonb_array_length(findings) = 0`, policy.ScanDetailDays},
		{`DELETE FROM heemalscan.notification_deliveries
			WHERE created_at < clock_timestamp() - make_interval(days => $1::integer)
			AND status IN ('sent','failed')`, policy.OperationalLogDays},
		{`DELETE FROM heemalscan.git_repository_scans s USING heemalscan.git_repositories r
			WHERE s.repository_id=r.id
			AND s.finished_at < clock_timestamp() - make_interval(days => COALESCE(NULLIF(r.scan_retention_days,0),$1::integer))
			AND s.status IN ('completed','partial','failed','canceled')`, policy.ScanDetailDays},
		{`DELETE FROM heemalscan.git_webhook_deliveries
			WHERE received_at < clock_timestamp() - make_interval(days => $1::integer)`, policy.ScanDetailDays},
	}
	for _, statement := range statements {
		if _, err := s.db.Exec(ctx, statement.query, statement.days); err != nil {
			return err
		}
	}
	return nil
}
