package config

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
)

// BackupSettings is the effective global backup configuration used by the
// privileged backup helper.
type BackupSettings struct {
	Destination   string
	Enabled       bool
	IntervalHours int
	Keep          int
}

func (s *Service) BackupSettings(ctx context.Context) (BackupSettings, error) {
	var settings BackupSettings
	err := pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		current, err := s.loadLayer(ctx, tx, Global, "")
		if err != nil {
			return err
		}
		values := s.revision(Resource{Scope: Global}, ancestry{global: current}).Effective
		if !bytes.Equal(bytes.TrimSpace(values["backup.destination"]), []byte("null")) {
			if json.Unmarshal(values["backup.destination"], &settings.Destination) != nil || settings.Destination == "" {
				return ErrInvalid
			}
		}
		if json.Unmarshal(values["backup.enabled"], &settings.Enabled) != nil ||
			json.Unmarshal(values["backup.interval_hours_after_setup"], &settings.IntervalHours) != nil ||
			json.Unmarshal(values["backup.retain_successful_snapshots"], &settings.Keep) != nil ||
			settings.IntervalHours < 1 || settings.IntervalHours > 720 || settings.Keep < 1 || settings.Keep > 365 {
			return ErrInvalid
		}
		return nil
	})
	return settings, err
}
