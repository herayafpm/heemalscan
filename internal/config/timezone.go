package config

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// DisplayTimezone returns the effective global timezone for dashboard rendering.
func (s *Service) DisplayTimezone(ctx context.Context) (string, error) {
	var timezone string
	err := pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		current, err := s.loadLayer(ctx, tx, Global, "")
		if err != nil {
			return err
		}
		values := s.revision(Resource{Scope: Global}, ancestry{global: current}).Effective
		if err := json.Unmarshal(values["ui.timezone"], &timezone); err != nil || timezone == "" {
			return ErrInvalid
		}
		if _, err := time.LoadLocation(timezone); err != nil {
			return ErrInvalid
		}
		return nil
	})
	return timezone, err
}
