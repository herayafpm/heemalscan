package config

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

func (s *Service) AdvisoryTiming(ctx context.Context) (interval, staleAfter time.Duration, err error) {
	err = pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		current, err := s.loadLayer(ctx, tx, Global, "")
		if err != nil {
			return err
		}
		values := s.revision(Resource{Scope: Global}, ancestry{global: current}).Effective
		var hours, stale int
		if json.Unmarshal(values["updates.advisory_check_interval_hours"], &hours) != nil ||
			json.Unmarshal(values["updates.advisory_stale_after_hours"], &stale) != nil || hours < 1 || stale < 1 {
			return ErrInvalid
		}
		interval, staleAfter = time.Duration(hours)*time.Hour, time.Duration(stale)*time.Hour
		return nil
	})
	return
}
