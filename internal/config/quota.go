package config

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
)

// QuotaWarningPercentages returns the global warning and critical thresholds.
func (s *Service) QuotaWarningPercentages(ctx context.Context) (int, int, error) {
	var low, high int
	err := pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		current, err := s.loadLayer(ctx, tx, Global, "")
		if err != nil {
			return err
		}
		values := s.revision(Resource{Scope: Global}, ancestry{global: current}).Effective
		var thresholds []int
		if json.Unmarshal(values["storage.quota_warning_percentages"], &thresholds) != nil || len(thresholds) != 2 ||
			thresholds[0] < 1 || thresholds[1] > 99 || thresholds[0] >= thresholds[1] {
			return ErrInvalid
		}
		low, high = thresholds[0], thresholds[1]
		return nil
	})
	return low, high, err
}
