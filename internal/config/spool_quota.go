package config

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
)

// SpoolQuotaMiB returns the effective offline spool quota for one agent.
func (s *Service) SpoolQuotaMiB(ctx context.Context, agent string) (int, error) {
	if !uuidPattern.MatchString(agent) {
		return 0, ErrInvalid
	}
	var mib int
	err := pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		layers, err := s.loadAncestry(ctx, tx, Resource{Scope: Agent, ID: agent})
		if err != nil {
			return err
		}
		effective := s.revision(Resource{Scope: Agent, ID: agent}, layers).Effective
		if err := json.Unmarshal(effective["agent.offline_spool_quota_mib"], &mib); err != nil || mib < 16 || mib > 65536 {
			return ErrInvalid
		}
		return nil
	})
	return mib, err
}
