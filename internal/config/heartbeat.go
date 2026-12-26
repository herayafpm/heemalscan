package config

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
)

// HeartbeatSeconds returns the effective heartbeat interval for one agent.
func (s *Service) HeartbeatSeconds(ctx context.Context, agent string) (int, error) {
	if !uuidPattern.MatchString(agent) {
		return 0, ErrInvalid
	}
	var seconds int
	err := pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		layers, err := s.loadAncestry(ctx, tx, Resource{Scope: Agent, ID: agent})
		if err != nil {
			return err
		}
		effective := s.revision(Resource{Scope: Agent, ID: agent}, layers).Effective
		if err := json.Unmarshal(effective["agent.heartbeat_seconds"], &seconds); err != nil || seconds < 5 || seconds > 1800 {
			return ErrInvalid
		}
		return nil
	})
	return seconds, err
}
