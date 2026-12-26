package config

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// RetryPolicy returns the effective retry settings for an agent and its jobs.
func (s *Service) RetryPolicy(ctx context.Context, agent string) (initial, maximum time.Duration, maxAttempts int, err error) {
	if !uuidPattern.MatchString(agent) {
		return 0, 0, 0, ErrInvalid
	}
	err = pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		layers, err := s.loadAncestry(ctx, tx, Resource{Scope: Agent, ID: agent})
		if err != nil {
			return err
		}
		effective := s.revision(Resource{Scope: Agent, ID: agent}, layers).Effective
		var initialSeconds, maxSeconds, attempts int
		if json.Unmarshal(effective["agent.retry_initial_seconds"], &initialSeconds) != nil ||
			json.Unmarshal(effective["agent.retry_max_seconds"], &maxSeconds) != nil ||
			json.Unmarshal(effective["agent.retry_max_attempts"], &attempts) != nil ||
			initialSeconds < 1 || initialSeconds > 3600 || maxSeconds < 1 || maxSeconds > 86400 ||
			initialSeconds > maxSeconds || attempts < 1 || attempts > 20 {
			return ErrInvalid
		}
		initial = time.Duration(initialSeconds) * time.Second
		maximum = time.Duration(maxSeconds) * time.Second
		maxAttempts = attempts
		return nil
	})
	return initial, maximum, maxAttempts, err
}
