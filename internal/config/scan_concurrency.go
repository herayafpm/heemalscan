package config

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
)

// ScanConcurrency returns the effective full-scan and file-worker concurrency limits for an agent.
func (s *Service) ScanConcurrency(ctx context.Context, agent string) (int, int, error) {
	if !uuidPattern.MatchString(agent) {
		return 0, 0, ErrInvalid
	}
	var full, files int
	err := pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		layers, err := s.loadAncestry(ctx, tx, Resource{Scope: Agent, ID: agent})
		if err != nil {
			return err
		}
		effective := s.revision(Resource{Scope: Agent, ID: agent}, layers).Effective
		if json.Unmarshal(effective["scan.full_scan_concurrency_per_agent"], &full) != nil ||
			json.Unmarshal(effective["scan.file_worker_concurrency_per_agent"], &files) != nil ||
			full < 1 || full > 16 || files < 1 || files > 32 {
			return ErrInvalid
		}
		return nil
	})
	return full, files, err
}
