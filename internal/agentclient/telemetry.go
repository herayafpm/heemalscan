package agentclient

import (
	"context"

	"github.com/herayafpm/heemalscan/internal/agentlink"
)

// HealthSampler retains the previous CPU counters between consecutive heartbeats.
type HealthSampler struct {
	total, idle uint64
}

func (s *HealthSampler) Sample(ctx context.Context, store *Store, spool *Spool) *agentlink.AgentMetrics {
	metrics := s.sampleHost(store.root.Name())
	var backlog int64
	if err := spool.db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM outbox)+(SELECT count(*) FROM file_observations WHERE reported=0)+
		(SELECT count(*) FROM quarantine_actions WHERE status='contained' AND registered=0)+
		(SELECT count(*) FROM inventory_reports)`).Scan(&backlog); err == nil {
		metrics.LocalBacklog = &backlog
	}
	return &metrics
}
