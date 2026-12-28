package agents

import (
	"context"
	"errors"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
)

type Entry struct {
	ID            string                  `json:"id"`
	Name          string                  `json:"name"`
	Version       string                  `json:"version"`
	Health        string                  `json:"health"`
	LastHeartbeat *time.Time              `json:"last_heartbeat_at,omitempty"`
	RevokedAt     *time.Time              `json:"revoked_at,omitempty"`
	Metrics       *agentlink.AgentMetrics `json:"metrics,omitempty"`
	QueuedScans   int64                   `json:"queued_scans"`
}

type Page struct {
	Items      []Entry `json:"items"`
	NextCursor string  `json:"next_cursor,omitempty"`
}

func (s *Service) List(ctx context.Context, actor auth.Principal, cursor string, limit int) (Page, error) {
	if actor.Role != auth.Admin {
		return Page{}, ErrForbidden
	}
	if limit < 1 || limit > 100 || (cursor != "" && !agentlink.IDPattern.MatchString(cursor)) {
		return Page{}, ErrInvalid
	}
	rows, err := s.pool.Query(ctx, `SELECT a.id::text,a.name,a.version,
		CASE WHEN a.revoked_at IS NULL AND a.last_heartbeat_at IS NOT NULL AND
			a.last_heartbeat_at<statement_timestamp()-make_interval(secs=>COALESCE(
			  (SELECT (settings->>'agent.stale_after_seconds')::integer FROM heemalscan.configuration_revisions
				WHERE agent_id=a.id ORDER BY revision DESC LIMIT 1),
			  (SELECT (settings->>'agent.stale_after_seconds')::integer FROM heemalscan.configuration_revisions
				WHERE agent_id IS NULL AND target_id IS NULL ORDER BY revision DESC LIMIT 1),300))
			THEN 'stale' ELSE COALESCE(a.heartbeat_health,'unknown') END,
		a.last_heartbeat_at,a.revoked_at,a.heartbeat_metrics,
		(SELECT count(*) FROM heemalscan.jobs j JOIN heemalscan.targets t ON t.id=j.target_id
			WHERE t.agent_id=a.id AND j.status='queued')
		FROM heemalscan.agents a WHERE a.installation_id=$1 AND (NULLIF($2,'') IS NULL OR a.id>NULLIF($2,'')::uuid)
		ORDER BY a.id LIMIT $3`, s.installation, cursor, limit+1)
	if err != nil {
		return Page{}, err
	}
	defer rows.Close()
	out := Page{Items: make([]Entry, 0, limit)}
	for rows.Next() {
		var item Entry
		if err := rows.Scan(&item.ID, &item.Name, &item.Version, &item.Health, &item.LastHeartbeat, &item.RevokedAt, &item.Metrics, &item.QueuedScans); err != nil {
			return Page{}, err
		}
		if len(out.Items) == limit {
			out.NextCursor = out.Items[len(out.Items)-1].ID
			break
		}
		out.Items = append(out.Items, item)
	}
	return out, rows.Err()
}

func (s *Service) Revoke(ctx context.Context, actor auth.Principal, id, correlation string) error {
	if actor.Role != auth.Admin {
		return ErrForbidden
	}
	if !agentlink.IDPattern.MatchString(id) {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := currentAdmin(ctx, tx, actor); err != nil {
			return err
		}
		var revoked *time.Time
		err := tx.QueryRow(ctx, `SELECT revoked_at FROM heemalscan.agents WHERE id=$1 AND installation_id=$2 FOR UPDATE`, id, s.installation).Scan(&revoked)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if revoked != nil {
			return nil
		}
		if _, err := tx.Exec(ctx, "UPDATE heemalscan.agents SET revoked_at=clock_timestamp() WHERE id=$1", id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE heemalscan.agent_certificates SET revoked_at=COALESCE(revoked_at,clock_timestamp())
			WHERE agent_id=$1`, id); err != nil {
			return err
		}
		return record(ctx, tx, correlation, "agent.revoked", actor.UserID, "", id)
	})
}

func (s *Service) Beat(ctx context.Context, agent Principal, beat agentlink.Heartbeat) (agentlink.HeartbeatAck, error) {
	if beat.Sequence == nil || *beat.Sequence < 0 || *beat.Sequence > 9007199254740991 ||
		!identifier.MatchString(beat.Version) || (beat.Health != "online" && beat.Health != "degraded") ||
		len(beat.Capabilities) > 64 || (beat.PolicyRevision != nil && *beat.PolicyRevision < 1) || !validMetrics(beat.Metrics) {
		return agentlink.HeartbeatAck{}, ErrInvalid
	}
	for _, value := range beat.Capabilities {
		if !identifier.MatchString(value) {
			return agentlink.HeartbeatAck{}, ErrInvalid
		}
	}
	capabilities := beat.Capabilities
	if capabilities == nil {
		capabilities = []string{}
	}
	var ack agentlink.HeartbeatAck
	err := s.pool.QueryRow(ctx, `UPDATE heemalscan.agents SET heartbeat_sequence=$2,version=$3,heartbeat_health=$4,
		capabilities=$5,last_heartbeat_at=clock_timestamp(),heartbeat_metrics=$7 WHERE id=$1 AND installation_id=$6 AND revoked_at IS NULL
		AND heartbeat_sequence<$2 RETURNING last_heartbeat_at`,
		agent.ID, *beat.Sequence, beat.Version, beat.Health, capabilities, s.installation, beat.Metrics).Scan(&ack.ServerTime)
	if errors.Is(err, pgx.ErrNoRows) {
		return agentlink.HeartbeatAck{}, ErrConflict
	}
	if err == nil {
		ack.Entitlement, err = s.license.AgentEntitlement(ctx, agent.ID)
	}
	if err == nil {
		ack.HeartbeatSeconds = s.heartbeatSeconds(ctx, agent.ID)
		ack.SpoolQuotaMiB = s.spoolQuotaMiB(ctx, agent.ID)
		ack.FullScanConcurrency, ack.FileWorkerConcurrency = s.scanConcurrency(ctx, agent.ID)
	}
	return ack, err
}

func (s *Service) scanConcurrency(ctx context.Context, agent string) (int, int) {
	if s.scanConcurrencyPolicy == nil {
		return 1, 1
	}
	full, files, err := s.scanConcurrencyPolicy(ctx, agent)
	if err != nil || full < 1 || full > 16 || files < 1 || files > 32 {
		return 1, 1
	}
	return full, files
}

func (s *Service) heartbeatSeconds(ctx context.Context, agent string) int {
	if s.heartbeatPolicy == nil {
		return defaultHeartbeatSeconds
	}
	seconds, err := s.heartbeatPolicy(ctx, agent)
	if err != nil || seconds < 5 || seconds > 1800 {
		return defaultHeartbeatSeconds
	}
	return seconds
}

func (s *Service) spoolQuotaMiB(ctx context.Context, agent string) int {
	if s.spoolQuotaPolicy == nil {
		return defaultSpoolQuotaMiB
	}
	mib, err := s.spoolQuotaPolicy(ctx, agent)
	if err != nil || mib < 16 || mib > 65536 {
		return defaultSpoolQuotaMiB
	}
	return mib
}

func validMetrics(metrics *agentlink.AgentMetrics) bool {
	if metrics == nil {
		return true
	}
	percent := func(v *int) bool { return v == nil || (*v >= 0 && *v <= 100) }
	count := func(v *int64) bool { return v == nil || (*v >= 0 && *v <= agentlink.SequenceMax) }
	return percent(metrics.CPUPercent) && percent(metrics.MemoryUsedPercent) && count(metrics.DiskFreeBytes) && count(metrics.LocalBacklog)
}

// Target resolves an object only within the authenticated agent's own scope.
func (s *Service) Target(ctx context.Context, agent Principal, id string) (agentlink.Target, error) {
	if !agentlink.IDPattern.MatchString(id) {
		return agentlink.Target{}, ErrInvalid
	}
	var target agentlink.Target
	err := s.pool.QueryRow(ctx, `SELECT t.id::text,t.name,t.kind,t.status FROM heemalscan.targets t
		JOIN heemalscan.agents a ON a.id=t.agent_id
		WHERE t.id=$1 AND a.id=$2 AND a.installation_id=$3 AND a.revoked_at IS NULL`, id, agent.ID, s.installation).
		Scan(&target.ID, &target.Name, &target.Kind, &target.Status)
	if errors.Is(err, pgx.ErrNoRows) {
		return agentlink.Target{}, ErrNotFound
	}
	return target, err
}
