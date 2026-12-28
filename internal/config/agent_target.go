package config

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/jackc/pgx/v5"
)

// WorkerLimits is an internal projection of the effective settings for one assigned agent.
func (s *Service) WorkerLimits(ctx context.Context, agent, target string) (agentlink.WorkerLimits, error) {
	var limits agentlink.WorkerLimits
	err := pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		layers, err := s.loadAncestry(ctx, tx, Resource{Scope: Target, ID: target})
		if err != nil {
			return err
		}
		if layers.agentID != agent {
			return ErrNotFound
		}
		settings := s.revision(Resource{Scope: Target, ID: target}, layers).Effective
		fields := map[string]*int{
			"scan.worker_cpu_percent_of_one_core":   &limits.CPUPercent,
			"scan.worker_memory_total_mib":          &limits.MemoryMiB,
			"scan.per_file_timeout_seconds":         &limits.TimeoutSeconds,
			"storage.minimum_disk_headroom_gib":     &limits.DiskGiB,
			"storage.minimum_disk_headroom_percent": &limits.DiskPercent,
			"scan.max_content_file_mib":             &limits.FileMiB,
			"scan.archive_total_expanded_mib":       &limits.ExpandedMiB,
			"scan.archive_max_entries":              &limits.Entries,
			"scan.file_stability_seconds":           &limits.StabilitySeconds,
			"scan.reconciliation_interval_hours":    &limits.ReconcileHours,
			"quarantine.quota_gib_per_agent":        &limits.QuarantineGiB,
		}
		for field, out := range fields {
			if err := json.Unmarshal(settings[field], out); err != nil || *out <= 0 {
				return errors.New("batas worker tidak tersedia")
			}
		}
		if err := json.Unmarshal(settings["scan.archive_max_depth"], &limits.Depth); err != nil || limits.Depth < 0 {
			return errors.New("batas kedalaman arsip tidak tersedia")
		}
		if err := json.Unmarshal(settings["scan.exclude_paths"], &limits.ExcludePaths); err != nil {
			return errors.New("pengecualian target tidak tersedia")
		}
		if limits.ExcludePaths == nil {
			limits.ExcludePaths = []string{}
		}
		if err := json.Unmarshal(settings["quarantine.auto_enabled"], &limits.AutoQuarantine); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT md5(COALESCE(string_agg(id::text,',' ORDER BY id),''))
			FROM heemalscan.whitelist_entries WHERE target_id=$1 AND revoked_at IS NULL
			AND (expires_at IS NULL OR expires_at>clock_timestamp())`, target).Scan(&limits.WhitelistRevision)
	})
	return limits, err
}
