package gitrepos

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"github.com/jackc/pgx/v5"
)

const (
	maxBlobCacheBatch = 100
	maxBlobCacheKey   = 512
)

func validBlobCacheKey(key string) bool {
	if key == "" || len(key) > maxBlobCacheKey {
		return false
	}
	return strings.IndexFunc(key, func(r rune) bool {
		return r <= 0x20 || r == 0x7f
	}) < 0
}

func validSHA256(value string) bool {
	return len(value) == 64 && strings.Trim(value, "0123456789abcdef") == ""
}

func validCachedFinding(item ScanFinding) bool {
	if item.Path != "" && (!targetpath.Relative(item.Path) || len(item.Path) > 4096) {
		return false
	}
	if item.BlobSHA256 != "" && !validSHA256(item.BlobSHA256) {
		return false
	}
	if item.CommitSHA != "" && !scanCommit(item.CommitSHA) {
		return false
	}
	if len(item.RuleID) < 1 || len(item.RuleID) > 128 || len(item.RuleVersion) > 64 ||
		len(item.Category) < 1 || len(item.Category) > 64 || item.Line < 0 {
		return false
	}
	switch item.Severity {
	case "info", "low", "medium", "high", "critical":
	default:
		return false
	}
	switch item.Confidence {
	case "low", "medium", "high":
	default:
		return false
	}
	return strings.IndexFunc(item.RuleID+item.Category+item.RuleVersion, func(r rune) bool {
		return r < 0x20 || r == 0x7f
	}) < 0
}

func (s *Service) activeAgent(ctx context.Context, agentID string) error {
	if !agentlink.IDPattern.MatchString(agentID) {
		return ErrInvalid
	}
	var active bool
	if err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.agents
		WHERE id=$1 AND revoked_at IS NULL)`, agentID).Scan(&active); err != nil {
		return err
	}
	if !active {
		return ErrNotFound
	}
	return nil
}

// LookupGitBlobCache returns shared history blob scan results keyed by the
// rules/signatures/content cache key computed by the agent.
func (s *Service) LookupGitBlobCache(ctx context.Context, agentID string, keys []string) ([]agentlink.GitBlobCacheEntry, error) {
	out := []agentlink.GitBlobCacheEntry{}
	if len(keys) == 0 {
		return out, nil
	}
	if len(keys) > maxBlobCacheBatch {
		return out, ErrInvalid
	}
	unique := make([]string, 0, len(keys))
	seen := map[string]bool{}
	for _, key := range keys {
		if !validBlobCacheKey(key) {
			return out, ErrInvalid
		}
		if !seen[key] {
			seen[key] = true
			unique = append(unique, key)
		}
	}
	if err := s.activeAgent(ctx, agentID); err != nil {
		return out, err
	}
	rows, err := s.db.Query(ctx, `SELECT cache_key,sha256,findings FROM heemalscan.git_blob_cache
		WHERE cache_key = ANY($1)`, unique)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var item agentlink.GitBlobCacheEntry
		var raw []byte
		if err := rows.Scan(&item.Key, &item.SHA256, &raw); err != nil {
			return out, err
		}
		if err := json.Unmarshal(raw, &item.Findings); err != nil {
			return out, err
		}
		if item.Findings == nil {
			item.Findings = []agentlink.GitScanFinding{}
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// StoreGitBlobCache upserts validated blob scan results from an active agent.
func (s *Service) StoreGitBlobCache(ctx context.Context, agentID string, items []agentlink.GitBlobCacheEntry) error {
	if len(items) == 0 || len(items) > maxBlobCacheBatch {
		return ErrInvalid
	}
	encoded := make([][]byte, len(items))
	for index, item := range items {
		if !validBlobCacheKey(item.Key) || !validSHA256(item.SHA256) || len(item.Findings) > 5000 {
			return ErrInvalid
		}
		for _, finding := range item.Findings {
			if !validCachedFinding(ScanFinding{
				CommitSHA: finding.CommitSHA, Path: finding.Path, BlobSHA256: finding.BlobSHA256,
				RuleID: finding.RuleID, RuleVersion: finding.RuleVersion, Category: finding.Category,
				Severity: finding.Severity, Confidence: finding.Confidence, Line: finding.Line,
			}) {
				return ErrInvalid
			}
		}
		findings := item.Findings
		if findings == nil {
			findings = []agentlink.GitScanFinding{}
		}
		raw, err := json.Marshal(findings)
		if err != nil {
			return err
		}
		encoded[index] = raw
	}
	if err := s.activeAgent(ctx, agentID); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		for index, item := range items {
			if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.git_blob_cache (cache_key,sha256,findings)
				VALUES($1,$2,$3::jsonb)
				ON CONFLICT (cache_key) DO UPDATE SET sha256=EXCLUDED.sha256,
					findings=EXCLUDED.findings,updated_at=clock_timestamp()`,
				item.Key, item.SHA256, string(encoded[index])); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Service) pruneGitBlobCache(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `DELETE FROM heemalscan.git_blob_cache
		WHERE updated_at < clock_timestamp() - interval '30 days'`)
	if errors.Is(err, context.Canceled) {
		return err
	}
	return err
}
