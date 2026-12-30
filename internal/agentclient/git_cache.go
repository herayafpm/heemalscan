package agentclient

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
)

type cachedGitBlob struct {
	SHA256   string                     `json:"sha256"`
	Findings []agentlink.GitScanFinding `json:"findings"`
}

func validCachedGitBlob(entry cachedGitBlob) bool {
	if len(entry.SHA256) != 64 || strings.Trim(entry.SHA256, "0123456789abcdef") != "" {
		return false
	}
	if _, err := hex.DecodeString(entry.SHA256); err != nil {
		return false
	}
	for _, finding := range entry.Findings {
		if finding.RuleID == "" || len(finding.RuleID) > 128 || len(finding.RuleVersion) > 64 ||
			finding.Category == "" || len(finding.Category) > 64 || finding.Line < 0 {
			return false
		}
		switch finding.Severity {
		case "info", "low", "medium", "high", "critical":
		default:
			return false
		}
		switch finding.Confidence {
		case "low", "medium", "high":
		default:
			return false
		}
	}
	return true
}

func (s *Spool) cachedGitBlob(ctx context.Context, key string) (cachedGitBlob, bool) {
	if s == nil || s.db == nil {
		return cachedGitBlob{}, false
	}
	var sha string
	var raw []byte
	if err := s.db.QueryRowContext(ctx, `SELECT sha256,findings FROM git_blob_cache WHERE cache_key=?`, key).
		Scan(&sha, &raw); err != nil {
		return cachedGitBlob{}, false
	}
	entry := cachedGitBlob{SHA256: sha}
	if json.Unmarshal(raw, &entry.Findings) != nil || !validCachedGitBlob(entry) {
		return cachedGitBlob{}, false
	}
	return entry, true
}

func (s *Spool) storeGitBlob(ctx context.Context, key string, entry cachedGitBlob) {
	if s == nil || s.db == nil || !validCachedGitBlob(entry) {
		return
	}
	raw, err := json.Marshal(entry.Findings)
	if err != nil {
		return
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO git_blob_cache(cache_key,sha256,findings,updated_at)
		VALUES(?,?,?,?)
		ON CONFLICT(cache_key) DO UPDATE SET sha256=excluded.sha256,findings=excluded.findings,
			updated_at=excluded.updated_at`, key, entry.SHA256, raw, time.Now().Unix()); err != nil {
		return
	}
	_, _ = s.db.ExecContext(ctx, `DELETE FROM git_blob_cache WHERE cache_key NOT IN
		(SELECT cache_key FROM git_blob_cache ORDER BY updated_at DESC LIMIT 10000)`)
}
