package gitrepos

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
)

type ScanSummary struct {
	Queued        int `json:"queued"`
	Running       int `json:"running"`
	Completed     int `json:"completed"`
	Partial       int `json:"partial"`
	Failed        int `json:"failed"`
	Canceled      int `json:"canceled"`
	Findings      int `json:"findings"`
	FailedLast24h int `json:"failed_last_24h"`
}

type WebhookConfig struct {
	RepositoryID string `json:"repository_id"`
	Enabled      bool   `json:"enabled"`
	Path         string `json:"path,omitempty"`
	Secret       string `json:"secret,omitempty"`
}

type WebhookResult struct {
	Queued    bool   `json:"queued"`
	Duplicate bool   `json:"duplicate"`
	Ignored   bool   `json:"ignored"`
	Ref       string `json:"ref,omitempty"`
	ScanID    string `json:"scan_id,omitempty"`
}

func webhookSecretKind(repositoryID string) string { return "webhook:" + repositoryID }

func newWebhookSecret() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func (s *Service) ScanSummary(ctx context.Context, actor auth.Principal) (ScanSummary, error) {
	if err := requireAdmin(actor); err != nil {
		return ScanSummary{}, err
	}
	var summary ScanSummary
	err := s.db.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE status='queued'),
		count(*) FILTER (WHERE status='running'),
		count(*) FILTER (WHERE status='completed'),
		count(*) FILTER (WHERE status='partial'),
		count(*) FILTER (WHERE status='failed'),
		count(*) FILTER (WHERE status='canceled'),
		COALESCE(sum(findings_count),0),
		count(*) FILTER (WHERE status IN ('failed','partial') AND finished_at>clock_timestamp()-interval '24 hours')
		FROM heemalscan.git_repository_scans`).Scan(
		&summary.Queued, &summary.Running, &summary.Completed, &summary.Partial,
		&summary.Failed, &summary.Canceled, &summary.Findings, &summary.FailedLast24h)
	return summary, err
}

func (s *Service) EnableWebhook(ctx context.Context, actor auth.Principal, repositoryID, correlation string) (WebhookConfig, error) {
	if err := requireAdmin(actor); err != nil {
		return WebhookConfig{}, err
	}
	if !agentlink.IDPattern.MatchString(repositoryID) {
		return WebhookConfig{}, ErrInvalid
	}
	secret, err := newWebhookSecret()
	if err != nil {
		return WebhookConfig{}, err
	}
	ciphertext, err := s.seal(webhookSecretKind(repositoryID), secret)
	if err != nil {
		return WebhookConfig{}, err
	}
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := activeAdmin(ctx, tx, actor); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE heemalscan.git_repositories
			SET webhook_enabled=true,webhook_secret_ciphertext=$2,updated_at=clock_timestamp()
			WHERE id=$1 AND disabled_at IS NULL`, repositoryID, ciphertext)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.git_repositories WHERE id=$1)`, repositoryID).Scan(&exists); err != nil {
				return err
			}
			if exists {
				return ErrConflict
			}
			return ErrNotFound
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events(correlation_id,actor_id,action,object_type,object_id,outcome)
			VALUES($1,$2,'git.webhook.enabled','git_repository',$3,'success')`, correlation, actor.UserID, repositoryID)
		return err
	})
	if err != nil {
		return WebhookConfig{}, err
	}
	return WebhookConfig{
		RepositoryID: repositoryID, Enabled: true,
		Path: "/api/v1/git/webhooks/" + repositoryID, Secret: secret,
	}, nil
}

func (s *Service) DisableWebhook(ctx context.Context, actor auth.Principal, repositoryID, correlation string) error {
	if err := requireAdmin(actor); err != nil {
		return err
	}
	if !agentlink.IDPattern.MatchString(repositoryID) {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := activeAdmin(ctx, tx, actor); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE heemalscan.git_repositories
			SET webhook_enabled=false,webhook_secret_ciphertext=NULL,updated_at=clock_timestamp()
			WHERE id=$1 AND disabled_at IS NULL AND webhook_enabled`, repositoryID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.git_repositories WHERE id=$1 AND disabled_at IS NULL)`, repositoryID).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return ErrNotFound
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events(correlation_id,actor_id,action,object_type,object_id,outcome)
			VALUES($1,$2,'git.webhook.disabled','git_repository',$3,'success')`, correlation, actor.UserID, repositoryID)
		return err
	})
}

type webhookPayload struct {
	Ref         string `json:"ref"`
	After       string `json:"after"`
	Action      string `json:"action"`
	PullRequest *struct {
		Head struct {
			Ref string `json:"ref"`
			SHA string `json:"sha"`
		} `json:"head"`
	} `json:"pull_request"`
}

func webhookTargetRef(body []byte) (ref string, ignored bool, ok bool) {
	var payload webhookPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", false, false
	}
	raw := payload.Ref
	if payload.PullRequest != nil {
		action := strings.ToLower(payload.Action)
		if action != "" && action != "opened" && action != "synchronize" && action != "reopened" {
			return "", true, true
		}
		raw = payload.PullRequest.Head.Ref
	} else if strings.HasPrefix(raw, "refs/tags/") {
		return "", true, true
	} else {
		raw = strings.TrimPrefix(raw, "refs/heads/")
	}
	ref, valid := normalizeBranch(raw)
	if !valid || ref == "" {
		return "", false, false
	}
	return ref, false, true
}

func verifyWebhookSignature(secret, header string, body []byte) bool {
	if !strings.HasPrefix(header, "sha256=") {
		return false
	}
	provided, err := hex.DecodeString(strings.TrimPrefix(header, "sha256="))
	if err != nil || len(provided) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return subtle.ConstantTimeCompare(provided, mac.Sum(nil)) == 1
}

// HandleWebhook verifies a signed repository webhook and enqueues a current-tree
// scan for the pushed branch or PR head. Duplicate active scans for the same ref
// are coalesced.
func (s *Service) HandleWebhook(ctx context.Context, repositoryID, signature string, body []byte, correlation string) (WebhookResult, error) {
	if !agentlink.IDPattern.MatchString(repositoryID) || len(body) == 0 {
		return WebhookResult{}, ErrInvalid
	}
	var normalizedURL, agentID string
	var enabled bool
	var ciphertext []byte
	err := s.db.QueryRow(ctx, `SELECT normalized_url,agent_id::text,webhook_enabled,webhook_secret_ciphertext
		FROM heemalscan.git_repositories
		WHERE id=$1 AND disabled_at IS NULL`, repositoryID).Scan(&normalizedURL, &agentID, &enabled, &ciphertext)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (!enabled || len(ciphertext) == 0)) {
		return WebhookResult{}, ErrNotFound
	}
	if err != nil {
		return WebhookResult{}, err
	}
	secret, err := s.open(webhookSecretKind(repositoryID), ciphertext)
	if err != nil {
		return WebhookResult{}, ErrInvalid
	}
	if !verifyWebhookSignature(secret, signature, body) {
		return WebhookResult{}, ErrUnauthorized
	}
	ref, ignored, ok := webhookTargetRef(body)
	if ignored {
		return WebhookResult{Ignored: true, Duplicate: false, Queued: false}, nil
	}
	if !ok {
		return WebhookResult{}, ErrInvalid
	}
	parsedURL, err := ParseRepositoryURL(normalizedURL)
	if err != nil {
		return WebhookResult{}, ErrInvalid
	}
	result := WebhookResult{Ref: ref}
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var active bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.agents
			WHERE id=$1 AND revoked_at IS NULL)`, agentID).Scan(&active); err != nil {
			return err
		}
		if !active {
			return ErrNotFound
		}
		if parsedURL.RequiresAllowlist {
			var allowed bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.git_agent_allowed_hosts
				WHERE agent_id=$1 AND host=$2)`, agentID, parsedURL.Host).Scan(&allowed); err != nil {
				return err
			}
			if !allowed {
				return ErrHostNotAllowed
			}
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`,
			"git.webhook:"+repositoryID+"|"+ref); err != nil {
			return err
		}
		var existingID string
		err := tx.QueryRow(ctx, `SELECT id::text FROM heemalscan.git_repository_scans
			WHERE repository_id=$1 AND ref=$2 AND include_history=false AND status IN ('queued','running')
			ORDER BY created_at,id LIMIT 1`, repositoryID, ref).Scan(&existingID)
		if err == nil {
			result.Duplicate, result.ScanID = true, existingID
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO heemalscan.git_repository_scans
			(repository_id,requested_by,ref,include_history) VALUES($1,NULL,$2,false)
			RETURNING id::text`, repositoryID, ref).Scan(&result.ScanID); err != nil {
			return err
		}
		result.Queued = true
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events
			(correlation_id,action,object_type,object_id,outcome,redacted_details)
			VALUES($1,'git.scan.webhook_queued','git_repository',$2,'success',jsonb_build_object('ref',$3::text,'scan_id',$4::text))`,
			correlation, repositoryID, ref, result.ScanID)
		return err
	})
	if err != nil {
		return WebhookResult{}, err
	}
	return result, nil
}
