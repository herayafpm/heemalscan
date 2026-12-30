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
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
)

const (
	maxKnownHostsBytes = 65536
	webhookSkewSeconds = 300
)

type ScanSummary struct {
	Queued            int   `json:"queued"`
	Running           int   `json:"running"`
	Completed         int   `json:"completed"`
	Partial           int   `json:"partial"`
	Failed            int   `json:"failed"`
	Canceled          int   `json:"canceled"`
	Findings          int   `json:"findings"`
	FailedLast24h     int   `json:"failed_last_24h"`
	CacheEntries      int   `json:"cache_entries"`
	CacheBytes        int64 `json:"cache_bytes"`
	CacheStaleEntries int   `json:"cache_stale_entries"`
}

type KnownHosts struct {
	AgentID    string `json:"agent_id"`
	KnownHosts string `json:"known_hosts"`
}

type UpdateKnownHostsRequest struct {
	KnownHosts string `json:"known_hosts"`
}

type WebhookConfig struct {
	RepositoryID string `json:"repository_id"`
	Enabled      bool   `json:"enabled"`
	Path         string `json:"path,omitempty"`
	Secret       string `json:"secret,omitempty"`
}

type WebhookRequest struct {
	Signature          string
	GitHubSignature    string
	BitbucketSignature string
	GitLabToken        string
	DeliveryID         string
	Timestamp          string
	Event              string
	Body               []byte
}

type WebhookResult struct {
	Queued    bool   `json:"queued"`
	Duplicate bool   `json:"duplicate"`
	Ignored   bool   `json:"ignored"`
	Replay    bool   `json:"replay"`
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
		count(*) FILTER (WHERE status IN ('failed','partial') AND finished_at>clock_timestamp()-interval '24 hours'),
		(SELECT count(*) FROM heemalscan.git_blob_cache),
		COALESCE((SELECT sum(octet_length(findings::text)) FROM heemalscan.git_blob_cache),0),
		(SELECT count(*) FROM heemalscan.git_blob_cache WHERE updated_at < clock_timestamp()-interval '30 days')
		FROM heemalscan.git_repository_scans`).Scan(
		&summary.Queued, &summary.Running, &summary.Completed, &summary.Partial,
		&summary.Failed, &summary.Canceled, &summary.Findings, &summary.FailedLast24h,
		&summary.CacheEntries, &summary.CacheBytes, &summary.CacheStaleEntries)
	return summary, err
}

func validKnownHosts(raw string) bool {
	if len(raw) > maxKnownHostsBytes || !utf8.ValidString(raw) || strings.Count(raw, "\n") > 2000 {
		return false
	}
	for _, r := range raw {
		if r == 0 || r == 0x7f || (r < 0x20 && r != '\n' && r != '\r' && r != '\t') {
			return false
		}
	}
	return true
}

func (s *Service) GetKnownHosts(ctx context.Context, actor auth.Principal, agentID string) (KnownHosts, error) {
	if err := requireAdmin(actor); err != nil {
		return KnownHosts{}, err
	}
	if !agentlink.IDPattern.MatchString(agentID) {
		return KnownHosts{}, ErrInvalid
	}
	var exists string
	err := s.db.QueryRow(ctx, `SELECT id::text FROM heemalscan.agents WHERE id=$1 AND revoked_at IS NULL`, agentID).Scan(&exists)
	if errors.Is(err, pgx.ErrNoRows) {
		return KnownHosts{}, ErrNotFound
	}
	if err != nil {
		return KnownHosts{}, err
	}
	result := KnownHosts{AgentID: agentID}
	err = s.db.QueryRow(ctx, `SELECT known_hosts FROM heemalscan.git_agent_known_hosts WHERE agent_id=$1`, agentID).Scan(&result.KnownHosts)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, nil
	}
	return result, err
}

func (s *Service) SetKnownHosts(ctx context.Context, actor auth.Principal, agentID string, request UpdateKnownHostsRequest, correlation string) (KnownHosts, error) {
	if err := requireAdmin(actor); err != nil {
		return KnownHosts{}, err
	}
	if !agentlink.IDPattern.MatchString(agentID) || !validKnownHosts(request.KnownHosts) {
		return KnownHosts{}, ErrInvalid
	}
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := activeAdmin(ctx, tx, actor); err != nil {
			return err
		}
		var exists string
		err := tx.QueryRow(ctx, `SELECT id::text FROM heemalscan.agents
			WHERE id=$1 AND revoked_at IS NULL FOR SHARE`, agentID).Scan(&exists)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if request.KnownHosts == "" {
			_, err = tx.Exec(ctx, `DELETE FROM heemalscan.git_agent_known_hosts WHERE agent_id=$1`, agentID)
		} else {
			_, err = tx.Exec(ctx, `INSERT INTO heemalscan.git_agent_known_hosts(agent_id,known_hosts,updated_by)
				VALUES($1,$2,$3)
				ON CONFLICT (agent_id) DO UPDATE SET known_hosts=EXCLUDED.known_hosts,
					updated_by=EXCLUDED.updated_by,updated_at=clock_timestamp()`,
				agentID, request.KnownHosts, actor.UserID)
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events(correlation_id,actor_id,action,object_type,object_id,outcome)
			VALUES($1,$2,'git.known_hosts.updated','agent',$3,'success')`, correlation, actor.UserID, agentID)
		return err
	})
	if err != nil {
		return KnownHosts{}, err
	}
	return KnownHosts{AgentID: agentID, KnownHosts: request.KnownHosts}, nil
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

type webhookChange struct {
	New *struct {
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"new"`
}

type webhookPayload struct {
	Ref         string `json:"ref"`
	After       string `json:"after"`
	Action      string `json:"action"`
	Number      int    `json:"number"`
	ObjectKind  string `json:"object_kind"`
	PullRequest *struct {
		Number int `json:"number"`
		Head   struct {
			Ref string `json:"ref"`
			SHA string `json:"sha"`
		} `json:"head"`
		Base struct {
			Ref string `json:"ref"`
			SHA string `json:"sha"`
		} `json:"base"`
		Source struct {
			Branch struct {
				Name string `json:"name"`
			} `json:"branch"`
		} `json:"source"`
	} `json:"pull_request"`
	PullRequestAlt *struct {
		ID     int `json:"id"`
		Source struct {
			Branch struct {
				Name string `json:"name"`
			} `json:"branch"`
			Commit struct {
				Hash string `json:"hash"`
			} `json:"commit"`
		} `json:"source"`
		Destination struct {
			Branch struct {
				Name string `json:"name"`
			} `json:"branch"`
		} `json:"destination"`
	} `json:"pullrequest"`
	ObjectAttributes *struct {
		SourceBranch string `json:"source_branch"`
		TargetBranch string `json:"target_branch"`
		Action       string `json:"action"`
		IID          int    `json:"iid"`
		LastCommit   struct {
			ID string `json:"id"`
		} `json:"last_commit"`
		DiffRefs struct {
			BaseSHA string `json:"base_sha"`
			HeadSHA string `json:"head_sha"`
		} `json:"diff_refs"`
	} `json:"object_attributes"`
	Push *struct {
		Changes []webhookChange `json:"changes"`
	} `json:"push"`
	Changes []webhookChange `json:"changes"`
}

func bitbucketPushRef(changes []webhookChange) (string, bool) {
	for _, change := range changes {
		if change.New == nil {
			continue
		}
		if change.New.Type == "tag" {
			continue
		}
		if change.New.Name != "" {
			return change.New.Name, true
		}
	}
	return "", false
}

type webhookTarget struct {
	Ref               string
	BaseRef           string
	BaseSHA           string
	HeadSHA           string
	PullRequestNumber int
}

func webhookTargetRef(body []byte, event string) (ref string, ignored bool, ok bool) {
	target, ignored, ok := parseWebhookTarget(body, event)
	return target.Ref, ignored, ok
}

func parseWebhookTarget(body []byte, event string) (target webhookTarget, ignored bool, ok bool) {
	var payload webhookPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		return webhookTarget{}, false, false
	}
	event = strings.ToLower(event)
	raw := ""
	switch {
	case payload.PullRequest != nil:
		if strings.HasPrefix(event, "pullrequest:") {
			if event != "pullrequest:created" && event != "pullrequest:updated" {
				return webhookTarget{}, true, true
			}
			raw = payload.PullRequest.Source.Branch.Name
			if raw == "" {
				raw = payload.PullRequest.Head.Ref
			}
		} else {
			action := strings.ToLower(payload.Action)
			if action != "" && action != "opened" && action != "synchronize" && action != "reopened" {
				return webhookTarget{}, true, true
			}
			raw = payload.PullRequest.Head.Ref
			target.BaseRef = payload.PullRequest.Base.Ref
			target.BaseSHA = payload.PullRequest.Base.SHA
			target.HeadSHA = payload.PullRequest.Head.SHA
			target.PullRequestNumber = payload.Number
			if target.PullRequestNumber == 0 {
				target.PullRequestNumber = payload.PullRequest.Number
			}
		}
	case payload.PullRequestAlt != nil:
		if event != "" && event != "pullrequest:created" && event != "pullrequest:updated" {
			return webhookTarget{}, true, true
		}
		raw = payload.PullRequestAlt.Source.Branch.Name
		target.BaseRef = payload.PullRequestAlt.Destination.Branch.Name
		target.HeadSHA = payload.PullRequestAlt.Source.Commit.Hash
		target.PullRequestNumber = payload.PullRequestAlt.ID
	case payload.ObjectAttributes != nil || payload.ObjectKind == "merge_request":
		if payload.ObjectAttributes == nil {
			return webhookTarget{}, false, false
		}
		action := strings.ToLower(payload.ObjectAttributes.Action)
		if action != "" && action != "open" && action != "reopen" && action != "update" {
			return webhookTarget{}, true, true
		}
		raw = payload.ObjectAttributes.SourceBranch
		target.BaseRef = payload.ObjectAttributes.TargetBranch
		target.BaseSHA = payload.ObjectAttributes.DiffRefs.BaseSHA
		target.HeadSHA = payload.ObjectAttributes.LastCommit.ID
		if target.HeadSHA == "" {
			target.HeadSHA = payload.ObjectAttributes.DiffRefs.HeadSHA
		}
		target.PullRequestNumber = payload.ObjectAttributes.IID
	case payload.Push != nil && len(payload.Push.Changes) > 0:
		raw, ok = bitbucketPushRef(payload.Push.Changes)
		if !ok {
			return webhookTarget{}, true, true
		}
	case len(payload.Changes) > 0:
		raw, ok = bitbucketPushRef(payload.Changes)
		if !ok {
			return webhookTarget{}, true, true
		}
	case strings.HasPrefix(payload.Ref, "refs/tags/"):
		return webhookTarget{}, true, true
	case payload.Ref != "":
		raw = strings.TrimPrefix(payload.Ref, "refs/heads/")
	default:
		return webhookTarget{}, false, false
	}
	ref, valid := normalizeBranch(raw)
	if !valid || ref == "" {
		return webhookTarget{}, false, false
	}
	target.Ref = ref
	if !normalizeBranchMeta(&target.BaseRef) || !validCommitMeta(&target.BaseSHA, &target.BaseSHA) ||
		!validCommitMeta(&target.HeadSHA, &target.HeadSHA) {
		return webhookTarget{}, false, false
	}
	if target.PullRequestNumber < 0 {
		return webhookTarget{}, false, false
	}
	return target, false, true
}

func normalizeBranchMeta(value *string) bool {
	if *value == "" {
		return true
	}
	normalized, valid := normalizeBranch(*value)
	if !valid || normalized == "" {
		return false
	}
	*value = normalized
	return true
}

func validCommitMeta(raw *string, normalized *string) bool {
	if *raw == "" {
		return true
	}
	if !scanCommit(*raw) {
		return false
	}
	*normalized = *raw
	return true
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

func webhookAuthorized(secret string, input WebhookRequest) bool {
	if input.GitLabToken != "" {
		left, right := []byte(input.GitLabToken), []byte(secret)
		return len(left) == len(right) && subtle.ConstantTimeCompare(left, right) == 1
	}
	for _, signature := range []string{input.GitHubSignature, input.Signature, input.BitbucketSignature} {
		if signature != "" {
			return verifyWebhookSignature(secret, signature, input.Body)
		}
	}
	return false
}

func validDeliveryID(value string) bool {
	if value == "" || len(value) > 128 || !utf8.ValidString(value) {
		return false
	}
	return strings.IndexFunc(value, func(r rune) bool {
		return r < 0x20 || r == 0x7f
	}) < 0
}

// HandleWebhook verifies a signed or token-authenticated repository webhook
// from GitHub, GitLab, Bitbucket, or the generic payload format, records the
// delivery ID for replay protection, and enqueues a current-tree scan for the
// pushed branch or PR head. Duplicate active scans for the same ref coalesce.
func (s *Service) HandleWebhook(ctx context.Context, repositoryID string, input WebhookRequest, correlation string) (WebhookResult, error) {
	if !agentlink.IDPattern.MatchString(repositoryID) || len(input.Body) == 0 || len(input.Body) > 1<<20 {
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
	if input.Timestamp != "" {
		timestamp, err := strconv.ParseInt(input.Timestamp, 10, 64)
		if err != nil || absDuration(time.Since(time.Unix(timestamp, 0))) > webhookSkewSeconds*time.Second {
			return WebhookResult{}, ErrUnauthorized
		}
	}
	if !webhookAuthorized(secret, input) {
		return WebhookResult{}, ErrUnauthorized
	}
	if !validDeliveryID(input.DeliveryID) {
		return WebhookResult{}, ErrInvalid
	}
	target, ignored, ok := parseWebhookTarget(input.Body, input.Event)
	if ignored {
		return WebhookResult{Ignored: true}, nil
	}
	if !ok {
		return WebhookResult{}, ErrInvalid
	}
	ref := target.Ref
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
		tag, err := tx.Exec(ctx, `INSERT INTO heemalscan.git_webhook_deliveries
			(repository_id,delivery_id,event,ref,outcome) VALUES($1,$2,$3,$4,'processing')
			ON CONFLICT (repository_id,delivery_id) DO NOTHING`, repositoryID, input.DeliveryID, input.Event, ref)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			result.Replay = true
			return nil
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`,
			"git.webhook:"+repositoryID+"|"+ref); err != nil {
			return err
		}
		var existingID string
		err = tx.QueryRow(ctx, `SELECT id::text FROM heemalscan.git_repository_scans
			WHERE repository_id=$1 AND ref=$2 AND include_history=false AND status IN ('queued','running')
			ORDER BY created_at,id LIMIT 1`, repositoryID, ref).Scan(&existingID)
		if err == nil {
			result.Duplicate, result.ScanID = true, existingID
			if _, err := tx.Exec(ctx, `UPDATE heemalscan.git_webhook_deliveries SET outcome='duplicate',scan_id=$3
				WHERE repository_id=$1 AND delivery_id=$2`, repositoryID, input.DeliveryID, existingID); err != nil {
				return err
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO heemalscan.git_repository_scans
			(repository_id,requested_by,ref,include_history,base_ref,base_sha,head_sha,pull_request_number)
			VALUES($1,NULL,$2,false,$3,$4,$5,NULLIF($6,0))
			RETURNING id::text`, repositoryID, ref, target.BaseRef, target.BaseSHA, target.HeadSHA,
			target.PullRequestNumber).Scan(&result.ScanID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE heemalscan.git_webhook_deliveries SET outcome='queued',scan_id=$3
			WHERE repository_id=$1 AND delivery_id=$2`, repositoryID, input.DeliveryID, result.ScanID); err != nil {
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

func absDuration(value time.Duration) time.Duration {
	if value < 0 {
		return -value
	}
	return value
}
