package jobs

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/jackc/pgx/v5"
)

const leasePeriod = 90 * time.Second

func (s *Service) Claim(ctx context.Context, agent string, slots int) (*agentlink.Lease, error) {
	if slots < 1 || slots > 32 {
		return nil, ErrInvalid
	}
	limit := s.fullScanConcurrency(ctx, agent)
	if slots < limit {
		limit = slots
	}
	var result *agentlink.Lease
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		// Serializes simultaneous claims for this one agent.
		var id string
		err := tx.QueryRow(ctx, `SELECT id::text FROM heemalscan.agents WHERE id=$1 AND revoked_at IS NULL FOR UPDATE`, agent).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var lease agentlink.Lease
		var now time.Time
		err = tx.QueryRow(ctx, `SELECT j.id::text,j.target_id::text,j.profile,j.deadline_at,
			COALESCE((SELECT max(a.attempt) FROM heemalscan.job_attempts a WHERE a.job_id=j.id),0)+1,clock_timestamp()
			FROM heemalscan.jobs j JOIN heemalscan.targets t ON t.id=j.target_id
			WHERE t.agent_id=$1 AND t.status='active' AND j.status='queued' AND j.cancel_requested_at IS NULL
			AND j.available_at<=clock_timestamp() AND j.deadline_at>clock_timestamp()
			AND (SELECT count(*) FROM heemalscan.jobs active JOIN heemalscan.targets own ON own.id=active.target_id
				WHERE own.agent_id=$1 AND active.status='running') < $2
			ORDER BY j.priority DESC,j.available_at,j.id LIMIT 1 FOR UPDATE OF j SKIP LOCKED`, agent, limit).
			Scan(&lease.JobID, &lease.TargetID, &lease.Profile, &lease.Deadline, &lease.Attempt, &now)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		key := make([]byte, 32)
		rand.Read(key)
		lease.Token = base64.RawURLEncoding.EncodeToString(key)
		lease.ExpiresAt = earliest(now.Add(leasePeriod), lease.Deadline)
		hash := sha256.Sum256([]byte(lease.Token))
		if !lease.ExpiresAt.After(now) {
			return nil
		}
		if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.job_attempts(job_id,attempt,lease_token_hash,started_at,lease_expires_at)
			VALUES ($1,$2,$3,$4,$5)`, lease.JobID, lease.Attempt, hash[:], now, lease.ExpiresAt); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE heemalscan.jobs SET status='running',error_code=NULL WHERE id=$1`, lease.JobID); err != nil {
			return err
		}
		result = &lease
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func earliest(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func validProgress(p agentlink.Progress) bool {
	key, err := base64.RawURLEncoding.Strict().DecodeString(p.Token)
	return err == nil && len(key) == 32 && len(p.Token) == 43 && p.Attempt > 0 &&
		validResult(p.Status, p.ErrorCode, p.FilesProcessed, true)
}

func validResult(status, code string, count int64, running bool) bool {
	if count < 0 || count > agentlink.SequenceMax {
		return false
	}
	switch status {
	case "running":
		return running && code == ""
	case "completed", "canceled":
		return code == ""
	case "failed", "partial":
		switch code {
		case "scanner_unavailable", "temporary_unavailable", "scan_incomplete", "target_not_approved",
			"target_scope_invalid", "access_denied", "sandbox_unavailable", "disk_limit", "worker_limit":
			return true
		}
		return false
	default:
		return false
	}
}

func (s *Service) Progress(ctx context.Context, agent, id string, p agentlink.Progress) (agentlink.ProgressAck, error) {
	if !agentlink.IDPattern.MatchString(id) || !validProgress(p) {
		return agentlink.ProgressAck{}, ErrInvalid
	}
	retry := s.policy(ctx, agent)
	var ack agentlink.ProgressAck
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var err error
		ack, err = applyProgress(ctx, tx, agent, id, "", p, retry)
		return err
	})
	return ack, err
}

func applyProgress(ctx context.Context, tx pgx.Tx, agent, id, target string, p agentlink.Progress, retry RetryPolicy) (agentlink.ProgressAck, error) {
	var status string
	var deadline, now time.Time
	var maxAttempts int
	var ack agentlink.ProgressAck
	err := tx.QueryRow(ctx, `SELECT j.status,j.deadline_at,j.max_attempts,j.cancel_requested_at IS NOT NULL
		FROM heemalscan.jobs j JOIN heemalscan.targets t ON t.id=j.target_id JOIN heemalscan.agents a ON a.id=t.agent_id
		WHERE j.id=$1 AND a.id=$2 AND a.revoked_at IS NULL AND (NULLIF($3,'') IS NULL OR j.target_id=NULLIF($3,'')::uuid)
		FOR UPDATE OF j`, id, agent, target).Scan(&status, &deadline, &maxAttempts, &ack.CancelRequested)
	if errors.Is(err, pgx.ErrNoRows) {
		return agentlink.ProgressAck{}, ErrNotFound
	}
	if err != nil {
		return agentlink.ProgressAck{}, err
	}
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return agentlink.ProgressAck{}, err
	}
	var hash []byte
	var expiry time.Time
	var finished *time.Time
	var reported, code string
	var files int64
	err = tx.QueryRow(ctx, `SELECT lease_token_hash,lease_expires_at,finished_at,COALESCE(reported_status,''),COALESCE(error_code,''),files_processed
		FROM heemalscan.job_attempts WHERE job_id=$1 AND attempt=$2`, id, p.Attempt).Scan(&hash, &expiry, &finished, &reported, &code, &files)
	if errors.Is(err, pgx.ErrNoRows) {
		return agentlink.ProgressAck{}, ErrNotFound
	}
	if err != nil {
		return agentlink.ProgressAck{}, err
	}
	if !equalHash(hash, sha256.Sum256([]byte(p.Token))) {
		return agentlink.ProgressAck{}, ErrNotFound
	}
	if finished != nil && reported != "" && agentlink.Terminal(p.Status) {
		if reported == p.Status && code == p.ErrorCode && files == p.FilesProcessed {
			return ack, nil
		}
		return agentlink.ProgressAck{}, ErrConflict
	}
	if finished != nil || status != "running" || !expiry.After(now) || !deadline.After(now) {
		return agentlink.ProgressAck{}, ErrStale
	}
	if p.FilesProcessed < files {
		return agentlink.ProgressAck{}, ErrConflict
	}
	if p.Status == "running" {
		until := earliest(now.Add(leasePeriod), deadline)
		_, err := tx.Exec(ctx, `UPDATE heemalscan.job_attempts SET files_processed=$3,lease_expires_at=$4
			WHERE job_id=$1 AND attempt=$2`, id, p.Attempt, p.FilesProcessed, until)
		ack.ExpiresAt = &until
		return ack, err
	}
	if _, err := tx.Exec(ctx, `UPDATE heemalscan.job_attempts SET files_processed=$3,reported_status=$4,error_code=NULLIF($5,''),finished_at=$6
		WHERE job_id=$1 AND attempt=$2`, id, p.Attempt, p.FilesProcessed, p.Status, p.ErrorCode, now); err != nil {
		return agentlink.ProgressAck{}, err
	}
	if p.Status == "failed" && p.ErrorCode == "temporary_unavailable" && !ack.CancelRequested && p.Attempt < maxAttempts &&
		deadline.After(now.Add(backoff(retry, p.Attempt))) {
		return ack, requeue(ctx, tx, id, p.Attempt, now, retry)
	}
	return ack, finish(ctx, tx, id, p.Status, p.ErrorCode, now)
}

func requeue(ctx context.Context, tx pgx.Tx, id string, attempt int, now time.Time, retry RetryPolicy) error {
	_, err := tx.Exec(ctx, `UPDATE heemalscan.jobs SET status='queued',available_at=$2,finished_at=NULL,error_code=NULL WHERE id=$1`, id, now.Add(backoff(retry, attempt)))
	return err
}

func finish(ctx context.Context, tx pgx.Tx, id, status, code string, now time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE heemalscan.jobs SET status=$2,finished_at=$3,error_code=NULLIF($4,'') WHERE id=$1`, id, status, now, code)
	return err
}

func (s *Service) Maintain(ctx context.Context) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		type expired struct {
			id, agent        string
			attempt, maximum int
			cancel, deadline bool
		}
		var now time.Time
		if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT j.id::text,COALESCE(t.agent_id::text,''),COALESCE(a.attempt,0),j.max_attempts,j.cancel_requested_at IS NOT NULL,j.deadline_at<=$1
			FROM heemalscan.jobs j JOIN heemalscan.targets t ON t.id=j.target_id
			LEFT JOIN heemalscan.job_attempts a ON a.job_id=j.id AND a.finished_at IS NULL
			WHERE (j.status='running' AND (a.lease_expires_at<=$1 OR j.deadline_at<=$1))
			   OR (j.status='queued' AND (j.cancel_requested_at IS NOT NULL OR j.deadline_at<=$1))
			ORDER BY j.deadline_at LIMIT 100 FOR UPDATE OF j SKIP LOCKED`, now)
		if err != nil {
			return err
		}
		var items []expired
		for rows.Next() {
			var item expired
			if err := rows.Scan(&item.id, &item.agent, &item.attempt, &item.maximum, &item.cancel, &item.deadline); err != nil {
				rows.Close()
				return err
			}
			items = append(items, item)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		policies := make(map[string]RetryPolicy)
		for _, item := range items {
			if item.attempt > 0 {
				if _, err := tx.Exec(ctx, `UPDATE heemalscan.job_attempts SET finished_at=$3,error_code='lease_expired'
					WHERE job_id=$1 AND attempt=$2`, item.id, item.attempt, now); err != nil {
					return err
				}
			}
			switch {
			case item.cancel:
				err = finish(ctx, tx, item.id, "canceled", "", now)
			case item.deadline:
				err = finish(ctx, tx, item.id, "failed", "deadline_exceeded", now)
			case item.attempt >= item.maximum:
				err = finish(ctx, tx, item.id, "failed", "lease_expired", now)
			default:
				retry, ok := policies[item.agent]
				if !ok {
					retry = s.policy(ctx, item.agent)
					policies[item.agent] = retry
				}
				err = requeue(ctx, tx, item.id, item.attempt, now, retry)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}
