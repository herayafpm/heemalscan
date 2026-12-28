package uploads

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"time"

	"github.com/herayafpm/heemalscan/internal/detect"
	"github.com/herayafpm/heemalscan/internal/filepipe"
	"github.com/herayafpm/heemalscan/internal/vulnerabilities"
	"github.com/herayafpm/heemalscan/internal/workerbox"
	"github.com/jackc/pgx/v5"
)

type lease struct {
	id      string
	name    string
	size    int64
	digest  string
	attempt int
	token   [32]byte
}

func (s *Service) claim(ctx context.Context) (lease, error) {
	var work lease
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT j.id::text,u.filename,u.size_bytes,encode(u.sha256,'hex')
			FROM heemalscan.jobs j JOIN heemalscan.dashboard_uploads u ON u.job_id=j.id
			JOIN heemalscan.users own ON own.id=u.owner_id JOIN heemalscan.targets t ON t.id=u.target_id
			WHERE j.trigger='upload' AND j.status='queued' AND j.cancel_requested_at IS NULL
			  AND t.kind='dashboard_upload' AND t.status='active' AND own.disabled_at IS NULL AND own.role_code IN ('admin','operator')
			  AND j.available_at<=clock_timestamp() AND j.deadline_at>clock_timestamp()+interval '1 second'
			  AND u.expires_at>clock_timestamp()
			ORDER BY j.priority DESC,j.created_at,j.id LIMIT 1 FOR UPDATE OF j SKIP LOCKED`).
			Scan(&work.id, &work.name, &work.size, &work.digest)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		rand.Read(work.token[:])
		err = tx.QueryRow(ctx, `INSERT INTO heemalscan.job_attempts(job_id,attempt,lease_token_hash,lease_expires_at)
			SELECT j.id,COALESCE((SELECT max(attempt) FROM heemalscan.job_attempts WHERE job_id=j.id),0)+1,$2,
				LEAST(j.deadline_at,clock_timestamp()+interval '90 seconds') FROM heemalscan.jobs j WHERE j.id=$1
			RETURNING attempt`, work.id, work.token[:]).Scan(&work.attempt)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE heemalscan.jobs SET status='running' WHERE id=$1", work.id)
		return err
	})
	return work, err
}

func (s *Service) inspect(ctx context.Context, work lease) filepipe.Result {
	file, err := s.storage.open(work.id, work.size)
	if err != nil {
		return filepipe.Result{Status: "failed", Reason: "upload_storage_unavailable"}
	}
	defer file.Close()
	limits := filepipe.Limits{FileMiB: s.options.FileMiB, ExpandedMiB: 500, Entries: 10000, Depth: 5}
	options := s.options.Worker
	if s.options.Rules != nil {
		options.Rules, err = s.options.Rules(ctx)
		if err != nil {
			return filepipe.Result{Status: "failed", Reason: "rules_unavailable"}
		}
	}
	var catalog *detect.SignatureSet
	if s.options.Signatures != nil {
		if catalog, err = s.options.Signatures(ctx); err != nil {
			return filepipe.Result{Status: "failed", Reason: "rules_unavailable"}
		}
	}
	result, err := workerbox.InspectUpload(ctx, file, options, work.name, limits)
	switch {
	case errors.Is(err, workerbox.ErrDisk):
		return filepipe.Result{Status: "failed", Reason: "disk_limit"}
	case errors.Is(err, workerbox.ErrTimeout), errors.Is(err, workerbox.ErrOOM):
		return filepipe.Result{Status: "failed", Reason: "worker_limit"}
	case err != nil:
		return filepipe.Result{Status: "failed", Reason: "sandbox_unavailable"}
	case result.SHA256 != "" && result.SHA256 != work.digest:
		return filepipe.Result{Status: "failed", Reason: "upload_hash_mismatch"}
	case result.Status == "inspected" && result.SHA256 != work.digest:
		return filepipe.Result{Status: "failed", Reason: "upload_hash_mismatch"}
	}
	// Katalog dicocokkan di pusat terhadap hash yang sudah dibandingkan dengan hash staging.
	if result.Analysis != nil && result.SHA256 != "" {
		catalog.Apply(result.Analysis, result.SHA256)
	}
	return result
}

func (s *Service) finish(ctx context.Context, work lease, result Result) error {
	status, code, files := "partial", "scan_incomplete", 0
	if result.SHA256 != "" {
		files = 1
	}
	switch {
	case result.Status == "inspected" && result.Analysis != nil && result.Analysis.Status == "analyzed":
		status, code = "completed", ""
	case result.Status == "failed":
		status, code = "failed", result.Reason
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var canceled bool
		err := tx.QueryRow(ctx, `SELECT j.cancel_requested_at IS NOT NULL OR own.disabled_at IS NOT NULL OR own.role_code NOT IN ('admin','operator')
			FROM heemalscan.jobs j JOIN heemalscan.job_attempts a ON a.job_id=j.id
			JOIN heemalscan.dashboard_uploads u ON u.job_id=j.id JOIN heemalscan.users own ON own.id=u.owner_id
			WHERE j.id=$1 AND a.attempt=$2 AND a.lease_token_hash=$3 AND j.status='running' AND a.finished_at IS NULL
			  AND a.lease_expires_at>clock_timestamp() AND j.deadline_at>clock_timestamp() FOR UPDATE OF j`,
			work.id, work.attempt, work.token[:]).Scan(&canceled)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if canceled {
			status, code, files = "canceled", "", 0
		} else {
			payload, err := json.Marshal(result)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "UPDATE heemalscan.dashboard_uploads SET result=$2 WHERE id=$1", work.id, payload); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE heemalscan.job_attempts SET reported_status=$3,error_code=NULLIF($4,''),
			files_processed=$5,finished_at=clock_timestamp() WHERE job_id=$1 AND attempt=$2`, work.id, work.attempt, status, code, files); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE heemalscan.jobs SET status=$2,error_code=NULLIF($3,''),finished_at=clock_timestamp()
			WHERE id=$1`, work.id, status, code)
		return err
	})
}

// RunOnce processes one upload using a central lease. The main jobs reconciler handles stale attempts.
func (s *Service) RunOnce(ctx context.Context) (bool, error) {
	query, stop := context.WithTimeout(ctx, 5*time.Second)
	work, err := s.claim(query)
	stop()
	if err != nil || work.id == "" {
		return false, err
	}
	result := Result{Result: s.inspect(ctx, work)}
	if result.ImageArchive != nil && s.options.AssessImage != nil {
		check, stop := context.WithTimeout(ctx, 5*time.Second)
		var err error
		result.ImageAdvisories, err = s.options.AssessImage(check, result.ImageArchive)
		stop()
		if err != nil {
			result.ImageAdvisories = &vulnerabilities.ImageAssessment{Status: "unavailable"}
		} else if result.Status != "inspected" && result.ImageAdvisories != nil {
			result.ImageAdvisories.Status = "partial"
		}
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	write, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return true, s.finish(write, work, result)
}

func (s *Service) Prune(ctx context.Context) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT u.id::text FROM heemalscan.dashboard_uploads u LEFT JOIN heemalscan.jobs j ON j.id=u.job_id
			WHERE (u.job_id IS NULL AND u.created_at<clock_timestamp()-interval '5 minutes')
			   OR (u.expires_at<=clock_timestamp() AND j.status IN ('completed','partial','failed','canceled'))
			ORDER BY u.created_at LIMIT 32 FOR UPDATE OF u SKIP LOCKED`)
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		for _, id := range ids {
			if err := s.deleteFileAndRow(ctx, tx, id); err != nil {
				return err
			}
		}
		return nil
	})
}
