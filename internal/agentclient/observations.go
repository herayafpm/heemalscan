package agentclient

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/filepipe"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"github.com/herayafpm/heemalscan/internal/workerbox"
)

type ScanOutcome struct {
	Status string
	Code   string
	Files  int64
}

type Scanner struct {
	spool            *Spool
	options          workerbox.Options
	worker           *workerLimiter
	trusted          sync.Map
	quarantineSocket string
}

// SetWorkerConcurrency updates the number of concurrent worker invocations.
func (s *Scanner) SetWorkerConcurrency(limit int) {
	if s != nil && s.worker != nil {
		s.worker.setLimit(limit)
	}
}

func (s *Scanner) acquireWorker(ctx context.Context) bool {
	if s == nil || s.worker == nil {
		return ctx.Err() == nil
	}
	return s.worker.acquire(ctx)
}

func (s *Scanner) releaseWorker() {
	if s != nil && s.worker != nil {
		s.worker.release()
	}
}

func NewScanner(spool *Spool, options workerbox.Options) *Scanner {
	return NewScannerWithQuarantine(spool, options, "")
}

func NewScannerWithQuarantine(spool *Spool, options workerbox.Options, socket string) *Scanner {
	if !options.Valid() {
		return nil
	}
	return &Scanner{spool: spool, options: options, worker: newWorkerLimiter(1), quarantineSocket: socket}
}

type Observation struct {
	Path   string          `json:"path"`
	At     time.Time       `json:"observed_at"`
	Result filepipe.Result `json:"result"`
}

func (s *Spool) Observations(ctx context.Context, target, relative string) ([]Observation, error) {
	if !agentlink.IDPattern.MatchString(target) || (relative != "" && !targetpath.Relative(relative)) {
		return nil, errors.New("target atau path tidak valid")
	}
	result := []Observation{}
	rows, err := s.db.QueryContext(ctx, `SELECT path,observed_at,payload FROM file_observations
		WHERE target_id=? AND (?='' OR path=?) ORDER BY observed_at DESC,id DESC LIMIT 100`, target, relative, relative)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var entry Observation
		var payload []byte
		if err := rows.Scan(&entry.Path, &entry.At, &payload); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(payload, &entry.Result); err != nil {
			return nil, err
		}
		result = append(result, entry)
	}
	return result, rows.Err()
}

func (s *Spool) lastObservation(ctx context.Context, target, path string, stamp []byte, policy string) (filepipe.Result, bool, error) {
	var out filepipe.Result
	var payload []byte
	err := s.db.QueryRowContext(ctx, `SELECT payload FROM file_observations
		WHERE target_id=? AND path=? AND stamp=? AND policy=?`, target, path, stamp, policy).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return out, false, nil
	}
	if err != nil {
		return out, false, err
	}
	err = json.Unmarshal(payload, &out)
	return out, err == nil && out.SHA256 != "" && out.Status != "failed" &&
		out.Reason != "quarantine_policy_unavailable", err
}

func (s *Spool) observe(ctx context.Context, target, path string, stamp []byte, policy string, result filepipe.Result) error {
	payload, err := json.Marshal(result)
	if err != nil {
		return err
	}
	at := time.Now().UTC()
	priority := observationPriority(observationMetadata(path, at, result))
	return s.transact(ctx, func(tx *sql.Tx) error {
		var id int64
		if err := tx.QueryRowContext(ctx, `INSERT OR REPLACE INTO file_observations(target_id,path,stamp,policy,observed_at,payload,reported,report_priority)
			SELECT ?,?,?,?,?,?,priority=0,priority FROM (
				SELECT MAX(?,COALESCE((SELECT report_priority FROM file_observations WHERE target_id=? AND path=?),0)) AS priority
			) RETURNING id`, target, path, stamp, policy, at, payload, priority, target, path).Scan(&id); err != nil {
			return err
		}
		if id%256 != 0 {
			return nil
		}
		// Protect unacknowledged findings when a full scan exceeds the observation cache.
		_, err := tx.ExecContext(ctx, `DELETE FROM file_observations WHERE id IN (
			SELECT id FROM file_observations ORDER BY CASE WHEN reported=0 THEN report_priority+2 ELSE report_priority END,id
			LIMIT (SELECT MAX(count(*)-8192,0) FROM file_observations)
		)`)
		return err
	})
}

func (s *Spool) forgetObservation(ctx context.Context, target, path string) error {
	payload, err := json.Marshal(filepipe.Result{Status: "unsupported", Reason: "file_unavailable"})
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE file_observations SET stamp=X'',policy='unavailable',observed_at=?,payload=?,reported=0,
		report_priority=MAX(report_priority,1)
		WHERE target_id=? AND path=? AND policy<>'unavailable'`, time.Now().UTC(), payload, target, path)
	return err
}

func (s *Spool) markMissing(ctx context.Context, target, path string) error {
	payload, err := json.Marshal(filepipe.Result{Status: "missing", Reason: "file_deleted"})
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE file_observations SET stamp=X'',policy='missing',observed_at=?,payload=?,reported=(report_priority=0)
		WHERE target_id=? AND path=? AND policy<>'missing'`, time.Now().UTC(), payload, target, path)
	return err
}
