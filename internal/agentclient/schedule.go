package agentclient

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
)

func (s *Spool) Schedule(ctx context.Context, target, profile string, minutes int, now time.Time) error {
	if !agentlink.IDPattern.MatchString(target) || !agentlink.ValidProfile(profile) || minutes < 0 || minutes > 43200 {
		return errors.New("jadwal tidak valid")
	}
	if minutes == 0 {
		_, err := s.db.ExecContext(ctx, "DELETE FROM schedules WHERE target_id=? AND profile=?", target, profile)
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO schedules(id,target_id,profile,period_seconds,next_at) VALUES(?,?,?,?,?)
		ON CONFLICT(target_id,profile) DO UPDATE SET period_seconds=excluded.period_seconds,next_at=excluded.next_at
		WHERE schedules.period_seconds<>excluded.period_seconds`, agentlink.NewID(), target, profile, minutes*60, now.Unix())
	return err
}

// ScheduleDue advances fixtures and agents that operate without a configured worker.
func (s *Spool) ScheduleDue(ctx context.Context, now time.Time) error {
	return s.scheduleDue(ctx, now, nil)
}

func (s *Spool) scheduleDue(ctx context.Context, now time.Time, scan func(context.Context, string, string) ScanOutcome) error {
	type schedule struct {
		id, target, profile string
		period, due         int64
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,target_id,profile,period_seconds,next_at FROM schedules
		WHERE next_at<=? ORDER BY next_at,id LIMIT 100`, now.Unix())
	if err != nil {
		return err
	}
	var due []schedule
	for rows.Next() {
		var item schedule
		if err := rows.Scan(&item.id, &item.target, &item.profile, &item.period, &item.due); err != nil {
			rows.Close()
			return err
		}
		due = append(due, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	attempted := 0
	for _, item := range due {
		slot := item.due + ((now.Unix()-item.due)/item.period)*item.period
		dueAt := time.Unix(slot, 0).UTC()
		result := ScanOutcome{Status: "failed", Code: "scanner_unavailable"}
		if scan != nil {
			if attempted == 3 {
				break
			}
			attempted++
			work, cancel := context.WithTimeout(ctx, 60*time.Second)
			result = scan(work, item.target, item.profile)
			timedOut := errors.Is(work.Err(), context.DeadlineExceeded)
			cancel()
			if timedOut && ctx.Err() == nil {
				result = ScanOutcome{Status: "partial", Code: "scan_incomplete", Files: result.Files}
			}
			if result.Code == "temporary_unavailable" {
				continue
			}
		}
		event := agentlink.Event{ID: agentlink.NewID(), Kind: "scheduled_result", OccurredAt: now.UTC(), TargetID: item.target,
			Payload: agentlink.Outcome{ScheduleID: item.id, ScheduledAt: &dueAt, Profile: item.profile,
				Status: result.Status, ErrorCode: result.Code, FilesProcessed: result.Files}}
		err := s.transact(ctx, func(tx *sql.Tx) error {
			changed, err := tx.ExecContext(ctx, "UPDATE schedules SET next_at=? WHERE id=? AND next_at=? AND period_seconds=?",
				slot+item.period, item.id, item.due, item.period)
			if err != nil {
				return err
			}
			count, err := changed.RowsAffected()
			if err != nil || count == 0 {
				return err
			}
			if err := push(ctx, tx, event); err != nil {
				return err
			}
			return nil
		})
		if err != nil {
			return err
		}
		if scan != nil {
			break
		}
	}
	return nil
}
