package jobs

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/jackc/pgx/v5"
)

func normalizeEvent(event agentlink.Event) (agentlink.Event, error) {
	if !agentlink.IDPattern.MatchString(event.ID) || !agentlink.IDPattern.MatchString(event.TargetID) ||
		event.Sequence < 1 || event.Sequence > agentlink.SequenceMax || event.OccurredAt.IsZero() ||
		!agentlink.Terminal(event.Payload.Status) {
		return agentlink.Event{}, ErrInvalid
	}
	event.OccurredAt = event.OccurredAt.UTC()
	p := event.Payload
	switch event.Kind {
	case "job_result":
		if !agentlink.IDPattern.MatchString(p.JobID) || p.ScheduleID != "" || p.ScheduledAt != nil || p.Profile != "" ||
			!validProgress(agentlink.Progress{Attempt: p.Attempt, Token: p.Token, Status: p.Status, ErrorCode: p.ErrorCode, FilesProcessed: p.FilesProcessed}) {
			return agentlink.Event{}, ErrInvalid
		}
	case "scheduled_result":
		if p.JobID != "" || p.Attempt != 0 || p.Token != "" || !agentlink.IDPattern.MatchString(p.ScheduleID) ||
			p.ScheduledAt == nil || p.ScheduledAt.IsZero() || p.ScheduledAt.After(event.OccurredAt) ||
			!agentlink.ValidProfile(p.Profile) || !validResult(p.Status, p.ErrorCode, p.FilesProcessed, false) {
			return agentlink.Event{}, ErrInvalid
		}
		utc := p.ScheduledAt.UTC()
		event.Payload.ScheduledAt = &utc
	default:
		return agentlink.Event{}, ErrInvalid
	}
	return event, nil
}

// Receive commits receipts and results together before returning an acknowledgement.
func (s *Service) Receive(ctx context.Context, agent string, batch agentlink.EventBatch) (agentlink.EventAck, error) {
	if batch.SchemaVersion != 1 || len(batch.Events) == 0 || len(batch.Events) > 100 {
		return agentlink.EventAck{}, ErrInvalid
	}
	events := make([]agentlink.Event, 0, len(batch.Events))
	ids := make(map[string]bool, len(batch.Events))
	sequences := make(map[int64]bool, len(batch.Events))
	for _, input := range batch.Events {
		item, err := normalizeEvent(input)
		if err != nil || ids[item.ID] || sequences[item.Sequence] {
			return agentlink.EventAck{}, ErrInvalid
		}
		ids[item.ID], sequences[item.Sequence] = true, true
		events = append(events, item)
	}
	out := agentlink.EventAck{EventIDs: make([]string, 0, len(events))}
	retry := s.policy(ctx, agent)
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var locked string
		err := tx.QueryRow(ctx, `SELECT id::text FROM heemalscan.agents WHERE id=$1 AND revoked_at IS NULL FOR UPDATE`, agent).Scan(&locked)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		for _, event := range events {
			disposition, err := receiveEvent(ctx, tx, agent, event, retry)
			if err != nil {
				return err
			}
			out.EventIDs = append(out.EventIDs, event.ID)
			if disposition == "stale" {
				out.StaleEventIDs = append(out.StaleEventIDs, event.ID)
			}
		}
		return nil
	})
	if err != nil {
		return agentlink.EventAck{}, err
	}
	return out, nil
}

func receiveEvent(ctx context.Context, tx pgx.Tx, agent string, event agentlink.Event, retry RetryPolicy) (string, error) {
	body, err := json.Marshal(event)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(body)
	insert, err := tx.Exec(ctx, `INSERT INTO heemalscan.agent_event_receipts(agent_id,event_id,sequence,payload_hash)
		VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, agent, event.ID, event.Sequence, hash[:])
	if err != nil {
		return "", err
	}
	if insert.RowsAffected() == 0 {
		var recorded []byte
		var disposition string
		err := tx.QueryRow(ctx, `SELECT payload_hash,disposition FROM heemalscan.agent_event_receipts
			WHERE agent_id=$1 AND event_id=$2 AND sequence=$3`, agent, event.ID, event.Sequence).Scan(&recorded, &disposition)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrConflict
		}
		if err != nil {
			return "", err
		}
		if !equalHash(recorded, hash) {
			return "", ErrConflict
		}
		return disposition, nil
	}
	p := event.Payload
	if event.Kind == "job_result" {
		_, err = applyProgress(ctx, tx, agent, p.JobID, event.TargetID, agentlink.Progress{
			Attempt: p.Attempt, Token: p.Token, Status: p.Status, ErrorCode: p.ErrorCode, FilesProcessed: p.FilesProcessed,
		}, retry)
	} else {
		err = putScheduleResult(ctx, tx, agent, event)
	}
	if errors.Is(err, ErrStale) {
		_, err = tx.Exec(ctx, `UPDATE heemalscan.agent_event_receipts SET disposition='stale' WHERE agent_id=$1 AND event_id=$2`, agent, event.ID)
		return "stale", err
	}
	return "applied", err
}

func putScheduleResult(ctx context.Context, tx pgx.Tx, agent string, event agentlink.Event) error {
	var state string
	err := tx.QueryRow(ctx, `SELECT status FROM heemalscan.targets WHERE id=$1 AND agent_id=$2 FOR SHARE`, event.TargetID, agent).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if state != "active" {
		return ErrStale
	}
	p := event.Payload
	insert, err := tx.Exec(ctx, `INSERT INTO heemalscan.agent_scheduled_results
		(agent_id,event_id,target_id,schedule_id,scheduled_at,profile,status,files_processed,error_code)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,NULLIF($9,'')) ON CONFLICT DO NOTHING`,
		agent, event.ID, event.TargetID, p.ScheduleID, p.ScheduledAt, p.Profile, p.Status, p.FilesProcessed, p.ErrorCode)
	if err != nil {
		return err
	}
	if insert.RowsAffected() == 1 {
		return nil
	}
	var same bool
	err = tx.QueryRow(ctx, `SELECT target_id=$4 AND profile=$5 AND status=$6 AND files_processed=$7 AND COALESCE(error_code,'')=$8
		FROM heemalscan.agent_scheduled_results WHERE agent_id=$1 AND schedule_id=$2 AND scheduled_at=$3`,
		agent, p.ScheduleID, p.ScheduledAt, event.TargetID, p.Profile, p.Status, p.FilesProcessed, p.ErrorCode).Scan(&same)
	if err != nil {
		return err
	}
	if !same {
		return ErrConflict
	}
	return nil
}
