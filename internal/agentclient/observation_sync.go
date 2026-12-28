package agentclient

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/filepipe"
)

func observationMetadata(path string, at time.Time, result filepipe.Result) agentlink.FileObservation {
	out := agentlink.FileObservation{Path: path, ObservedAt: at.UTC(), Coverage: "partial", Reason: result.Reason,
		Findings: []agentlink.ScanFinding{}}
	switch {
	case result.Status == "missing":
		out.Coverage = "missing"
	case result.Status == "failed":
		out.Coverage = "failed"
	case result.Status == "unsupported" || (result.Status == "inspected" && result.Analysis != nil && result.Analysis.Status == "unsupported"):
		out.Coverage = "skipped"
	case result.Status == "inspected" && result.Analysis != nil && result.Analysis.Status == "analyzed":
		out.Coverage = "complete"
	}
	if analysis := result.Analysis; analysis != nil && result.Status != "missing" {
		if analysis.Truncated {
			out.Coverage, out.Reason = "partial", "finding_limit"
		} else if len(analysis.Reasons) != 0 && out.Reason == "" {
			out.Reason = analysis.Reasons[0]
		}
		for _, finding := range analysis.Findings {
			out.Findings = append(out.Findings, agentlink.ScanFinding{RuleID: finding.RuleID, RuleVersion: finding.Version(analysis.RuleSetVersion),
				Category: finding.Category, Severity: finding.Severity, Confidence: finding.Confidence,
				Line: finding.Evidence.Line, Member: finding.Evidence.Member})
		}
	}
	return out
}

func observationPriority(f agentlink.FileObservation) int {
	if len(f.Findings) > 0 {
		return 2
	}
	if f.Coverage == "complete" || f.Coverage == "missing" {
		return 0
	}
	return 1
}

func (s *Spool) syncObservations(ctx context.Context, state State, client *http.Client) error {
	var target string
	err := s.db.QueryRowContext(ctx, "SELECT target_id FROM file_observations WHERE reported=0 ORDER BY report_priority DESC,id LIMIT 1").Scan(&target)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,path,observed_at,payload FROM file_observations
		WHERE target_id=? AND reported=0 ORDER BY report_priority DESC,id LIMIT 16`, target)
	if err != nil {
		return err
	}
	type ack struct {
		id       int64
		path     string
		at       time.Time
		priority int
	}
	var done []ack
	batch := agentlink.ObservationBatch{}
	for rows.Next() {
		var item ack
		var payload []byte
		if err := rows.Scan(&item.id, &item.path, &item.at, &payload); err != nil {
			rows.Close()
			return err
		}
		var result filepipe.Result
		if err := json.Unmarshal(payload, &result); err != nil {
			rows.Close()
			return err
		}
		metadata := observationMetadata(item.path, item.at, result)
		batch.Items = append(batch.Items, metadata)
		item.priority = observationPriority(metadata)
		done = append(done, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil || len(done) == 0 {
		return err
	}
	status, err := exchange(ctx, state.Server, http.MethodPost, "/agent/v1/targets/"+target+"/observations", client, batch, nil)
	if err != nil && status != http.StatusNotFound {
		return err
	}
	if status != http.StatusNoContent && status != http.StatusNotFound {
		return errors.New("konfirmasi observasi tidak valid")
	}
	return s.transact(ctx, func(tx *sql.Tx) error {
		for _, item := range done {
			if _, err := tx.ExecContext(ctx, `UPDATE file_observations SET reported=1,report_priority=?
				WHERE id=? AND target_id=? AND path=? AND observed_at=?`, item.priority, item.id, target, item.path, item.at); err != nil {
				return err
			}
		}
		return nil
	})
}
