package agentclient

import (
	"context"
	"errors"
	"time"

	"heemalscan.local/heemalscan/internal/agentlink"
	"heemalscan.local/heemalscan/internal/detect"
	"heemalscan.local/heemalscan/internal/filepipe"
	"heemalscan.local/heemalscan/internal/quarantineipc"
	"heemalscan.local/heemalscan/internal/targetpath"
)

type QuarantineRecord struct {
	quarantineipc.Outcome
	Path      string    `json:"path"`
	SHA256    string    `json:"sha256"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (s *Spool) QuarantineRecords(ctx context.Context, target string) ([]QuarantineRecord, error) {
	if !agentlink.IDPattern.MatchString(target) {
		return nil, errors.New("ID target tidak valid")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,path,sha256,status,reason,updated_at FROM quarantine_actions
		WHERE target_id=? ORDER BY updated_at DESC,id LIMIT 100`, target)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []QuarantineRecord{}
	for rows.Next() {
		var item QuarantineRecord
		var at int64
		if err := rows.Scan(&item.ID, &item.Path, &item.SHA256, &item.Status, &item.Reason, &at); err != nil {
			return nil, err
		}
		item.UpdatedAt = time.Unix(at, 0).UTC()
		result = append(result, item)
	}
	return result, rows.Err()
}

// A cleanly inspected top-level SHA-256 signature is the only automatic trigger.
func quarantineRule(result filepipe.Result) string {
	finding, ok := quarantineFinding(result)
	if !ok {
		return ""
	}
	return finding.RuleID
}

func quarantineFinding(result filepipe.Result) (detect.Finding, bool) {
	if result.Status != "inspected" || result.SHA256 == "" || result.Analysis == nil {
		return detect.Finding{}, false
	}
	for _, finding := range result.Analysis.Findings {
		if finding.Action == "quarantine_candidate" && finding.Confidence == "high" &&
			(finding.Severity == "high" || finding.Severity == "critical") &&
			(finding.Category == "backdoor" || finding.Category == "malware") &&
			finding.Evidence.Member == 0 && finding.Evidence.Line == 0 {
			return finding, true
		}
	}
	return detect.Finding{}, false
}

func (s *Scanner) quarantine(ctx context.Context, target, relative string, stamp targetpath.Stamp, result filepipe.Result, quota int) error {
	finding, ok := quarantineFinding(result)
	if !ok {
		return nil
	}
	rule, version := finding.RuleID, finding.Version(result.Analysis.RuleSetVersion)
	id := quarantineipc.ActionID(target, relative, result.SHA256, stamp)
	var updated int
	err := s.spool.db.QueryRowContext(ctx, `INSERT INTO quarantine_actions(id,target_id,path,sha256,status,reason,updated_at)
		SELECT ?,?,?,?,'pending','',? WHERE (SELECT count(*) FROM quarantine_actions)<4096
		ON CONFLICT(id) DO UPDATE SET status='pending',updated_at=excluded.updated_at
		WHERE quarantine_actions.status IN ('pending','not_found','failed')
		RETURNING 1`, id, target, relative, result.SHA256, time.Now().Unix()).Scan(&updated)
	if err != nil {
		// An earlier terminal action is authoritative. Capacity failures never dispatch a move.
		var previous string
		if s.spool.db.QueryRowContext(ctx, "SELECT status FROM quarantine_actions WHERE id=?", id).Scan(&previous) == nil && previous == "contained" {
			return nil
		}
		return errors.New("jurnal tindakan agent tidak dapat ditulis")
	}
	if s.quarantineSocket == "" {
		_ = s.spool.storeQuarantine(ctx, quarantineipc.Outcome{ID: id, Status: "failed", Reason: "helper_unconfigured"})
		return quarantineipc.ErrUnavailable
	}
	reply, err := quarantineipc.Exchange(ctx, s.quarantineSocket, quarantineipc.Request{Operation: "quarantine", ID: id, TargetID: target, Relative: relative,
		SHA256: result.SHA256, Stamp: stamp, RuleID: rule, RuleVersion: version, QuotaGiB: quota})
	if err != nil {
		return err
	}
	if err := s.spool.storeQuarantine(ctx, reply); err != nil {
		return err
	}
	if reply.Status != "contained" {
		return errors.New("sumber belum dinyatakan tertahan")
	}
	return nil
}

func (s *Spool) storeQuarantine(ctx context.Context, result quarantineipc.Outcome) error {
	_, err := s.db.ExecContext(ctx, `UPDATE quarantine_actions SET status=?,reason=?,updated_at=?
		WHERE id=? AND status<>'contained'`, result.Status, result.Reason, time.Now().Unix(), result.ID)
	return err
}

func (s *Scanner) ReconcileQuarantine(ctx context.Context) error {
	if s == nil || s.quarantineSocket == "" {
		return nil
	}
	select {
	case s.worker <- struct{}{}:
		defer func() { <-s.worker }()
	case <-ctx.Done():
		return ctx.Err()
	}
	rows, err := s.spool.db.QueryContext(ctx, `SELECT id FROM quarantine_actions WHERE status='pending' ORDER BY updated_at,id LIMIT 32`)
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
		reply, err := quarantineipc.Exchange(ctx, s.quarantineSocket, quarantineipc.Request{Operation: "status", ID: id})
		if err != nil {
			return err
		}
		if err := s.spool.storeQuarantine(ctx, reply); err != nil {
			return err
		}
	}
	return nil
}
