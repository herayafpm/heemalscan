package agentclient

import (
	"context"
	"errors"
	"net/http"

	"heemalscan.local/heemalscan/internal/agentlink"
	"heemalscan.local/heemalscan/internal/quarantineipc"
)

func whitelistAllowed(ctx context.Context, state State, target, hash string) (bool, error) {
	client, err := stateClient(state)
	if err != nil {
		return false, err
	}
	var result struct {
		Allowed *bool `json:"allowed"`
	}
	status, err := exchange(ctx, state.Server, http.MethodGet, "/agent/v1/targets/"+target+"/whitelist/"+hash, client, nil, &result)
	if err != nil {
		return false, err
	}
	if status != http.StatusOK || result.Allowed == nil {
		return false, errors.New("jawaban whitelist tidak valid")
	}
	return *result.Allowed, nil
}

func (s *Scanner) syncContainment(ctx context.Context, state State, client *http.Client) error {
	if s == nil || s.quarantineSocket == "" {
		return nil
	}
	select {
	case s.worker <- struct{}{}:
		defer func() { <-s.worker }()
	case <-ctx.Done():
		return ctx.Err()
	}
	reportErr := s.reportContainment(ctx, state, client)
	var command agentlink.QuarantineCommand
	status, err := exchange(ctx, state.Server, http.MethodPost, "/agent/v1/quarantine/actions/claim", client, nil, &command)
	if err != nil || status == http.StatusNoContent {
		return errors.Join(reportErr, err)
	}
	if !agentlink.IDPattern.MatchString(command.ID) || !agentlink.IDPattern.MatchString(command.Lease) ||
		!agentlink.IDPattern.MatchString(command.TargetID) || !agentlink.IDPattern.MatchString(command.ObjectID) {
		return errors.Join(reportErr, errors.New("instruksi karantina tidak valid"))
	}
	switch command.Action {
	case "restore", "restore_with_whitelist", "delete":
	default:
		return errors.Join(reportErr, errors.New("tindakan karantina tidak tersedia"))
	}
	result, err := quarantineipc.Exchange(ctx, s.quarantineSocket, quarantineipc.Request{Operation: command.Action, ID: command.ID,
		ObjectID: command.ObjectID, TargetID: command.TargetID, SHA256: command.SHA256, ActorID: command.ActorID, Reason: command.Reason})
	if err != nil || result.Status == "pending" {
		return errors.Join(reportErr, err)
	}
	switch result.Status {
	case "restored", "deleted", "failed", "partial":
	default:
		return errors.Join(reportErr, errors.New("helper belum memberikan hasil pemulihan"))
	}
	input := agentlink.QuarantineReceipt{Lease: command.Lease, Status: result.Status, Reason: result.Reason}
	status, err = exchange(ctx, state.Server, http.MethodPost, "/agent/v1/quarantine/actions/"+command.ID+"/result", client, input, nil)
	if err == nil && status != http.StatusNoContent {
		err = errors.New("konfirmasi pemulihan tidak valid")
	}
	return errors.Join(reportErr, err)
}

func (s *Scanner) reportContainment(ctx context.Context, state State, client *http.Client) error {
	rows, err := s.spool.db.QueryContext(ctx, `SELECT id,target_id,path,sha256 FROM quarantine_actions
		WHERE status='contained' AND registered=0 ORDER BY last_report_attempt,updated_at,id LIMIT 4`)
	if err != nil {
		return err
	}
	var pending []agentlink.QuarantineInventory
	for rows.Next() {
		var item agentlink.QuarantineInventory
		if err := rows.Scan(&item.ObjectID, &item.TargetID, &item.Path, &item.SHA256); err != nil {
			rows.Close()
			return err
		}
		pending = append(pending, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, item := range pending {
		if _, updateErr := s.spool.db.ExecContext(ctx, "UPDATE quarantine_actions SET last_report_attempt=unixepoch() WHERE id=?", item.ObjectID); updateErr != nil {
			return errors.Join(err, updateErr)
		}
		err = errors.Join(err, s.reportQuarantineItem(ctx, state, client, item))
	}
	return err
}

func (s *Scanner) reportQuarantineItem(ctx context.Context, state State, client *http.Client, item agentlink.QuarantineInventory) error {
	out, err := quarantineipc.Exchange(ctx, s.quarantineSocket, quarantineipc.Request{Operation: "status", ID: item.ObjectID})
	if err != nil {
		return err
	}
	if out.Status != "contained" || out.Size == nil {
		return errors.New("inventaris karantina helper tidak lengkap")
	}
	item.Size = *out.Size
	status, err := exchange(ctx, state.Server, http.MethodPost, "/agent/v1/quarantine/inventory", client, item, nil)
	if err != nil {
		return err
	}
	if status != http.StatusNoContent {
		return errors.New("inventaris karantina belum dikonfirmasi")
	}
	_, err = s.spool.db.ExecContext(ctx, "UPDATE quarantine_actions SET registered=1 WHERE id=?", item.ObjectID)
	return err
}
