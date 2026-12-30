package agentclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
)

func stateClient(state State) (*http.Client, error) {
	pair, _, err := state.validatedCertificate()
	if err != nil {
		return nil, err
	}
	return connection(state.ServerCA, &pair)
}

func ActiveTarget(ctx context.Context, state State, id string) error {
	if !agentlink.IDPattern.MatchString(id) {
		return errors.New("ID target tidak valid")
	}
	client, err := stateClient(state)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	var target agentlink.Target
	if _, err := exchange(ctx, state.Server, http.MethodGet, "/agent/v1/targets/"+id, client, nil, &target); err != nil {
		return err
	}
	if target.ID != id || target.Status != "active" {
		return errors.New("jadwal memerlukan target aktif dari pusat")
	}
	return nil
}

// RunJobs advances the local scheduler, flushes receipts, and handles central leases serially.
func RunJobs(ctx context.Context, spool *Spool, state State) (int, error) {
	return RunJobsWithScanner(ctx, spool, state, nil)
}

func RunJobsWithScanner(ctx context.Context, spool *Spool, state State, scanner *Scanner) (int, error) {
	return RunJobsWithConcurrency(ctx, spool, state, scanner, 1)
}

// RunJobsWithConcurrency advances the scheduler and runs up to slots central leases at once.
func RunJobsWithConcurrency(ctx context.Context, spool *Spool, state State, scanner *Scanner, slots int) (int, error) {
	if slots < 1 {
		slots = 1
	}
	if slots > 16 {
		slots = 16
	}
	var scan func(context.Context, string, string) ScanOutcome
	if scanner != nil {
		scan = func(ctx context.Context, id, profile string) ScanOutcome {
			return scanner.ScanScheduled(ctx, state, id, profile)
		}
	}
	scheduleErr := spool.scheduleDue(ctx, time.Now(), scan)
	client, err := stateClient(state)
	if err != nil {
		return 0, errors.Join(scheduleErr, err)
	}
	defer client.CloseIdleConnections()
	stale, pending, err := flush(ctx, spool, state.Server, client)
	if err != nil || pending || scheduleErr != nil {
		return stale, errors.Join(scheduleErr, err)
	}
	lifecycleErr := errors.Join(spool.syncRules(ctx, state, client), spool.syncSignatures(ctx, state, client), spool.syncObservations(ctx, state, client), spool.syncInventory(ctx, state, client),
		scanner.syncContainment(ctx, state, client))
	lifecycleErr = errors.Join(lifecycleErr, runGitScan(ctx, spool, state, scanner, client))
	leases, err := spool.Leases(ctx)
	if err != nil {
		return stale, errors.Join(lifecycleErr, err)
	}
	if len(leases) > slots {
		leases = leases[:slots]
	}
	var claimErr error
	for len(leases) < slots {
		var incoming agentlink.Lease
		status, err := exchange(ctx, state.Server, http.MethodPost, "/agent/v1/jobs/claim", client, agentlink.Claim{AvailableSlots: slots}, &incoming)
		if err != nil || status == http.StatusNoContent {
			claimErr = err
			break
		}
		if err := spool.SaveLease(ctx, incoming); err != nil {
			claimErr = err
			break
		}
		leases = append(leases, incoming)
	}
	if len(leases) == 0 {
		return stale, errors.Join(lifecycleErr, claimErr)
	}
	type completion struct{ err error }
	done := make(chan completion, len(leases))
	for _, lease := range leases {
		lease := lease
		go func() {
			result, err := runLease(ctx, state, client, lease, scanner)
			if err == nil {
				err = spool.completeLease(ctx, lease, result, time.Now())
			}
			done <- completion{err: err}
		}()
	}
	var runErr error
	for range leases {
		if result := <-done; result.err != nil && runErr == nil {
			runErr = result.err
		}
	}
	if runErr != nil {
		return stale, errors.Join(lifecycleErr, claimErr, runErr)
	}
	finalStale, _, err := flush(ctx, spool, state.Server, client)
	if err == nil {
		lifecycleErr = errors.Join(lifecycleErr, spool.syncInventory(ctx, state, client))
	}
	return stale + finalStale, errors.Join(lifecycleErr, claimErr, err)
}

func runLease(ctx context.Context, state State, client *http.Client, lease agentlink.Lease, scanner *Scanner) (ScanOutcome, error) {
	renew := func() (agentlink.ProgressAck, error) {
		var ack agentlink.ProgressAck
		err := post(ctx, state.Server, "/agent/v1/jobs/"+lease.JobID+"/progress", client,
			agentlink.Progress{Attempt: lease.Attempt, Token: lease.Token, Status: "running"}, &ack)
		return ack, err
	}
	ack, err := renew()
	var failure HTTPError
	switch {
	case errors.As(err, &failure) && failure.Status == http.StatusConflict:
		return ScanOutcome{Status: "failed", Code: "temporary_unavailable"}, nil
	case err != nil:
		return ScanOutcome{}, err
	case ack.CancelRequested:
		return ScanOutcome{Status: "canceled"}, nil
	case scanner == nil:
		return ScanOutcome{Status: "failed", Code: "scanner_unavailable"}, nil
	}
	work, cancel := context.WithDeadline(ctx, lease.Deadline)
	defer cancel()
	done := make(chan ScanOutcome, 1)
	go func() { done <- scanner.ScanJob(work, state, lease.TargetID, lease.Profile) }()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	stop := func() ScanOutcome { cancel(); return <-done }
	for {
		select {
		case outcome := <-done:
			ack, err := renew()
			if ack.CancelRequested {
				return ScanOutcome{Status: "canceled", Files: outcome.Files}, nil
			}
			if errors.As(err, &failure) && failure.Status == http.StatusConflict {
				return ScanOutcome{Status: "failed", Code: "temporary_unavailable"}, nil
			}
			return outcome, err
		case <-ticker.C:
			ack, err := renew()
			if ack.CancelRequested {
				return ScanOutcome{Status: "canceled", Files: stop().Files}, nil
			}
			if errors.As(err, &failure) && failure.Status == http.StatusConflict {
				stop()
				return ScanOutcome{Status: "failed", Code: "temporary_unavailable"}, nil
			}
			if err != nil {
				stop()
				return ScanOutcome{}, err
			}
		case <-ctx.Done():
			stop()
			return ScanOutcome{}, ctx.Err()
		}
	}
}

func flush(ctx context.Context, spool *Spool, server string, client *http.Client) (int, bool, error) {
	batch, err := spool.Batch(ctx)
	if err != nil || len(batch.Events) == 0 {
		return 0, false, err
	}
	var ack agentlink.EventAck
	if err := post(ctx, server, "/agent/v1/events:batch", client, batch, &ack); err != nil {
		return 0, true, err
	}
	if err := spool.Ack(ctx, batch, ack); err != nil {
		return 0, true, fmt.Errorf("simpan konfirmasi: %w", err)
	}
	left, err := spool.Batch(ctx)
	return len(ack.StaleEventIDs), len(left.Events) > 0, err
}
