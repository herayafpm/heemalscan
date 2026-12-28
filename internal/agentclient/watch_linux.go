//go:build linux && (amd64 || arm64)

package agentclient

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/herayafpm/heemalscan/internal/inventory"
	"github.com/herayafpm/heemalscan/internal/targetwatch"
)

const policyPoll = 30 * time.Second
const policyGrace = 15 * time.Minute

type activeWatch struct {
	scope            scanScope
	monitor          *targetwatch.Monitor
	expires          time.Time
	nextSweep        time.Time
	nextRetry        time.Time
	nextInventory    time.Time
	inventoryPending bool
	key              string
}

// Watch runs the observation-only local watcher for locally approved targets.
func (s *Scanner) Watch(ctx context.Context, state func() State, report func(error)) {
	if s == nil {
		return
	}
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	watches := make(map[string]*activeWatch)
	defer func() {
		for _, watch := range watches {
			watch.monitor.Close()
		}
	}()
	var refresh time.Time
	var nextQuarantine time.Time
	for ctx.Err() == nil {
		if time.Now().After(nextQuarantine) {
			refreshCtx, done := context.WithTimeout(ctx, 4*time.Second)
			err := s.ReconcileQuarantine(refreshCtx)
			done()
			if err != nil && ctx.Err() == nil {
				report(err)
			}
			nextQuarantine = time.Now().Add(30 * time.Second)
		}
		if !time.Now().Before(refresh) {
			refresh = time.Now().Add(policyPoll)
			if err := s.refreshWatches(ctx, state(), watches); err != nil && ctx.Err() == nil {
				report(err)
			}
		}
		ids := make([]string, 0, len(watches))
		for id := range watches {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		for _, id := range ids {
			watch := watches[id]
			if ctx.Err() != nil {
				break
			}
			if _, authorized := s.trusted.Load(id); !authorized || !time.Now().Before(watch.expires) {
				watch.monitor.Close()
				delete(watches, id)
				s.trusted.Delete(id)
				continue
			}
			if time.Now().Before(watch.nextRetry) {
				continue
			}
			work, cancel := context.WithDeadline(ctx, watch.expires)
			err := s.tickWatch(work, id, watch)
			cancel()
			if err != nil && ctx.Err() == nil {
				watch.nextRetry = time.Now().Add(5 * time.Second)
				report(fmt.Errorf("autoscan target %s: %w", id, err))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Scanner) refreshWatches(ctx context.Context, state State, watches map[string]*activeWatch) error {
	rows, err := s.spool.db.QueryContext(ctx, "SELECT target_id FROM approved_targets ORDER BY target_id")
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
	for id, watch := range watches {
		if _, ok := slices.BinarySearch(ids, id); !ok {
			watch.monitor.Close()
			delete(watches, id)
			s.trusted.Delete(id)
		}
	}
	var failure error
	rules, err := s.spool.rulePayload(ctx, state)
	if err != nil {
		return err
	}
	catalog, err := s.spool.signatureSet(ctx, state)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		local, limits, reason := approvedScope(ctx, s.spool, state, id)
		watch := watches[id]
		if reason == "temporary_unavailable" {
			failure = errors.New("kebijakan autoscan dari pusat sementara tidak tersedia")
			continue
		}
		scope := scanScope{approval: local, limits: limits, state: state, rules: rules, signatures: catalog}
		if reason != "" || !scope.valid() {
			s.trusted.Delete(id)
			if watch != nil {
				watch.monitor.Close()
				delete(watches, id)
			}
			continue
		}
		if watch == nil || watch.scope.approval != local {
			if watch != nil {
				watch.monitor.Close()
			}
			watch = &activeWatch{monitor: targetwatch.New()}
			watches[id] = watch
		}
		watch.scope = scope
		watch.expires = time.Now().Add(policyGrace)
		s.trusted.Store(id, timedScope{scope: scope, expires: watch.expires})
	}
	return failure
}

func (s *Scanner) tickWatch(ctx context.Context, id string, watch *activeWatch) error {
	now := time.Now()
	monitor, scope := watch.monitor, watch.scope
	monitor.Poll(now, scope.stability(), scope.limits.ExcludePaths)
	key, err := s.scanKey(scope, "quick")
	if err != nil {
		return errors.New("identitas worker tidak dapat diperiksa")
	}
	full := key != watch.key || monitor.Overflow || !now.Before(watch.nextSweep)
	reconcile := full || monitor.Rebuild
	ready := monitor.Ready(now, 32)
	if reconcile {
		watch.inventoryPending = true
	}
	for _, change := range ready {
		if inventory.InputPath(change.Path) {
			watch.inventoryPending = true
			break
		}
	}
	collect := watch.inventoryPending && !now.Before(watch.nextInventory)
	if !reconcile && len(ready) == 0 && !collect {
		return nil
	}
	root, err := pinApproval(scope.approval, s.options.DiskPath)
	if err != nil {
		monitor.Close()
		monitor.Rebuild, monitor.Overflow = true, true
		return errors.New("identitas direktori tidak lagi cocok dengan persetujuan lokal")
	}
	defer root.Close()
	if collect {
		watch.nextInventory = time.Now().Add(30 * time.Second)
		_, err := s.collectInventory(ctx, id, root, scope)
		watch.inventoryPending = err != nil
		if err != nil {
			return err
		}
	}
	if reconcile {
		degraded := monitor.Degraded
		overflow := monitor.Overflow
		if watch.key == "" || overflow || degraded {
			monitor.Reset()
		}
		monitor.Rebuild = false
		result := s.scanTree(ctx, id, root, scope, key, !full, monitor)
		if result.Code != "" && result.Code != "scan_incomplete" {
			monitor.Rebuild = true
			return fmt.Errorf("rekonsiliasi tertunda (%s)", result.Code)
		}
		if err := s.prune(ctx, id, root, scope); err != nil {
			monitor.Rebuild = true
			return err
		}
		watch.key = key
		if full {
			watch.nextSweep = time.Now().Add(time.Duration(scope.limits.ReconcileHours) * time.Hour)
		}
		if monitor.Degraded {
			retry := time.Now().Add(time.Minute)
			if watch.nextSweep.After(retry) {
				watch.nextSweep = retry
			}
			if !degraded {
				return errors.New("watcher terbatas, rekonsiliasi cadangan aktif")
			}
		}
		if overflow || monitor.Overflow {
			return errors.New("antrean event penuh, rekonsiliasi diperlukan")
		}
		return nil
	}
	for _, change := range ready {
		monitor.Poll(time.Now(), scope.stability(), scope.limits.ExcludePaths)
		if monitor.Overflow || monitor.Rebuild {
			break
		}
		if !monitor.Current(change, time.Now()) {
			continue
		}
		monitor.Done(change.Path)
		result, retry, err := s.scanOne(ctx, id, root, scope, key, change.Path, false)
		if err != nil || result.Reason == "disk_limit" || result.Reason == "sandbox_unavailable" {
			monitor.Defer(change.Path, time.Now().Add(5*time.Second))
			if err != nil {
				return err
			}
			return fmt.Errorf("pekerjaan file tertunda (%s)", result.Reason)
		}
		if retry {
			monitor.Defer(change.Path, time.Now().Add(scope.stability()))
		}
	}
	return nil
}
