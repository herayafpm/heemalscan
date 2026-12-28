//go:build linux && (amd64 || arm64)

package agentclient

import (
	"context"
	"errors"
	"os"
	"slices"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/workerbox"
)

// CollectTargetInventory runs the same scoped collector used by the watcher and queues the result.
func CollectTargetInventory(ctx context.Context, spool *Spool, state State, id string, options workerbox.Options) (agentlink.InventoryReport, error) {
	scanner := NewScanner(spool, options)
	if scanner == nil {
		return agentlink.InventoryReport{}, workerbox.ErrUnavailable
	}
	local, limits, reason := approvedScope(ctx, spool, state, id)
	if reason != "" {
		return agentlink.InventoryReport{}, errors.New(reason)
	}
	root, err := pinApproval(local, options.DiskPath)
	if err != nil {
		return agentlink.InventoryReport{}, err
	}
	defer root.Close()
	result, err := scanner.collectInventory(ctx, id, root, scanScope{approval: local, limits: limits})
	if err != nil {
		return result, err
	}
	client, err := stateClient(state)
	if err != nil {
		return result, err
	}
	defer client.CloseIdleConnections()
	err = spool.syncInventoryTarget(ctx, state, client, id)
	return result, err
}

func (s *Scanner) collectInventory(ctx context.Context, id string, root *os.File, scope scanScope) (agentlink.InventoryReport, error) {
	if !s.acquireWorker(ctx) {
		return agentlink.InventoryReport{}, ctx.Err()
	}
	defer s.releaseWorker()
	options := scopedOptions(s.options, scope.limits)
	options.Timeout = min(options.Timeout, 30*time.Second)
	report := agentlink.InventoryReport{ID: agentlink.NewID(), TargetVersion: scope.approval.Version, ObservedAt: time.Now().UTC()}
	result, err := workerbox.CollectInventory(ctx, root, options, scope.limits.ExcludePaths)
	if ctx.Err() != nil {
		return report, ctx.Err()
	}
	if err != nil {
		result = agentlink.Inventory{Coverage: "failed", Issues: []string{"inventory_unavailable"}, Components: []agentlink.Component{}}
	} else {
		runtimes, complete := workerbox.HostRuntimes(ctx, options, scope.approval.Path)
		for _, runtime := range runtimes {
			if len(result.Components) >= agentlink.MaxInventoryComponents {
				result.Coverage = "partial"
				if !slices.Contains(result.Issues, "component_limit") {
					result.Issues = append(result.Issues, "component_limit")
				}
				break
			}
			result.Components = append(result.Components, runtime)
		}
		if !complete {
			result.Coverage = "partial"
			result.Issues = append(result.Issues, "runtime_unavailable")
		}
	}
	slices.Sort(result.Issues)
	report.Inventory = result
	if ctx.Err() != nil {
		return report, ctx.Err()
	}
	return report, s.spool.saveInventory(ctx, id, report)
}
