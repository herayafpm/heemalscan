//go:build !linux || (!amd64 && !arm64)

package agentclient

import (
	"context"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/workerbox"
)

func CollectTargetInventory(context.Context, *Spool, State, string, workerbox.Options) (agentlink.InventoryReport, error) {
	return agentlink.InventoryReport{}, workerbox.ErrUnavailable
}
