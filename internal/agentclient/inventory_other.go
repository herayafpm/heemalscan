//go:build !linux || !amd64

package agentclient

import (
	"context"

	"heemalscan.local/heemalscan/internal/agentlink"
	"heemalscan.local/heemalscan/internal/workerbox"
)

func CollectTargetInventory(context.Context, *Spool, State, string, workerbox.Options) (agentlink.InventoryReport, error) {
	return agentlink.InventoryReport{}, workerbox.ErrUnavailable
}
