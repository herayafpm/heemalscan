//go:build linux && (amd64 || arm64)

package workerbox

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"slices"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/inventory"
	"github.com/herayafpm/heemalscan/internal/targetpath"
)

type inventoryRequest struct {
	Exclusions  []string `json:"exclude_paths"`
	Environment string   `json:"environment,omitempty"`
}

func CollectInventory(ctx context.Context, root *os.File, o Options, exclusions []string) (agentlink.Inventory, error) {
	var result agentlink.Inventory
	if !o.ValidInventory() {
		return result, ErrDenied
	}
	input, err := json.Marshal(inventoryRequest{Exclusions: exclusions, Environment: o.InventoryEnvironment})
	if err != nil || len(input) > 128*1024 {
		return result, ErrDenied
	}
	output, err := runWorker(ctx, root, o, "--inventory", bytes.NewReader(input))
	if err != nil {
		return result, err
	}
	if json.Unmarshal(output, &result) != nil || (result.Coverage != "complete" && result.Coverage != "partial") ||
		len(result.Components) > agentlink.MaxInventoryComponents || len(result.Issues) > 32 {
		return agentlink.Inventory{}, ErrUnavailable
	}
	for _, item := range result.Components {
		if !inventory.ValidComponent(item) || item.Source == "host_runtime" {
			return agentlink.Inventory{}, ErrUnavailable
		}
	}
	for _, issue := range result.Issues {
		if !inventory.ValidIssue(issue) {
			return agentlink.Inventory{}, ErrUnavailable
		}
	}
	return result, nil
}

func InventoryWorker() error {
	if err := enterTarget(); err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 128*1024+1))
	if err != nil || len(raw) > 128*1024 {
		return ErrDenied
	}
	var input inventoryRequest
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&input) != nil || d.Decode(new(any)) != io.EOF ||
		slices.ContainsFunc(input.Exclusions, func(name string) bool { return !targetpath.Relative(name) }) ||
		(input.Environment != "" && !targetpath.Relative(input.Environment)) {
		return ErrDenied
	}
	return json.NewEncoder(os.Stdout).Encode(inventory.Collect(3, input.Exclusions, input.Environment))
}
