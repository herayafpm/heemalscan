//go:build !linux || (!amd64 && !arm64)

package workerbox

import (
	"context"
	"os"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/filepipe"
)

func InventoryWorker() error { return ErrUnavailable }
func CollectInventory(context.Context, *os.File, Options, []string) (agentlink.Inventory, error) {
	return agentlink.Inventory{}, ErrUnavailable
}

func PrepareController() error                       { return nil }
func CheckHost() error                               { return ErrUnavailable }
func Enter(int) error                                { return ErrUnavailable }
func ProbeWorker() error                             { return ErrUnavailable }
func Probe(context.Context, *os.File, Options) error { return ErrUnavailable }
func InspectWorker() error                           { return ErrUnavailable }
func UploadWorker() error                            { return ErrUnavailable }
func InspectFile(context.Context, *os.File, Options, string, filepipe.Limits) (filepipe.Result, error) {
	return filepipe.Result{}, ErrUnavailable
}
func InspectUpload(context.Context, *os.File, Options, string, filepipe.Limits) (filepipe.Result, error) {
	return filepipe.Result{}, ErrUnavailable
}
