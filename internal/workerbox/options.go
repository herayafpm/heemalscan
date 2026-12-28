// Package workerbox launches the isolated Linux worker process.
package workerbox

import (
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/herayafpm/heemalscan/internal/targetpath"
)

var (
	ErrUnavailable = errors.New("sandbox worker tidak tersedia")
	ErrDenied      = errors.New("worker tidak bisa membuka target")
	ErrDisk        = errors.New("ruang disk cadangan tidak mencukupi")
	ErrOOM         = errors.New("worker melampaui batas memori")
	ErrTimeout     = errors.New("worker melampaui batas waktu")
)

type Options struct {
	Binary               string
	Cgroup               string
	UID                  uint32
	GID                  uint32
	DiskPath             string
	CPUPercent           int
	MemoryMiB            int
	Timeout              time.Duration
	DiskGiB              int
	DiskPercent          int
	InventoryEnvironment string
	InventoryRuntimes    string
	Rules                []byte
}

func (o Options) ValidInventory() bool {
	if o.InventoryEnvironment != "" && !targetpath.Relative(o.InventoryEnvironment) {
		return false
	}
	if o.InventoryRuntimes == "" {
		return true
	}
	seen := map[string]bool{}
	for name := range strings.SplitSeq(o.InventoryRuntimes, ",") {
		if seen[name] || !slices.Contains([]string{"php", "node", "python"}, name) {
			return false
		}
		seen[name] = true
	}
	return true
}

func (o Options) Valid() bool {
	return o.Binary != "" && o.Cgroup != "" && o.DiskPath != "" && o.UID != 0 && o.GID != 0 &&
		o.CPUPercent >= 10 && o.CPUPercent <= 1000 && o.MemoryMiB >= 128 && o.MemoryMiB <= 32768 &&
		o.Timeout >= time.Second && o.Timeout <= time.Hour && o.DiskGiB >= 1 && o.DiskGiB <= 1000 &&
		o.DiskPercent >= 1 && o.DiskPercent <= 90
}
