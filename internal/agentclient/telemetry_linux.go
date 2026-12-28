package agentclient

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"golang.org/x/sys/unix"
)

func (s *HealthSampler) sampleHost(path string) agentlink.AgentMetrics {
	var metrics agentlink.AgentMetrics
	if file, err := os.Open("/proc/stat"); err == nil {
		var name string
		var user, nice, system, idle, iowait, irq, softirq, steal uint64
		n, _ := fmt.Fscan(bufio.NewReader(file), &name, &user, &nice, &system, &idle, &iowait, &irq, &softirq, &steal)
		file.Close()
		if n == 9 && name == "cpu" {
			idle += iowait
			total := user + nice + system + idle + irq + softirq + steal
			if s.total != 0 && total > s.total && idle >= s.idle && idle-s.idle <= total-s.total {
				active := int(100 * (total - s.total - (idle - s.idle)) / (total - s.total))
				metrics.CPUPercent = &active
			}
			s.total, s.idle = total, idle
		}
	}
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		var total, available uint64
		var haveAvailable bool
		for line := range strings.SplitSeq(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			switch fields[0] {
			case "MemTotal:":
				total, _ = strconv.ParseUint(fields[1], 10, 64)
			case "MemAvailable:":
				value, err := strconv.ParseUint(fields[1], 10, 64)
				available, haveAvailable = value, err == nil
			}
		}
		if total != 0 && haveAvailable && available <= total {
			used := int(100 * (total - available) / total)
			metrics.MemoryUsedPercent = &used
		}
	}
	var fs unix.Statfs_t
	if unix.Statfs(path, &fs) == nil && fs.Bsize > 0 && uint64(fs.Bavail) <= agentlink.SequenceMax/uint64(fs.Bsize) {
		bytes := int64(fs.Bavail) * int64(fs.Bsize)
		metrics.DiskFreeBytes = &bytes
	}
	return metrics
}
