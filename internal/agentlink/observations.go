package agentlink

import "time"

type ObservationBatch struct {
	Items []FileObservation `json:"items"`
}

type FileObservation struct {
	Path       string        `json:"relative_path"`
	ObservedAt time.Time     `json:"observed_at"`
	Coverage   string        `json:"coverage"`
	Reason     string        `json:"reason,omitempty"`
	Findings   []ScanFinding `json:"findings"`
}

type ScanFinding struct {
	RuleID      string `json:"rule_id"`
	RuleVersion string `json:"rule_version"`
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	Confidence  string `json:"confidence"`
	Line        int    `json:"line,omitempty"`
	Member      int    `json:"archive_entry,omitempty"`
}

type AgentMetrics struct {
	CPUPercent        *int   `json:"cpu_percent,omitempty"`
	MemoryUsedPercent *int   `json:"memory_used_percent,omitempty"`
	DiskFreeBytes     *int64 `json:"disk_free_bytes,omitempty"`
	LocalBacklog      *int64 `json:"local_backlog,omitempty"`
}
