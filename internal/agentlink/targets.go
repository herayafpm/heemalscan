package agentlink

// ScopedTarget includes the exact proposed path and a bounded worker policy.
// It is served exclusively to the assigned mTLS agent.
type ScopedTarget struct {
	Target
	RootPath string       `json:"root_path"`
	Version  int          `json:"version"`
	Limits   WorkerLimits `json:"limits"`
}

type WorkerLimits struct {
	CPUPercent        int      `json:"cpu_percent"`
	MemoryMiB         int      `json:"memory_mib"`
	TimeoutSeconds    int      `json:"timeout_seconds"`
	DiskGiB           int      `json:"minimum_disk_gib"`
	DiskPercent       int      `json:"minimum_disk_percent"`
	FileMiB           int      `json:"file_mib"`
	ExpandedMiB       int      `json:"expanded_mib"`
	Entries           int      `json:"archive_entries"`
	Depth             int      `json:"archive_depth"`
	ExcludePaths      []string `json:"exclude_paths"`
	StabilitySeconds  int      `json:"stability_seconds"`
	ReconcileHours    int      `json:"reconcile_hours"`
	AutoQuarantine    bool     `json:"auto_quarantine"`
	QuarantineGiB     int      `json:"quarantine_gib"`
	WhitelistRevision string   `json:"whitelist_revision"`
}

type TargetValidation struct {
	Version  int    `json:"version"`
	Accepted bool   `json:"accepted"`
	Reason   string `json:"reason,omitempty"`
}
