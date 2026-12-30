package agentlink

import "time"

type GitScanLease struct {
	ScanID            string    `json:"scan_id"`
	RepositoryID      string    `json:"repository_id"`
	Name              string    `json:"name"`
	URL               string    `json:"url"`
	DefaultBranch     string    `json:"default_branch"`
	Ref               string    `json:"ref"`
	BaseSHA           string    `json:"base_sha,omitempty"`
	PullRequestNumber int       `json:"pull_request_number,omitempty"`
	IncludeHistory    bool      `json:"include_history"`
	HistoryLimit      int       `json:"history_limit,omitempty"`
	CredentialKind    string    `json:"credential_kind,omitempty"`
	Username          string    `json:"username,omitempty"`
	Secret            string    `json:"secret,omitempty"`
	KnownHosts        string    `json:"known_hosts,omitempty"`
	AllowPrivate      bool      `json:"allow_private"`
	Attempt           int       `json:"attempt"`
	Token             string    `json:"token"`
	ExpiresAt         time.Time `json:"lease_expires_at"`
	Deadline          time.Time `json:"deadline"`
}

type GitScanFinding struct {
	CommitSHA   string `json:"commit_sha,omitempty"`
	Path        string `json:"path"`
	BlobSHA256  string `json:"blob_sha256"`
	RuleID      string `json:"rule_id"`
	RuleVersion string `json:"rule_version"`
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	Confidence  string `json:"confidence"`
	Line        int    `json:"line"`
}

type GitScanReport struct {
	Attempt           int              `json:"attempt"`
	Token             string           `json:"token"`
	Status            string           `json:"status"`
	ErrorCode         string           `json:"error_code,omitempty"`
	ResolvedCommit    string           `json:"resolved_commit"`
	Coverage          string           `json:"coverage,omitempty"`
	FilesProcessed    int64            `json:"files_processed"`
	Findings          []GitScanFinding `json:"findings"`
	Components        []Component      `json:"components,omitempty"`
	InventoryIssues   []string         `json:"inventory_issues,omitempty"`
	InventoryCoverage string           `json:"inventory_coverage,omitempty"`
}

type GitBlobCacheEntry struct {
	Key      string           `json:"key"`
	SHA256   string           `json:"sha256"`
	Findings []GitScanFinding `json:"findings"`
}

type GitBlobCacheLookup struct {
	Keys []string `json:"keys"`
}

type GitBlobCacheResponse struct {
	Items []GitBlobCacheEntry `json:"items"`
}

type GitBlobCacheStore struct {
	Items []GitBlobCacheEntry `json:"items"`
}
