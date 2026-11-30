package agentlink

type QuarantineInventory struct {
	ObjectID string `json:"object_id"`
	TargetID string `json:"target_id"`
	Path     string `json:"relative_path"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size_bytes"`
}

type QuarantineCommand struct {
	ID       string `json:"id"`
	Lease    string `json:"lease_id"`
	ObjectID string `json:"object_id"`
	TargetID string `json:"target_id"`
	Action   string `json:"action"`
	ActorID  string `json:"actor_id"`
	SHA256   string `json:"sha256"`
	Reason   string `json:"reason"`
}

type QuarantineReceipt struct {
	Lease  string `json:"lease_id"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

type QuarantineAllowance struct {
	Allowed bool `json:"allowed"`
}
