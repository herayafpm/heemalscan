package agentlink

import "time"

const MaxInventoryComponents = 5000
const MaxInventoryBytes = 4 << 20

type Component struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"package_name"`
	Version   string `json:"version"`
	Source    string `json:"evidence_source"`
	Location  string `json:"evidence_location"`
	Kind      string `json:"dependency_kind"`
}

type Inventory struct {
	Coverage   string      `json:"coverage"`
	Issues     []string    `json:"issues"`
	Components []Component `json:"components"`
}

type InventoryReport struct {
	ID            string    `json:"id"`
	TargetVersion int       `json:"target_version"`
	ObservedAt    time.Time `json:"observed_at"`
	Inventory
}

type InventoryPage struct {
	ID             string      `json:"id"`
	ObservedAt     time.Time   `json:"observed_at"`
	ReceivedAt     time.Time   `json:"received_at"`
	Stale          bool        `json:"stale"`
	Coverage       string      `json:"coverage"`
	Issues         []string    `json:"issues"`
	ComponentCount int         `json:"component_count"`
	Items          []Component `json:"items"`
	NextOffset     *int        `json:"next_offset,omitempty"`
}
