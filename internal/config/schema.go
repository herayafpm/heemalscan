package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
	_ "time/tzdata"

	defaults "github.com/herayafpm/heemalscan/config"
)

type Scope string

const (
	Global Scope = "global"
	Agent  Scope = "agent"
	Target Scope = "target"
)

type Values map[string]json.RawMessage

const (
	RuntimeApplied = "applied"
	RuntimePartial = "partial"
	RuntimePending = "pending"
)

type Field struct {
	Name    string          `json:"name"`
	Kind    string          `json:"kind"`
	Runtime string          `json:"runtime"`
	Scopes  []Scope         `json:"scopes"`
	Default json.RawMessage `json:"default"`
	Min     *int            `json:"min,omitempty"`
	Max     *int            `json:"max,omitempty"`
	private bool
}

type Schema struct {
	Fields  []Field `json:"fields"`
	Fixed   Values  `json:"fixed"`
	byName  map[string]Field
	builtIn Values
	digest  [32]byte
}

var (
	ErrInvalid   = errors.New("invalid configuration")
	ErrForbidden = errors.New("configuration access denied")
	ErrNotFound  = errors.New("configuration scope not found")
	ErrConflict  = errors.New("configuration revision conflict")
	ErrBackup    = errors.New("backup destination is awaiting verification")
)

func NewSchema() (*Schema, error) {
	global := []Scope{Global}
	perAgent := []Scope{Global, Agent}
	perTarget := []Scope{Global, Agent, Target}
	number := func(name string, scopes []Scope, min, max int) Field {
		return Field{Name: name, Kind: "integer", Scopes: scopes, Min: &min, Max: &max}
	}
	fields := []Field{
		{Name: "ui.timezone", Kind: "timezone", Scopes: global},
		number("scan.full_scan_concurrency_per_agent", perAgent, 1, 16),
		number("scan.file_worker_concurrency_per_agent", perAgent, 1, 32),
		number("scan.worker_cpu_percent_of_one_core", perAgent, 10, 1000),
		number("scan.worker_memory_total_mib", perAgent, 128, 32768),
		number("scan.max_content_file_mib", perTarget, 1, 2048),
		number("scan.archive_total_expanded_mib", perTarget, 1, 8192),
		number("scan.archive_max_entries", perTarget, 1, 100000),
		number("scan.archive_max_depth", perTarget, 0, 16),
		number("scan.per_file_timeout_seconds", perTarget, 1, 3600),
		number("scan.file_stability_seconds", perTarget, 1, 600),
		number("scan.reconciliation_interval_hours", perTarget, 1, 720),
		{Name: "scan.exclude_paths", Kind: "relative_paths", Scopes: perTarget, private: true},
		number("agent.heartbeat_seconds", perAgent, 5, 1800),
		number("agent.stale_after_seconds", perAgent, 10, 86400),
		number("agent.offline_spool_quota_mib", perAgent, 16, 65536),
		number("agent.retry_max_attempts", perAgent, 1, 20),
		number("agent.retry_initial_seconds", perAgent, 1, 3600),
		number("agent.retry_max_seconds", perAgent, 1, 86400),
		number("updates.advisory_check_interval_hours", global, 1, 168),
		number("updates.advisory_stale_after_hours", global, 1, 720),
		number("quarantine.quota_gib_per_agent", perAgent, 1, 10000),
		{Name: "quarantine.auto_enabled", Kind: "boolean", Scopes: []Scope{Target}},
		{Name: "storage.quota_warning_percentages", Kind: "percent_pair", Scopes: global},
		number("storage.minimum_disk_headroom_gib", perAgent, 1, 1000),
		number("storage.minimum_disk_headroom_percent", perAgent, 1, 90),
		number("storage.scan_detail_retention_days", global, 1, 3650),
		number("storage.operational_log_retention_days", global, 1, 3650),
		number("storage.audit_retention_days", global, 1, 3650),
		{Name: "backup.destination", Kind: "backup_path", Scopes: global, private: true},
		{Name: "backup.enabled", Kind: "boolean", Scopes: global},
		number("backup.interval_hours_after_setup", global, 1, 720),
		number("backup.retain_successful_snapshots", global, 1, 365),
	}
	applied := map[string]bool{
		"ui.timezone":                            true,
		"scan.full_scan_concurrency_per_agent":   true,
		"scan.file_worker_concurrency_per_agent": true,
		"scan.worker_cpu_percent_of_one_core":    true,
		"scan.worker_memory_total_mib":           true,
		"scan.max_content_file_mib":              true,
		"scan.archive_total_expanded_mib":        true,
		"scan.archive_max_entries":               true,
		"scan.archive_max_depth":                 true,
		"scan.per_file_timeout_seconds":          true,
		"scan.file_stability_seconds":            true,
		"scan.reconciliation_interval_hours":     true,
		"scan.exclude_paths":                     true,
		"agent.stale_after_seconds":              true,
		"agent.heartbeat_seconds":                true,
		"agent.offline_spool_quota_mib":          true,
		"agent.retry_max_attempts":               true,
		"agent.retry_initial_seconds":            true,
		"agent.retry_max_seconds":                true,
		"updates.advisory_check_interval_hours":  true,
		"updates.advisory_stale_after_hours":     true,
		"storage.scan_detail_retention_days":     true,
		"storage.operational_log_retention_days": true,
		"storage.quota_warning_percentages":      true,
		"storage.audit_retention_days":           true,
		"backup.destination":                     true,
		"backup.enabled":                         true,
		"backup.interval_hours_after_setup":      true,
		"backup.retain_successful_snapshots":     true,
		"quarantine.quota_gib_per_agent":         true,
		"quarantine.auto_enabled":                true,
		"storage.minimum_disk_headroom_gib":      true,
		"storage.minimum_disk_headroom_percent":  true,
	}
	for i := range fields {
		if applied[fields[i].Name] {
			fields[i].Runtime = RuntimeApplied
		} else {
			fields[i].Runtime = RuntimePending
		}
	}
	var source map[string]json.RawMessage
	if err := json.Unmarshal([]byte(defaults.Example()), &source); err != nil {
		return nil, err
	}
	s := &Schema{Fields: fields, Fixed: Values{}, byName: make(map[string]Field), builtIn: Values{}}
	for section, encoded := range source {
		var entries Values
		if len(encoded) == 0 || encoded[0] != '{' {
			continue
		}
		if err := json.Unmarshal(encoded, &entries); err != nil {
			return nil, err
		}
		for name, value := range entries {
			s.Fixed[section+"."+name] = value
		}
	}
	for i := range s.Fields {
		field := &s.Fields[i]
		encoded, ok := s.Fixed[field.Name]
		if !ok {
			return nil, fmt.Errorf("missing product default for %s", field.Name)
		}
		value, err := normalize(*field, encoded)
		if err != nil {
			return nil, fmt.Errorf("invalid product default for %s", field.Name)
		}
		field.Default = value
		s.builtIn[field.Name] = value
		s.byName[field.Name] = *field
		delete(s.Fixed, field.Name)
	}
	encoded, err := json.Marshal(merge(s.Fixed, s.builtIn))
	if err != nil {
		return nil, err
	}
	s.digest = sha256.Sum256(encoded)
	return s, validateEffective(s.builtIn)
}

func (s *Schema) normalize(scope Scope, values Values) (Values, error) {
	if values == nil || len(values) > len(s.Fields) {
		return nil, ErrInvalid
	}
	normalized := make(Values, len(values))
	for name, encoded := range values {
		field, ok := s.byName[name]
		if !ok || !supports(field.Scopes, scope) {
			if name == "backup.enabled" && bytes.Equal(bytes.TrimSpace(encoded), []byte("true")) {
				return nil, ErrBackup
			}
			return nil, ErrInvalid
		}
		value, err := normalize(field, encoded)
		if err != nil {
			return nil, fmt.Errorf("%w: %s", ErrInvalid, field.Name)
		}
		normalized[name] = value
	}
	return normalized, nil
}

func supports(scopes []Scope, scope Scope) bool {
	for _, allowed := range scopes {
		if allowed == scope {
			return true
		}
	}
	return false
}

func normalize(field Field, raw json.RawMessage) (json.RawMessage, error) {
	raw = bytes.TrimSpace(raw)
	if bytes.Equal(raw, []byte("null")) {
		if field.Kind == "backup_path" {
			return json.RawMessage("null"), nil
		}
		return nil, ErrInvalid
	}
	switch field.Kind {
	case "boolean":
		var value bool
		if json.Unmarshal(raw, &value) != nil {
			return nil, ErrInvalid
		}
		return json.Marshal(value)
	case "integer":
		var value int
		if json.Unmarshal(raw, &value) != nil || value < *field.Min || value > *field.Max {
			return nil, ErrInvalid
		}
		return json.Marshal(value)
	case "percent_pair":
		var values []int
		if json.Unmarshal(raw, &values) != nil || len(values) != 2 || values[0] < 1 || values[1] > 99 || values[0] >= values[1] {
			return nil, ErrInvalid
		}
		return json.Marshal(values)
	case "timezone":
		var value string
		if json.Unmarshal(raw, &value) != nil || len(value) > 64 || (value != "UTC" && !strings.Contains(value, "/")) {
			return nil, ErrInvalid
		}
		if _, err := time.LoadLocation(value); err != nil {
			return nil, ErrInvalid
		}
		return json.Marshal(value)
	case "backup_path":
		var value string
		if json.Unmarshal(raw, &value) != nil || !strings.HasPrefix(value, "/") || value == "/" || !safePath(value) {
			return nil, ErrInvalid
		}
		return json.Marshal(value)
	case "relative_paths":
		var values []string
		if json.Unmarshal(raw, &values) != nil || len(values) > 64 {
			return nil, ErrInvalid
		}
		seen := make(map[string]bool, len(values))
		for _, value := range values {
			if !safePath(value) || strings.HasPrefix(value, "/") || seen[value] {
				return nil, ErrInvalid
			}
			seen[value] = true
		}
		return json.Marshal(values)
	}
	return nil, ErrInvalid
}

func safePath(value string) bool {
	return value != "" && len(value) <= 512 && value != "." && value != ".." &&
		!strings.HasPrefix(value, "../") && path.Clean(value) == value &&
		!strings.ContainsAny(value, "\\:\x00\r\n\t")
}

func merge(layers ...Values) Values {
	result := Values{}
	for _, layer := range layers {
		for key, value := range layer {
			result[key] = value
		}
	}
	return result
}

func validateEffective(values Values) error {
	number := func(name string) int {
		var value int
		_ = json.Unmarshal(values[name], &value)
		return value
	}
	switch {
	case number("agent.stale_after_seconds") < 2*number("agent.heartbeat_seconds"):
		return fmt.Errorf("%w: agent.stale_after_seconds", ErrInvalid)
	case number("agent.retry_initial_seconds") > number("agent.retry_max_seconds"):
		return fmt.Errorf("%w: agent.retry_max_seconds", ErrInvalid)
	case number("updates.advisory_stale_after_hours") < number("updates.advisory_check_interval_hours"):
		return fmt.Errorf("%w: updates.advisory_stale_after_hours", ErrInvalid)
	}
	return nil
}
