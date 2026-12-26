package config

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func rawValue(value any) json.RawMessage {
	data, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return data
}

func fieldByName(t *testing.T, schema *Schema, name string) Field {
	t.Helper()
	field, ok := schema.byName[name]
	if !ok {
		t.Fatalf("field %q not found", name)
	}
	return field
}

func TestNewSchemaRuntimeStatusesAndDefaults(t *testing.T) {
	schema, err := NewSchema()
	if err != nil {
		t.Fatalf("NewSchema() error = %v", err)
	}
	if len(schema.Fields) != 33 {
		t.Fatalf("field count = %d, want 33", len(schema.Fields))
	}
	counts := map[string]int{}
	for _, field := range schema.Fields {
		switch field.Runtime {
		case RuntimeApplied, RuntimePartial, RuntimePending:
			counts[field.Runtime]++
		default:
			t.Fatalf("field %q has invalid runtime status %q", field.Name, field.Runtime)
		}
		if schema.byName[field.Name].Runtime != field.Runtime {
			t.Fatalf("byName runtime mismatch for %s", field.Name)
		}
		if len(field.Default) == 0 {
			t.Fatalf("field %q missing normalized default", field.Name)
		}
	}
	if counts[RuntimeApplied] != 33 || counts[RuntimePartial] != 0 || counts[RuntimePending] != 0 {
		t.Fatalf("runtime counts = %#v, want 33 applied, 0 partial, 0 pending", counts)
	}
	want := map[string]string{
		"ui.timezone":                            RuntimeApplied,
		"scan.worker_cpu_percent_of_one_core":    RuntimeApplied,
		"scan.file_worker_concurrency_per_agent": RuntimeApplied,
		"scan.full_scan_concurrency_per_agent":   RuntimeApplied,
		"agent.heartbeat_seconds":                RuntimeApplied,
		"agent.offline_spool_quota_mib":          RuntimeApplied,
		"agent.stale_after_seconds":              RuntimeApplied,
		"agent.retry_max_attempts":               RuntimeApplied,
		"agent.retry_initial_seconds":            RuntimeApplied,
		"agent.retry_max_seconds":                RuntimeApplied,
		"quarantine.auto_enabled":                RuntimeApplied,
		"storage.audit_retention_days":           RuntimeApplied,
		"storage.scan_detail_retention_days":     RuntimeApplied,
		"storage.operational_log_retention_days": RuntimeApplied,
		"storage.quota_warning_percentages":      RuntimeApplied,
		"backup.destination":                     RuntimeApplied,
		"backup.enabled":                         RuntimeApplied,
		"backup.interval_hours_after_setup":      RuntimeApplied,
		"backup.retain_successful_snapshots":     RuntimeApplied,
	}
	for name, runtime := range want {
		if got := fieldByName(t, schema, name).Runtime; got != runtime {
			t.Errorf("%s runtime = %q, want %q", name, got, runtime)
		}
	}
	if got := string(fieldByName(t, schema, "ui.timezone").Default); got != `"Asia/Jakarta"` {
		t.Errorf("timezone default = %s", got)
	}
	if got := string(fieldByName(t, schema, "scan.worker_cpu_percent_of_one_core").Default); got != `50` {
		t.Errorf("worker CPU default = %s", got)
	}
	if got := string(fieldByName(t, schema, "storage.quota_warning_percentages").Default); got != `[80,95]` {
		t.Errorf("quota warning default = %s", got)
	}
	if got := string(fieldByName(t, schema, "scan.exclude_paths").Default); got != `[]` {
		t.Errorf("exclude paths default = %s", got)
	}
	if got := string(fieldByName(t, schema, "backup.destination").Default); got != `null` {
		t.Errorf("backup destination default = %s", got)
	}
	if _, ok := schema.Fixed["ui.timezone"]; ok {
		t.Error("schema field leaked into fixed values")
	}
	if got := string(fieldByName(t, schema, "backup.enabled").Default); got != "false" {
		t.Errorf("backup enabled default = %s", got)
	}
	if _, ok := schema.Fixed["backup.enabled"]; ok {
		t.Error("backup.enabled field leaked into fixed values")
	}
	encoded, err := json.Marshal(fieldByName(t, schema, "ui.timezone"))
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := json.Unmarshal(encoded, &object); err != nil {
		t.Fatal(err)
	}
	if object["runtime"] != RuntimeApplied {
		t.Fatalf("marshaled runtime = %v, want %q", object["runtime"], RuntimeApplied)
	}
}

func TestSchemaNormalize(t *testing.T) {
	schema, err := NewSchema()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		field   string
		input   json.RawMessage
		want    string
		wantErr error
	}{
		{"boolean true", "quarantine.auto_enabled", rawValue(true), "true", nil},
		{"boolean false", "quarantine.auto_enabled", rawValue(false), "false", nil},
		{"boolean string", "quarantine.auto_enabled", rawValue("true"), "", ErrInvalid},
		{"boolean null", "quarantine.auto_enabled", rawValue(nil), "", ErrInvalid},
		{"integer minimum", "scan.full_scan_concurrency_per_agent", rawValue(1), "1", nil},
		{"integer maximum", "scan.full_scan_concurrency_per_agent", rawValue(16), "16", nil},
		{"integer below minimum", "scan.full_scan_concurrency_per_agent", rawValue(0), "", ErrInvalid},
		{"integer above maximum", "scan.full_scan_concurrency_per_agent", rawValue(17), "", ErrInvalid},
		{"integer float", "scan.full_scan_concurrency_per_agent", rawValue(1.5), "", ErrInvalid},
		{"integer string", "scan.full_scan_concurrency_per_agent", rawValue("10"), "", ErrInvalid},
		{"percent valid", "storage.quota_warning_percentages", rawValue([]int{80, 95}), "[80,95]", nil},
		{"percent boundary", "storage.quota_warning_percentages", rawValue([]int{1, 99}), "[1,99]", nil},
		{"percent order", "storage.quota_warning_percentages", rawValue([]int{90, 80}), "", ErrInvalid},
		{"percent equal", "storage.quota_warning_percentages", rawValue([]int{80, 80}), "", ErrInvalid},
		{"percent low", "storage.quota_warning_percentages", rawValue([]int{0, 99}), "", ErrInvalid},
		{"percent high", "storage.quota_warning_percentages", rawValue([]int{1, 100}), "", ErrInvalid},
		{"percent short", "storage.quota_warning_percentages", rawValue([]int{80}), "", ErrInvalid},
		{"percent long", "storage.quota_warning_percentages", rawValue([]int{80, 90, 95}), "", ErrInvalid},
		{"timezone UTC", "ui.timezone", rawValue("UTC"), `"UTC"`, nil},
		{"timezone regional", "ui.timezone", rawValue("Asia/Jakarta"), `"Asia/Jakarta"`, nil},
		{"timezone invalid format", "ui.timezone", rawValue("UTC+7"), "", ErrInvalid},
		{"timezone unknown", "ui.timezone", rawValue("Mars/Olympus"), "", ErrInvalid},
		{"timezone too long", "ui.timezone", rawValue(strings.Repeat("a", 65)), "", ErrInvalid},
		{"timezone number", "ui.timezone", rawValue(7), "", ErrInvalid},
		{"backup path", "backup.destination", rawValue("/var/backups/heemal"), `"/var/backups/heemal"`, nil},
		{"backup path null", "backup.destination", rawValue(nil), "null", nil},
		{"backup path root", "backup.destination", rawValue("/"), "", ErrInvalid},
		{"backup path relative", "backup.destination", rawValue("var/backups"), "", ErrInvalid},
		{"backup path traversal", "backup.destination", rawValue("/var/../etc"), "", ErrInvalid},
		{"backup path colon", "backup.destination", rawValue("/var/back:up"), "", ErrInvalid},
		{"backup path backslash", "backup.destination", rawValue(`/var/back\up`), "", ErrInvalid},
		{"backup path control", "backup.destination", rawValue("/var/back\nup"), "", ErrInvalid},
		{"backup path too long", "backup.destination", rawValue("/" + strings.Repeat("a", 512)), "", ErrInvalid},
		{"paths empty", "scan.exclude_paths", rawValue([]string{}), "[]", nil},
		{"paths valid", "scan.exclude_paths", rawValue([]string{"cache", "vendor/bin"}), `["cache","vendor/bin"]`, nil},
		{"paths null", "scan.exclude_paths", rawValue(nil), "", ErrInvalid},
		{"paths duplicate", "scan.exclude_paths", rawValue([]string{"cache", "cache"}), "", ErrInvalid},
		{"paths absolute", "scan.exclude_paths", rawValue([]string{"/etc"}), "", ErrInvalid},
		{"paths parent", "scan.exclude_paths", rawValue([]string{"../secret"}), "", ErrInvalid},
		{"paths current", "scan.exclude_paths", rawValue([]string{"."}), "", ErrInvalid},
		{"paths backslash", "scan.exclude_paths", rawValue([]string{`a\b`}), "", ErrInvalid},
		{"paths colon", "scan.exclude_paths", rawValue([]string{"a:b"}), "", ErrInvalid},
		{"paths control", "scan.exclude_paths", rawValue([]string{"a\tb"}), "", ErrInvalid},
		{"paths too many", "scan.exclude_paths", rawValue(make([]string, 65)), "", ErrInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			field := fieldByName(t, schema, tc.field)
			got, err := normalize(field, tc.input)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("normalize() error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("normalize() error = %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("normalize() = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestSchemaNormalizeScopeAndBackupGate(t *testing.T) {
	schema, err := NewSchema()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := schema.normalize(Global, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil values error = %v, want ErrInvalid", err)
	}
	empty, err := schema.normalize(Global, Values{})
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty values = %v, %v", empty, err)
	}
	if _, err := schema.normalize(Global, Values{"unknown.field": rawValue(true)}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown field error = %v, want ErrInvalid", err)
	}
	if got, err := schema.normalize(Global, Values{"backup.enabled": rawValue(false)}); err != nil || string(got["backup.enabled"]) != "false" {
		t.Fatalf("backup.enabled=false = %v, %v", got, err)
	}
	if got, err := schema.normalize(Global, Values{"backup.enabled": rawValue(true)}); err != nil || string(got["backup.enabled"]) != "true" {
		t.Fatalf("backup.enabled=true normalize = %v, %v", got, err)
	}
	if _, err := schema.normalize(Global, Values{"quarantine.auto_enabled": rawValue(true)}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("scope mismatch error = %v, want ErrInvalid", err)
	}
	if got, err := schema.normalize(Target, Values{"quarantine.auto_enabled": rawValue(true)}); err != nil || string(got["quarantine.auto_enabled"]) != "true" {
		t.Fatalf("target boolean = %v, %v", got, err)
	}
	if _, err := schema.normalize(Global, Values{"scan.max_content_file_mib": rawValue(0)}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid field value error = %v, want ErrInvalid", err)
	}
	tooMany := Values{}
	for index := range 33 {
		tooMany[string(rune('a'+index%26))+strings.Repeat("x", index/26)] = rawValue(index)
	}
	if _, err := schema.normalize(Global, tooMany); !errors.Is(err, ErrInvalid) {
		t.Fatalf("too many values error = %v, want ErrInvalid", err)
	}
}

func TestValidateEffective(t *testing.T) {
	schema, err := NewSchema()
	if err != nil {
		t.Fatal(err)
	}
	if err := validateEffective(schema.builtIn); err != nil {
		t.Fatalf("default effective values invalid: %v", err)
	}
	cases := []struct {
		name      string
		overrides Values
		wantField string
	}{
		{
			name:      "stale below twice heartbeat",
			overrides: Values{"agent.heartbeat_seconds": rawValue(100), "agent.stale_after_seconds": rawValue(199)},
			wantField: "agent.stale_after_seconds",
		},
		{
			name:      "retry initial above maximum",
			overrides: Values{"agent.retry_initial_seconds": rawValue(301), "agent.retry_max_seconds": rawValue(300)},
			wantField: "agent.retry_max_seconds",
		},
		{
			name:      "advisory stale below interval",
			overrides: Values{"updates.advisory_check_interval_hours": rawValue(24), "updates.advisory_stale_after_hours": rawValue(23)},
			wantField: "updates.advisory_stale_after_hours",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateEffective(merge(schema.builtIn, tc.overrides))
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.wantField) {
				t.Fatalf("validateEffective() error = %v, want ErrInvalid mentioning %s", err, tc.wantField)
			}
		})
	}
	validCases := []Values{
		{"agent.heartbeat_seconds": rawValue(100), "agent.stale_after_seconds": rawValue(200)},
		{"agent.retry_initial_seconds": rawValue(300), "agent.retry_max_seconds": rawValue(300)},
		{"updates.advisory_check_interval_hours": rawValue(24), "updates.advisory_stale_after_hours": rawValue(24)},
	}
	for index, overrides := range validCases {
		if err := validateEffective(merge(schema.builtIn, overrides)); err != nil {
			t.Errorf("valid case %d rejected: %v", index, err)
		}
	}
}

func TestValidateResourceAndVersion(t *testing.T) {
	const identifier = "01234567-89ab-4cde-8f01-23456789abcd"
	resources := []struct {
		resource Resource
		valid    bool
	}{
		{Resource{Scope: Global}, true},
		{Resource{Scope: Global, ID: identifier}, false},
		{Resource{Scope: Agent, ID: identifier}, true},
		{Resource{Scope: Target, ID: identifier}, true},
		{Resource{Scope: Agent}, false},
		{Resource{Scope: Target, ID: "not-a-uuid"}, false},
		{Resource{Scope: Agent, ID: strings.ToUpper(identifier)}, false},
		{Resource{Scope: Scope("other"), ID: identifier}, false},
	}
	for _, tc := range resources {
		err := validateResource(tc.resource)
		if tc.valid && err != nil {
			t.Errorf("validateResource(%#v) error = %v", tc.resource, err)
		}
		if !tc.valid && !errors.Is(err, ErrInvalid) {
			t.Errorf("validateResource(%#v) error = %v, want ErrInvalid", tc.resource, err)
		}
	}
	if !validVersion(strings.Repeat("ab", 32)) {
		t.Error("validVersion rejected 64 hex characters")
	}
	if !validVersion(strings.Repeat("AB", 32)) {
		t.Error("validVersion rejected uppercase hex")
	}
	for _, value := range []string{"", strings.Repeat("a", 63), strings.Repeat("a", 65), strings.Repeat("z", 64)} {
		if validVersion(value) {
			t.Errorf("validVersion(%q) = true, want false", value)
		}
	}
}

func TestRevisionLayeringAndVersion(t *testing.T) {
	schema, err := NewSchema()
	if err != nil {
		t.Fatal(err)
	}
	normalizeScope := func(scope Scope, values Values) Values {
		t.Helper()
		out, err := schema.normalize(scope, values)
		if err != nil {
			t.Fatalf("normalize(%s) error = %v", scope, err)
		}
		return out
	}
	globalValues := normalizeScope(Global, Values{
		"scan.max_content_file_mib": rawValue(50),
		"backup.destination":        rawValue("/var/backups/heemal"),
	})
	agentValues := normalizeScope(Agent, Values{
		"scan.max_content_file_mib":     rawValue(25),
		"scan.per_file_timeout_seconds": rawValue(30),
	})
	targetValues := normalizeScope(Target, Values{
		"scan.max_content_file_mib": rawValue(10),
	})
	const agentID = "11111111-1111-4111-8111-111111111111"
	const targetID = "22222222-2222-4222-8222-222222222222"
	tree := ancestry{
		global:         layer{revision: 2, values: globalValues},
		agent:          layer{revision: 3, values: agentValues},
		target:         layer{revision: 4, values: targetValues},
		agentID:        agentID,
		installationID: "33333333-3333-4333-8333-333333333333",
	}

	service := &Service{schema: schema}
	global := service.revision(Resource{Scope: Global}, tree)
	if global.Scope != Global || global.Revision != 2 || global.BackupState != "pending_verification" {
		t.Fatalf("global revision = %#v", global)
	}
	if !validVersion(global.Version) {
		t.Fatalf("global version %q is not a digest", global.Version)
	}
	if got := string(global.Inherited["scan.max_content_file_mib"]); got != "100" {
		t.Fatalf("global inherited max content = %s, want 100", got)
	}
	if got := string(global.Effective["scan.max_content_file_mib"]); got != "50" {
		t.Fatalf("global effective max content = %s, want 50", got)
	}
	if !reflect.DeepEqual(global.Overrides, globalValues) {
		t.Fatalf("global overrides = %#v, want %#v", global.Overrides, globalValues)
	}

	agent := service.revision(Resource{Scope: Agent, ID: agentID}, tree)
	if agent.Scope != Agent || agent.ID != agentID || agent.Revision != 3 {
		t.Fatalf("agent revision = %#v", agent)
	}
	if got := string(agent.Inherited["scan.max_content_file_mib"]); got != "50" {
		t.Fatalf("agent inherited max content = %s, want 50", got)
	}
	if got := string(agent.Effective["scan.max_content_file_mib"]); got != "25" {
		t.Fatalf("agent effective max content = %s, want 25", got)
	}
	if got := string(agent.Effective["scan.per_file_timeout_seconds"]); got != "30" {
		t.Fatalf("agent effective timeout = %s, want 30", got)
	}
	if !reflect.DeepEqual(agent.Overrides, agentValues) {
		t.Fatalf("agent overrides = %#v, want %#v", agent.Overrides, agentValues)
	}

	target := service.revision(Resource{Scope: Target, ID: targetID}, tree)
	if target.Scope != Target || target.ID != targetID || target.Revision != 4 {
		t.Fatalf("target revision = %#v", target)
	}
	if got := string(target.Inherited["scan.max_content_file_mib"]); got != "25" {
		t.Fatalf("target inherited max content = %s, want 25", got)
	}
	if got := string(target.Effective["scan.max_content_file_mib"]); got != "10" {
		t.Fatalf("target effective max content = %s, want 10", got)
	}
	if got := string(target.Effective["scan.per_file_timeout_seconds"]); got != "30" {
		t.Fatalf("target effective timeout = %s, want 30", got)
	}
	if target.BackupState != "pending_verification" {
		t.Fatalf("target backup state = %q", target.BackupState)
	}
	if !reflect.DeepEqual(target.Overrides, targetValues) {
		t.Fatalf("target overrides = %#v, want %#v", target.Overrides, targetValues)
	}

	if again := service.revision(Resource{Scope: Target, ID: targetID}, tree); again.Version != target.Version {
		t.Fatalf("version is not deterministic: %s != %s", again.Version, target.Version)
	}
	changed := tree
	changed.target.revision = 5
	if next := service.revision(Resource{Scope: Target, ID: targetID}, changed); next.Version == target.Version {
		t.Fatal("version did not change when target revision changed")
	}
	changed = tree
	changed.agentID = "44444444-4444-4444-8444-444444444444"
	if next := service.revision(Resource{Scope: Target, ID: targetID}, changed); next.Version == target.Version {
		t.Fatal("version did not change when agent changed")
	}

	global.Overrides["scan.max_content_file_mib"] = rawValue(999)
	if fresh := service.revision(Resource{Scope: Global}, tree); string(fresh.Overrides["scan.max_content_file_mib"]) != "50" {
		t.Fatal("revision returned a map aliasing stored layer")
	}

	clearTree := tree
	clearTree.global = layer{revision: 1, values: normalizeScope(Global, Values{"backup.destination": rawValue(nil)})}
	clearRevision := service.revision(Resource{Scope: Target, ID: targetID}, clearTree)
	if clearRevision.BackupState != "not_configured" {
		t.Fatalf("backup state with null destination = %q, want not_configured", clearRevision.BackupState)
	}
}
