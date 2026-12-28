package agents

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
)

const testAgentID = "00000000-0000-4000-8000-000000000001"

func validComponent() agentlink.Component {
	return agentlink.Component{
		Ecosystem: "npm", Name: "left-pad", Version: "1.3.0",
		Source: "declared", Location: "package-lock.json", Kind: "direct",
	}
}

func validInventoryReport() agentlink.InventoryReport {
	return agentlink.InventoryReport{
		ID:            "00000000-0000-4000-8000-000000000002",
		TargetVersion: 1,
		ObservedAt:    time.Now().UTC(),
		Inventory: agentlink.Inventory{
			Coverage:   "complete",
			Issues:     []string{},
			Components: []agentlink.Component{validComponent()},
		},
	}
}

func baselineObservation() agentlink.FileObservation {
	return agentlink.FileObservation{
		Path:       "docs/readme.txt",
		ObservedAt: time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC),
		Coverage:   "complete",
		Findings:   []agentlink.ScanFinding{},
	}
}

func validFinding() agentlink.ScanFinding {
	return agentlink.ScanFinding{
		RuleID: "rule.one-1", RuleVersion: "1.2.3",
		Category: "malware", Severity: "high", Confidence: "high", Line: 1, Member: 0,
	}
}

func intPointer(value int) *int { return &value }

func int64Pointer(value int64) *int64 { return &value }

func TestValidInventory(t *testing.T) {
	if !validInventory(validInventoryReport()) {
		t.Fatal("validInventory rejected baseline report")
	}
	cases := []struct {
		name   string
		mutate func(*agentlink.InventoryReport)
		want   bool
	}{
		{"complete with issue", func(r *agentlink.InventoryReport) { r.Issues = []string{"metadata_limit"} }, false},
		{"partial without issue", func(r *agentlink.InventoryReport) { r.Coverage = "partial" }, false},
		{"partial with issue", func(r *agentlink.InventoryReport) {
			r.Coverage = "partial"
			r.Issues = []string{"metadata_limit"}
		}, true},
		{"failed with component", func(r *agentlink.InventoryReport) {
			r.Coverage = "failed"
			r.Issues = []string{"inventory_unavailable"}
		}, false},
		{"failed without component", func(r *agentlink.InventoryReport) {
			r.Coverage = "failed"
			r.Issues = []string{"inventory_unavailable"}
			r.Components = nil
		}, true},
		{"unknown coverage", func(r *agentlink.InventoryReport) { r.Coverage = "unknown" }, false},
		{"invalid id", func(r *agentlink.InventoryReport) { r.ID = "bad" }, false},
		{"zero target version", func(r *agentlink.InventoryReport) { r.TargetVersion = 0 }, false},
		{"negative target version", func(r *agentlink.InventoryReport) { r.TargetVersion = -1 }, false},
		{"target version overflow", func(r *agentlink.InventoryReport) { r.TargetVersion = math.MaxInt32 + 1 }, false},
		{"old observation", func(r *agentlink.InventoryReport) { r.ObservedAt = time.Date(1999, 12, 31, 0, 0, 0, 0, time.UTC) }, false},
		{"future observation", func(r *agentlink.InventoryReport) { r.ObservedAt = time.Now().Add(10 * time.Minute) }, false},
		{"too many issues", func(r *agentlink.InventoryReport) {
			r.Coverage = "partial"
			r.Issues = make([]string, 33)
			for i := range r.Issues {
				r.Issues[i] = "metadata_limit"
			}
		}, false},
		{"invalid component", func(r *agentlink.InventoryReport) { r.Components[0].Version = "not-semver" }, false},
		{"duplicate component", func(r *agentlink.InventoryReport) {
			duplicate := r.Components[0]
			duplicate.Kind = "transitive"
			r.Components = append(r.Components, duplicate)
		}, false},
		{"invalid issue", func(r *agentlink.InventoryReport) {
			r.Coverage = "partial"
			r.Issues = []string{"unknown_issue"}
		}, false},
		{"duplicate issue", func(r *agentlink.InventoryReport) {
			r.Coverage = "partial"
			r.Issues = []string{"metadata_limit", "metadata_limit"}
		}, false},
		{"too many components", func(r *agentlink.InventoryReport) {
			r.Components = make([]agentlink.Component, agentlink.MaxInventoryComponents+1)
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := validInventoryReport()
			tc.mutate(&report)
			if got := validInventory(report); got != tc.want {
				t.Fatalf("validInventory() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestValidObservation(t *testing.T) {
	if !validObservation(baselineObservation()) {
		t.Fatal("validObservation rejected baseline observation")
	}
	withFinding := baselineObservation()
	withFinding.Findings = []agentlink.ScanFinding{validFinding()}
	if !validObservation(withFinding) {
		t.Fatal("validObservation rejected valid finding")
	}
	for _, coverage := range []string{"complete", "partial", "skipped", "failed", "missing"} {
		item := baselineObservation()
		item.Coverage = coverage
		if !validObservation(item) {
			t.Errorf("validObservation rejected coverage %q", coverage)
		}
	}
	cases := []struct {
		name   string
		mutate func(*agentlink.FileObservation)
	}{
		{"absolute path", func(o *agentlink.FileObservation) { o.Path = "/etc/passwd" }},
		{"parent path", func(o *agentlink.FileObservation) { o.Path = "../secret" }},
		{"zero time", func(o *agentlink.FileObservation) { o.ObservedAt = time.Time{} }},
		{"old time", func(o *agentlink.FileObservation) { o.ObservedAt = time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC) }},
		{"future year", func(o *agentlink.FileObservation) { o.ObservedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }},
		{"bad coverage", func(o *agentlink.FileObservation) { o.Coverage = "unknown" }},
		{"bad reason", func(o *agentlink.FileObservation) { o.Reason = "Bad-Reason" }},
		{"missing with findings", func(o *agentlink.FileObservation) {
			o.Coverage = "missing"
			o.Findings = []agentlink.ScanFinding{validFinding()}
		}},
		{"too many findings", func(o *agentlink.FileObservation) {
			o.Findings = make([]agentlink.ScanFinding, 13)
			for i := range o.Findings {
				o.Findings[i] = validFinding()
			}
		}},
		{"bad rule id", func(o *agentlink.FileObservation) {
			o.Findings = []agentlink.ScanFinding{validFinding()}
			o.Findings[0].RuleID = "Bad Rule"
		}},
		{"bad rule version", func(o *agentlink.FileObservation) {
			o.Findings = []agentlink.ScanFinding{validFinding()}
			o.Findings[0].RuleVersion = "1.2"
		}},
		{"bad category", func(o *agentlink.FileObservation) {
			o.Findings = []agentlink.ScanFinding{validFinding()}
			o.Findings[0].Category = "other"
		}},
		{"bad severity", func(o *agentlink.FileObservation) {
			o.Findings = []agentlink.ScanFinding{validFinding()}
			o.Findings[0].Severity = "info"
		}},
		{"bad confidence", func(o *agentlink.FileObservation) {
			o.Findings = []agentlink.ScanFinding{validFinding()}
			o.Findings[0].Confidence = "critical"
		}},
		{"negative line", func(o *agentlink.FileObservation) {
			o.Findings = []agentlink.ScanFinding{validFinding()}
			o.Findings[0].Line = -1
		}},
		{"negative member", func(o *agentlink.FileObservation) {
			o.Findings = []agentlink.ScanFinding{validFinding()}
			o.Findings[0].Member = -1
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			item := baselineObservation()
			tc.mutate(&item)
			if validObservation(item) {
				t.Fatal("validObservation accepted invalid observation")
			}
		})
	}
	reason := baselineObservation()
	reason.Reason = "metadata_changed"
	if !validObservation(reason) {
		t.Fatal("validObservation rejected valid reason")
	}
}

func TestValidMetricsAndIdentifier(t *testing.T) {
	if !validMetrics(nil) {
		t.Fatal("validMetrics(nil) = false")
	}
	if !validMetrics(&agentlink.AgentMetrics{}) {
		t.Fatal("validMetrics(empty) = false")
	}
	if !validMetrics(&agentlink.AgentMetrics{
		CPUPercent: intPointer(0), MemoryUsedPercent: intPointer(100),
		DiskFreeBytes: int64Pointer(0), LocalBacklog: int64Pointer(agentlink.SequenceMax),
	}) {
		t.Fatal("validMetrics rejected boundary values")
	}
	invalid := []*agentlink.AgentMetrics{
		{CPUPercent: intPointer(-1)},
		{CPUPercent: intPointer(101)},
		{MemoryUsedPercent: intPointer(-1)},
		{MemoryUsedPercent: intPointer(101)},
		{DiskFreeBytes: int64Pointer(-1)},
		{DiskFreeBytes: int64Pointer(agentlink.SequenceMax + 1)},
		{LocalBacklog: int64Pointer(-1)},
		{LocalBacklog: int64Pointer(agentlink.SequenceMax + 1)},
	}
	for _, metrics := range invalid {
		if validMetrics(metrics) {
			t.Errorf("validMetrics accepted %#v", metrics)
		}
	}
	for _, value := range []string{"1.2.3", "agent_1", "A.b+c-d", strings.Repeat("a", 64)} {
		if !identifier.MatchString(value) {
			t.Errorf("identifier rejected %q", value)
		}
	}
	for _, value := range []string{"", "-start", ".start", "has space", "slash/name", strings.Repeat("a", 65)} {
		if identifier.MatchString(value) {
			t.Errorf("identifier accepted %q", value)
		}
	}
}

func TestPKILifecycle(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "pki")
	if err := GeneratePKI(directory); err != nil {
		t.Fatalf("GeneratePKI() error = %v", err)
	}
	if err := GeneratePKI(directory); err == nil {
		t.Fatal("GeneratePKI() overwrote existing directory")
	}
	for _, name := range []string{caCertificateFile, caKeyFile, installationFile} {
		info, err := os.Stat(filepath.Join(directory, name))
		if err != nil || !info.Mode().IsRegular() {
			t.Fatalf("PKI file %s missing or not regular: %v", name, err)
		}
	}
	authority, err := LoadAuthority(directory)
	if err != nil {
		t.Fatalf("LoadAuthority() error = %v", err)
	}
	if len(authority.fingerprint()) != 32 {
		t.Fatalf("fingerprint length = %d", len(authority.fingerprint()))
	}
	if got := certificateFingerprint(authority.certificate); string(got) != string(authority.fingerprint()) {
		t.Fatal("certificateFingerprint does not match authority fingerprint")
	}
	if authority.ClientRoots() == nil {
		t.Fatal("ClientRoots() returned nil")
	}
	signer, err := InstallationSigner(directory)
	if err != nil {
		t.Fatalf("InstallationSigner() error = %v", err)
	}
	public, err := InstallationPublicKey(directory)
	if err != nil {
		t.Fatalf("InstallationPublicKey() error = %v", err)
	}
	if !public.Equal(signer.Public()) {
		t.Fatal("InstallationPublicKey does not match signer")
	}

	agentPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert, err := authority.issue(testAgentID, agentPublic, now)
	if err != nil {
		t.Fatalf("issue() error = %v", err)
	}
	if cert.Subject.CommonName != testAgentID {
		t.Fatalf("certificate CN = %q", cert.Subject.CommonName)
	}
	if cert.CheckSignatureFrom(authority.certificate) != nil {
		t.Fatal("issued certificate is not signed by CA")
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("ExtKeyUsage = %#v", cert.ExtKeyUsage)
	}
	if cert.NotAfter.After(now.Add(30*24*time.Hour)) || !cert.NotAfter.After(now) {
		t.Fatalf("NotAfter = %v", cert.NotAfter)
	}
	envelope := authority.envelope(testAgentID, cert)
	if envelope.AgentID != testAgentID || envelope.PEM == "" || envelope.CA == "" || !envelope.ExpiresAt.Equal(cert.NotAfter) {
		t.Fatalf("envelope = %#v", envelope)
	}
	if parsed, err := agentlink.ParseCertificate(envelope.PEM); err != nil || parsed.Subject.CommonName != testAgentID {
		t.Fatalf("envelope certificate invalid: %v", err)
	}

	expiring := *authority
	expiring.certificate = &x509.Certificate{NotAfter: now.Add(agentlink.RenewBefore)}
	if _, err := expiring.issue(testAgentID, agentPublic, now); err == nil {
		t.Fatal("issue() accepted CA expiring within renewal window")
	}

	if _, err := LoadAuthority(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("LoadAuthority accepted missing directory")
	}
	if err := os.WriteFile(filepath.Join(directory, caCertificateFile), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAuthority(directory); err == nil {
		t.Fatal("LoadAuthority accepted corrupted CA certificate")
	}
	if _, err := loadPrivate(filepath.Join(directory, "missing.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("loadPrivate(missing) error = %v", err)
	}
}
