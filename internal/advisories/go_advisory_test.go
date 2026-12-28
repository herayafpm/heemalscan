package advisories

import "testing"

func TestGoAdvisorySource(t *testing.T) {
	source, ok := Lookup("osv-go")
	if !ok || source.Ecosystem != "Go" || source.URL != "https://storage.googleapis.com/osv-vulnerabilities/Go/all.zip" {
		t.Fatalf("unexpected Go source: %+v %v", source, ok)
	}
	raw := `{"id":"GO-2026-0001","modified":"2026-03-01T00:00:00Z","affected":[{"package":{"ecosystem":"Go","name":"github.com/alpha/beta"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.4.1"}]}]}]}`
	record, err := normalize([]byte(raw), "Go", "GO-2026-0001")
	if err != nil || len(record.Affected) != 1 || record.Affected[0].Package.Name != "github.com/alpha/beta" {
		t.Fatalf("Go advisory was not normalized: %+v %v", record, err)
	}
}
