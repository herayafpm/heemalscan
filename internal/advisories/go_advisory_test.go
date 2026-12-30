package advisories

import "testing"

func TestAdditionalOSVEcosystemSources(t *testing.T) {
	for name, ecosystem := range map[string]string{
		"osv-nuget": "NuGet", "osv-crates": "crates.io", "osv-maven": "Maven", "osv-rubygems": "RubyGems",
	} {
		source, ok := Lookup(name)
		if !ok || source.Ecosystem != ecosystem || source.ArchiveLimit() != MaxSourceArchiveBytes {
			t.Fatalf("unexpected source %s: %+v %v", name, source, ok)
		}
	}
	for name, ecosystem := range map[string]string{"osv-swifturl": "SwiftURL", "osv-pub": "Pub", "osv-hex": "Hex"} {
		source, ok := Lookup(name)
		if !ok || source.Ecosystem != ecosystem || source.ArchiveLimit() != maxArchiveBytes {
			t.Fatalf("unexpected source %s: %+v %v", name, source, ok)
		}
	}
	raw := `{"id":"NUGET-2026-1","modified":"2026-03-01T00:00:00Z","affected":[{"package":{"ecosystem":"NuGet","name":"Fixture.Pkg"},"versions":["1.0.0"]}]}`
	record, err := normalize([]byte(raw), "NuGet", "NUGET-2026-1")
	if err != nil || record.Affected[0].Package.Name != "fixture.pkg" {
		t.Fatalf("NuGet normalize = %+v, %v", record, err)
	}
	swift := `{"id":"SWIFT-2026-1","modified":"2026-03-01T00:00:00Z","affected":[{"package":{"ecosystem":"SwiftURL","name":"GitHub.com/Apple/Swift-NIO"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.65.1"}]}]}]}`
	if record, err = normalize([]byte(swift), "SwiftURL", "SWIFT-2026-1"); err != nil || record.Affected[0].Package.Name != "github.com/apple/swift-nio" {
		t.Fatalf("SwiftURL normalize = %+v, %v", record, err)
	}
}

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
