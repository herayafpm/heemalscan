// Package advisories ingests versioned vulnerability data from fixed OSV ecosystem dumps.
package advisories

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/herayafpm/heemalscan/internal/inventory"
)

const maxArchiveBytes = 64 << 20
const MaxSourceArchiveBytes = 320 << 20
const maxExpandedBytes = 640 << 20
const maxRecordBytes = 4 << 20
const maxRecords = 60000
const maxNPMRecords = 350000

var (
	ErrInvalid   = errors.New("invalid advisory data")
	ErrTooLarge  = errors.New("advisory input too large")
	ErrSignature = errors.New("untrusted advisory signature")
	ErrConflict  = errors.New("advisory update in progress or superseded")
	ErrForbidden = errors.New("advisory access denied")
)

type Source struct {
	Name      string
	Ecosystem string
	URL       string
}

var sources = []Source{
	{Name: "osv-packagist", Ecosystem: "Packagist", URL: "https://storage.googleapis.com/osv-vulnerabilities/Packagist/all.zip"},
	{Name: "osv-pypi", Ecosystem: "PyPI", URL: "https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip"},
	{Name: "osv-npm", Ecosystem: "npm", URL: "https://storage.googleapis.com/osv-vulnerabilities/npm/all.zip"},
	{Name: "osv-go", Ecosystem: "Go", URL: "https://storage.googleapis.com/osv-vulnerabilities/Go/all.zip"},
	{Name: "osv-nuget", Ecosystem: "NuGet", URL: "https://storage.googleapis.com/osv-vulnerabilities/NuGet/all.zip"},
	{Name: "osv-crates", Ecosystem: "crates.io", URL: "https://storage.googleapis.com/osv-vulnerabilities/crates.io/all.zip"},
	{Name: "osv-maven", Ecosystem: "Maven", URL: "https://storage.googleapis.com/osv-vulnerabilities/Maven/all.zip"},
	{Name: "osv-rubygems", Ecosystem: "RubyGems", URL: "https://storage.googleapis.com/osv-vulnerabilities/RubyGems/all.zip"},
	{Name: "osv-swifturl", Ecosystem: "SwiftURL", URL: "https://storage.googleapis.com/osv-vulnerabilities/SwiftURL/all.zip"},
	{Name: "osv-pub", Ecosystem: "Pub", URL: "https://storage.googleapis.com/osv-vulnerabilities/Pub/all.zip"},
	{Name: "osv-hex", Ecosystem: "Hex", URL: "https://storage.googleapis.com/osv-vulnerabilities/Hex/all.zip"},
	{Name: ubuntuSource, Ecosystem: inventory.Ubuntu2604, URL: "https://security-metadata.canonical.com/oval/oci.com.ubuntu.resolute.usn.oval.xml.bz2"},
}

func SourceNames(includeImageOnly bool) []string {
	names := make([]string, 0, len(sources))
	for _, source := range sources {
		if includeImageOnly || source.Name != ubuntuSource {
			names = append(names, source.Name)
		}
	}
	return names
}

func (s Source) ArchiveLimit() int64 {
	if s.Name == ubuntuSource {
		return 8 << 20
	}
	if s.Name == "osv-npm" || s.Name == "osv-nuget" || s.Name == "osv-maven" || s.Name == "osv-crates" || s.Name == "osv-rubygems" {
		return MaxSourceArchiveBytes
	}
	return maxArchiveBytes
}

func Lookup(name string) (Source, bool) {
	for _, source := range sources {
		if name == source.Name {
			return source, true
		}
	}
	return Source{}, false
}

var (
	recordID      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	schemaVersion = regexp.MustCompile(`^1\.[0-9]{1,4}\.[0-9]{1,4}$`)
	pypiSeparator = regexp.MustCompile(`[-_.]+`)
)

type Severity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	PURL      string `json:"purl,omitempty"`
}

type Range struct {
	Type   string              `json:"type"`
	Repo   string              `json:"repo,omitempty"`
	Events []map[string]string `json:"events"`
}

type Affected struct {
	Package  Package    `json:"package"`
	Ranges   []Range    `json:"ranges,omitempty"`
	Versions []string   `json:"versions,omitempty"`
	Severity []Severity `json:"severity,omitempty"`
}

type Record struct {
	ID        string     `json:"id"`
	Modified  time.Time  `json:"modified"`
	Published *time.Time `json:"published,omitempty"`
	Withdrawn *time.Time `json:"withdrawn,omitempty"`
	Aliases   []string   `json:"aliases"`
	Summary   string     `json:"summary"`
	Severity  []Severity `json:"severity"`
	Affected  []Affected `json:"affected"`
}

func normalize(raw []byte, ecosystem string, expectedID string) (Record, error) {
	var wire struct {
		Schema string `json:"schema_version"`
		Record
	}
	if !utf8.Valid(raw) || json.Unmarshal(raw, &wire) != nil || !recordID.MatchString(wire.ID) || wire.ID != expectedID ||
		(wire.Schema != "" && !schemaVersion.MatchString(wire.Schema)) || wire.Modified.Year() < 1970 ||
		len(wire.Affected) > 2048 || len(wire.Aliases) > 1024 || !validSeverity(wire.Severity) {
		return Record{}, ErrInvalid
	}
	r := wire.Record
	r.Modified = r.Modified.UTC()
	r.Aliases = append([]string{}, r.Aliases...)
	// A malformed alias is not a reliable identity. The primary ID and affected data still apply.
	r.Aliases = slices.DeleteFunc(r.Aliases, func(alias string) bool { return !recordID.MatchString(alias) || alias == r.ID })
	slices.Sort(r.Aliases)
	r.Aliases = slices.Compact(r.Aliases)
	summary := strings.Join(strings.Fields(r.Summary), " ")
	summary = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, summary)
	if len(summary) > 4096 {
		n := 4096
		for !utf8.RuneStart(summary[n]) {
			n--
		}
		summary = summary[:n]
	}
	r.Summary = summary
	r.Affected = []Affected{}
	for _, affected := range wire.Affected {
		packageEcosystem := affected.Package.Ecosystem
		if packageEcosystem != ecosystem && !strings.HasPrefix(packageEcosystem, ecosystem+":") {
			continue
		}
		if !bounded(packageEcosystem, 512) || !validAffected(affected) {
			return Record{}, ErrInvalid
		}
		if packageEcosystem == "PyPI" {
			affected.Package.Name = strings.ToLower(pypiSeparator.ReplaceAllString(affected.Package.Name, "-"))
		} else if packageEcosystem == "NuGet" || packageEcosystem == "SwiftURL" {
			affected.Package.Name = strings.ToLower(affected.Package.Name)
		}
		r.Affected = append(r.Affected, affected)
	}
	if len(r.Affected) == 0 && r.Withdrawn == nil {
		return Record{}, ErrInvalid
	}
	if r.Severity == nil {
		r.Severity = []Severity{}
	}
	return r, nil
}

func bounded(value string, limit int) bool {
	return value != "" && strings.TrimSpace(value) == value && len(value) <= limit &&
		strings.IndexFunc(value, unicode.IsControl) == -1
}

func validSeverity(values []Severity) bool {
	if len(values) > 32 {
		return false
	}
	for _, value := range values {
		if !bounded(value.Type, 32) || !bounded(value.Score, 512) {
			return false
		}
	}
	return true
}

func validAffected(a Affected) bool {
	if !bounded(a.Package.Name, 512) || (a.Package.PURL != "" && !bounded(a.Package.PURL, 1024)) ||
		len(a.Versions) > 100000 || len(a.Ranges) > 1024 || !validSeverity(a.Severity) {
		return false
	}
	for _, version := range a.Versions {
		if !bounded(version, 512) {
			return false
		}
	}
	for _, r := range a.Ranges {
		if !slices.Contains([]string{"GIT", "SEMVER", "ECOSYSTEM"}, r.Type) ||
			(r.Repo != "" && !bounded(r.Repo, 2048)) || len(r.Events) == 0 || len(r.Events) > 8192 {
			return false
		}
		for _, e := range r.Events {
			if len(e) != 1 {
				return false
			}
			for name, version := range e {
				if !slices.Contains([]string{"introduced", "fixed", "last_affected", "limit"}, name) || !bounded(version, 512) {
					return false
				}
			}
		}
	}
	return true
}

type archive struct {
	entries []*zip.File
}

func openArchive(reader io.ReaderAt, size int64, source Source) (archive, error) {
	if size <= 0 || size > source.ArchiveLimit() {
		return archive{}, ErrTooLarge
	}
	view, err := zip.NewReader(reader, size)
	if err != nil || len(view.File) == 0 {
		return archive{}, ErrInvalid
	}
	limit := maxRecords
	if source.Name == "osv-npm" || source.Name == "osv-nuget" || source.Name == "osv-maven" || source.Name == "osv-crates" || source.Name == "osv-rubygems" {
		limit = maxNPMRecords
	}
	if len(view.File) > limit {
		return archive{}, ErrTooLarge
	}
	seen := make(map[string]bool, len(view.File))
	var expanded uint64
	for _, f := range view.File {
		id, ok := strings.CutSuffix(f.Name, ".json")
		if !ok || !recordID.MatchString(id) || !f.Mode().IsRegular() || f.Flags&1 != 0 || seen[id] {
			return archive{}, ErrInvalid
		}
		seen[id] = true
		if f.UncompressedSize64 > maxRecordBytes || f.UncompressedSize64 > maxExpandedBytes-expanded {
			return archive{}, ErrTooLarge
		}
		expanded += f.UncompressedSize64
	}
	return archive{entries: view.File}, nil
}

func readRecord(ctx context.Context, f *zip.File, source Source) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	body, err := f.Open()
	if err != nil {
		return Record{}, ErrInvalid
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, int64(f.UncompressedSize64)+1))
	if err != nil || uint64(len(data)) != f.UncompressedSize64 || len(bytes.TrimSpace(data)) == 0 {
		return Record{}, ErrInvalid
	}
	record, err := normalize(data, source.Ecosystem, strings.TrimSuffix(f.Name, ".json"))
	if err != nil {
		return Record{}, fmt.Errorf("%w (%s)", err, f.Name)
	}
	return record, nil
}
