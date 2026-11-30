package advisories

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

const sampleAdvisory = `{"id":"TEST-2026-1","modified":"2026-03-01T00:00:00Z","aliases":["CVE-2026-1234","CVE-2026-1234","TEST-2026-1,","TEST-2026-1"],"summary":"Metadata fixture","details":"local fixture details","affected":[{"package":{"ecosystem":"Packagist","name":"team/pkg"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.2.3"}]}]}]}`

func fixtureArchive(t *testing.T, records map[string]string) []byte {
	t.Helper()
	var data bytes.Buffer
	zipper := zip.NewWriter(&data)
	for name, contents := range records {
		file, err := zipper.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(file, contents); err != nil {
			t.Fatal(err)
		}
	}
	if err := zipper.Close(); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

func TestAdvisoryPackageVerifiesSignatureAndSource(t *testing.T) {
	ctx := context.Background()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	input := fixtureArchive(t, map[string]string{"TEST-2026-1.json": sampleAdvisory})
	var signed bytes.Buffer
	if err := WritePackage(ctx, &signed, bytes.NewReader(input), private, "osv-packagist", 5, time.Now()); err != nil {
		t.Fatal(err)
	}
	file := bytes.NewReader(signed.Bytes())
	manifest, _, err := readManifest(file, public)
	if err != nil || manifest.Serial != 5 || manifest.Source != "osv-packagist" {
		t.Fatalf("incorrect manifest: %+v %v", manifest, err)
	}
	pkg, _ := Lookup(manifest.Source)
	data, err := stageArchive(ctx, file, pkg.ArchiveLimit())
	if err != nil {
		t.Fatal(err)
	}
	defer data.close()
	if data.digest != manifest.SHA256 || data.size != manifest.ArchiveBytes {
		t.Fatal("signed package changed the archive")
	}
	a, err := openArchive(data.file, data.size, pkg)
	if err != nil {
		t.Fatal(err)
	}
	revision, err := readRecord(ctx, a.entries[0], pkg)
	if err != nil || len(revision.Aliases) != 1 || revision.Aliases[0] != "CVE-2026-1234" || revision.Affected[0].Ranges[0].Events[1]["fixed"] != "1.2.3" {
		t.Fatalf("advisory did not normalize: %+v %v", revision, err)
	}
	wrong, _, _ := ed25519.GenerateKey(nil)
	if _, _, err := readManifest(bytes.NewReader(signed.Bytes()), wrong); !errors.Is(err, ErrSignature) {
		t.Fatal("a different key was accepted")
	}
	if err := WritePackage(ctx, io.Discard, bytes.NewReader(input), private, "osv-pypi", 5, time.Now()); !errors.Is(err, ErrInvalid) {
		t.Fatal("packager accepted the wrong ecosystem")
	}
	drupal := strings.Replace(sampleAdvisory, `"ecosystem":"Packagist"`, `"ecosystem":"Packagist:https://packages.drupal.org/8"`, 1)
	if record, err := normalize([]byte(drupal), "Packagist", "TEST-2026-1"); err != nil || record.Affected[0].Package.Ecosystem == "Packagist" {
		t.Fatal("ecosystem repository qualifier was lost")
	}
}

func TestAdvisoryArchiveBoundaries(t *testing.T) {
	pkg, _ := Lookup("osv-packagist")
	npm, _ := Lookup("osv-npm")
	for name, contents := range map[string][]byte{
		"partial":   []byte("not an archive"),
		"traversal": fixtureArchive(t, map[string]string{"../TEST-2026-1.json": sampleAdvisory}),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := openArchive(bytes.NewReader(contents), int64(len(contents)), pkg); !errors.Is(err, ErrInvalid) {
				t.Fatalf("unexpected archive validation error: %v", err)
			}
		})
	}
	if _, err := openArchive(bytes.NewReader(nil), maxArchiveBytes+1, pkg); !errors.Is(err, ErrTooLarge) {
		t.Fatal("archive size limit was not enforced")
	}
	if _, err := openArchive(bytes.NewReader(nil), maxArchiveBytes+1, npm); !errors.Is(err, ErrInvalid) {
		t.Fatal("npm must have its own archive limit")
	}
	if _, err := openArchive(bytes.NewReader(nil), MaxSourceArchiveBytes+1, npm); !errors.Is(err, ErrTooLarge) {
		t.Fatal("npm archive size limit was not enforced")
	}
}
