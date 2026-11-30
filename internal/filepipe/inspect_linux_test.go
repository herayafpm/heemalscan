package filepipe

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"testing"
)

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestFileHashAndSizeBoundary(t *testing.T) {
	limits := Limits{FileMiB: 100, ExpandedMiB: 500, Entries: 10000, Depth: 5}
	input := []byte("<?php echo 'fixture';")
	result := Inspect(bytes.NewReader(input), int64(len(input)), limits)
	if result.Status != "inspected" || result.SHA256 != fmt.Sprintf("%x", sha256.Sum256(input)) {
		t.Fatalf("unexpected hash result %+v", result)
	}
	for _, length := range []int64{100*MiB - 1, 100 * MiB, 100*MiB + 1} {
		result := Inspect(io.LimitReader(zeroReader{}, length), length, limits)
		if length > 100*MiB {
			if result.Reason != "file_size_limit" || result.SHA256 != "" {
				t.Fatalf("oversized input read: %+v", result)
			}
		} else if result.Status != "inspected" || result.Size != length || result.SHA256 == "" {
			t.Fatalf("input %d bytes: %+v", length, result)
		}
	}
	result = Inspect(bytes.NewReader([]byte("changed")), 2, limits)
	if result.Reason != "file_changed" || result.SHA256 != "" {
		t.Fatalf("size race returned a hash: %+v", result)
	}
}

func TestArchiveInspections(t *testing.T) {
	nestedGzip := gzipFixture(t, tarFixture(t, "file.txt", tar.TypeReg, []byte("nested")))
	nestedZip := zipFixture(t, "nested.tgz", nestedGzip, 0)
	largeInner := zipFixture(t, "large.txt", make([]byte, 600*1024), 0)
	largeNested := zipFixture(t, "inner.zip", largeInner, 0)
	smallGzip := gzipFixture(t, []byte("text"))
	concatenated := append(append([]byte{}, smallGzip...), smallGzip...)
	invalidCRC := append([]byte{}, smallGzip...)
	invalidCRC[len(invalidCRC)-8] ^= 0xff
	for _, test := range []struct {
		name, status, reason string
		raw                  []byte
		entries, depth       int
	}{
		{"nested", "inspected", "", nestedZip, 3, 3},
		{"depth", "partial", "archive_depth_limit", nestedZip, 3, 2},
		{"disabled expansion", "partial", "archive_depth_limit", nestedZip, 3, 0},
		{"entries", "partial", "archive_entry_limit", concatenated, 1, 3},
		{"multistream", "inspected", "", concatenated, 2, 3},
		{"cumulative expansion", "partial", "archive_expansion_limit", largeNested, 3, 3},
		{"expansion exact", "inspected", "", gzipFixture(t, make([]byte, MiB)), 3, 3},
		{"expansion above", "partial", "archive_expansion_limit", gzipFixture(t, make([]byte, MiB+1)), 3, 3},
		{"traversal", "partial", "archive_unsafe_path", zipFixture(t, "../outside", []byte("sample"), 0), 3, 3},
		{"absolute directory", "partial", "archive_unsafe_path", tarFixture(t, "/", tar.TypeDir, nil), 3, 3},
		{"special", "unsupported", "archive_special_entry", tarFixture(t, "entry", tar.TypeSymlink, nil), 3, 3},
		{"encrypted", "unsupported", "archive_encrypted", zipFixture(t, "doc.txt", []byte("fixture"), 1), 3, 3},
		{"unsupported", "unsupported", "archive_unsupported", []byte("Rar!\x1a\x07"), 3, 3},
		{"bad crc", "partial", "archive_invalid", invalidCRC, 3, 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			limits := Limits{FileMiB: 2, ExpandedMiB: 1, Entries: test.entries, Depth: test.depth}
			result := Inspect(bytes.NewReader(test.raw), int64(len(test.raw)), limits)
			if result.Status != test.status || result.Reason != test.reason || result.SHA256 == "" ||
				result.Entries > test.entries || result.Depth > test.depth || result.ExpandedBytes > MiB {
				t.Fatalf("unexpected result %+v", result)
			}
		})
	}
	result := Inspect(bytes.NewReader(nestedZip), int64(len(nestedZip)), Limits{FileMiB: 1, ExpandedMiB: 1, Entries: 3, Depth: 3})
	if result.Entries != 3 || result.Depth != 3 || result.ExpandedBytes <= 6 {
		t.Fatalf("archive layers were not accounted for: %+v", result)
	}
}

func zipFixture(t *testing.T, name string, data []byte, flags uint16) []byte {
	t.Helper()
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	entry, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store, Flags: flags})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func gzipFixture(t *testing.T, data []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func tarFixture(t *testing.T, name string, flag byte, data []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w := tar.NewWriter(&out)
	if err := w.WriteHeader(&tar.Header{Name: name, Typeflag: flag, Mode: 0600, Size: int64(len(data))}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}
