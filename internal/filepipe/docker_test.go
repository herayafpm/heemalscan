package filepipe

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/herayafpm/heemalscan/internal/detect"
)

type imageFixtureEntry struct {
	name string
	body []byte
	link string
}

func imageFixtureTar(t *testing.T, entries ...imageFixtureEntry) []byte {
	t.Helper()
	var output bytes.Buffer
	archive := tar.NewWriter(&output)
	for _, entry := range entries {
		header := tar.Header{Name: entry.name, Mode: 0644, Typeflag: tar.TypeReg, Size: int64(len(entry.body))}
		if entry.link != "" {
			header.Typeflag, header.Linkname = tar.TypeSymlink, entry.link
		}
		if err := archive.WriteHeader(&header); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write(entry.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func TestDockerArchiveInspectsPhysicalLayers(t *testing.T) {
	engine, err := detect.Default()
	if err != nil {
		t.Fatal(err)
	}
	base := imageFixtureTar(t, imageFixtureEntry{name: "app/example.env", body: []byte("api_key=\"fixture_placeholder_token_123\"\n")})
	upper := imageFixtureTar(t, imageFixtureEntry{name: "app/.wh.example.env"},
		imageFixtureEntry{name: "app/alias", link: "/fixture-not-opened"})
	var packed bytes.Buffer
	gz := gzip.NewWriter(&packed)
	if _, err := gz.Write(upper); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	legacy := strings.Repeat("a", 64) + "/layer.tar"
	modern := fmt.Sprintf("blobs/sha256/%x", sha256.Sum256(packed.Bytes()))
	config := []byte(fmt.Sprintf(`{"os":"linux","architecture":"amd64","rootfs":{"type":"layers","diff_ids":["sha256:%x","sha256:%x"]},"config":{"Env":["SECRET=private_config_placeholder"]}}`, sha256.Sum256(base), sha256.Sum256(upper)))
	configPath := fmt.Sprintf("%x.json", sha256.Sum256(config))
	manifest := []byte(fmt.Sprintf(`[{"Config":%q,"RepoTags":["local/fixture:latest"],"Layers":[%q,%q]}]`, configPath, legacy, modern))
	archive := func(packedData []byte, configData []byte, duplicate bool) []byte {
		entries := []imageFixtureEntry{{name: legacy, body: base}, {name: modern, body: packedData},
			{name: configPath, body: configData}, {name: "manifest.json", body: manifest}}
		if duplicate {
			entries = append(entries, imageFixtureEntry{name: "./manifest.json", body: manifest})
		}
		return imageFixtureTar(t, entries...)
	}
	wrongPacked := bytes.Clone(packed.Bytes())
	wrongPacked[4] ^= 1 // Gzip header timestamp changes the packed digest without changing the layer.
	for _, tc := range []struct {
		name   string
		input  []byte
		depth  int
		reason string
	}{
		{"verified", archive(packed.Bytes(), config, false), 5, ""},
		{"packed hash mismatch", archive(wrongPacked, config, false), 5, "image_digest_mismatch"},
		{"config hash mismatch", archive(packed.Bytes(), append(bytes.Clone(config), ' '), false), 5, "image_digest_mismatch"},
		{"duplicate manifest", archive(packed.Bytes(), config, true), 5, "image_manifest_invalid"},
		{"bounded layer depth", archive(packed.Bytes(), config, false), 2, "archive_depth_limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := bytes.NewReader(append([]byte("preface"), tc.input...))
			if _, err := input.Seek(7, 0); err != nil {
				t.Fatal(err)
			}
			result := InspectWithRules(input, int64(len(tc.input)), Limits{1, 1, 32, tc.depth}, "fixture.tar", engine)
			if result.Reason != tc.reason || result.ImageArchive == nil || result.SHA256 != fmt.Sprintf("%x", sha256.Sum256(tc.input)) {
				t.Fatalf("unexpected image result: %+v", result)
			}
			if tc.reason != "" {
				if result.Status != "partial" {
					t.Fatal("incomplete layer or metadata must stay partial")
				}
				return
			}
			images := result.ImageArchive.Images
			if len(images) != 1 || images[0].Inventory == nil || images[0].Inventory.Coverage != "partial" || len(images[0].Inventory.Packages) != 0 {
				t.Fatalf("unexpected package coverage: %+v", images)
			}
			metadata := images[0]
			metadata.Inventory = nil
			if metadata != (ImageSummary{
				Reference: "local/fixture:latest", ConfigDigest: "sha256:" + strings.TrimSuffix(configPath, ".json"),
				OS: "linux", Architecture: "amd64", LayerCount: 2,
			}) {
				t.Fatalf("unexpected verified metadata: %+v", images)
			}
			if result.Status != "inspected" || result.Entries != 7 || result.Depth != 3 || result.Analysis.Status != "analyzed" ||
				len(result.Analysis.Findings) != 1 || !result.Analysis.Findings[0].Evidence.Redacted || result.Analysis.Findings[0].Evidence.Member == 0 {
				t.Fatalf("unexpected layer coverage: %+v, analysis=%+v", result, result.Analysis)
			}
			payload, err := json.Marshal(result)
			if err != nil || bytes.Contains(payload, []byte("placeholder")) || bytes.Contains(payload, []byte("example.env")) {
				t.Fatal("result disclosed config, layer paths or secret values")
			}
		})
	}

	regular := imageFixtureTar(t, imageFixtureEntry{name: "manifest.json", body: []byte(`{"name":"ordinary"}`)})
	result := InspectWithRules(bytes.NewReader(regular), int64(len(regular)), Limits{1, 1, 32, 5}, "archive.tar", engine)
	if result.ImageArchive != nil || result.Status != "inspected" {
		t.Fatalf("ordinary tar mislabeled: %+v", result)
	}
}
