package filepipe

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/herayafpm/heemalscan/internal/detect"
)

func TestOCIArchiveFollowsVerifiedMultiPlatformIndex(t *testing.T) {
	engine, err := detect.Default()
	if err != nil {
		t.Fatal(err)
	}
	raw := imageFixtureTar(t, imageFixtureEntry{name: "app/settings.env", body: []byte("api_key=\"fixture_placeholder_token_123\"\n")},
		imageFixtureEntry{name: "app/node_modules/fixture/package.json", body: []byte(`{"name":"fixture","version":"1.2.3"}`)})
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := gz.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	var blobs []imageFixtureEntry
	blobPaths := make(map[string]bool)
	add := func(media string, body []byte) ociDescriptor {
		digest := fmt.Sprintf("%x", sha256.Sum256(body))
		path := "blobs/sha256/" + digest
		if !blobPaths[path] {
			blobs = append(blobs, imageFixtureEntry{name: path, body: body})
			blobPaths[path] = true
		}
		size := int64(len(body))
		return ociDescriptor{MediaType: media, Digest: "sha256:" + digest, Size: &size}
	}
	marshal := func(v any) []byte {
		t.Helper()
		body, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	layer := add(ociTarGzipMedia, compressed.Bytes())
	makeManifest := func(arch, variant string, descriptor ociDescriptor) ociDescriptor {
		config := add(ociConfigMedia, []byte(fmt.Sprintf(`{"os":"linux","architecture":%q,"variant":%q,"rootfs":{"type":"layers","diff_ids":["sha256:%x"]},"config":{"Env":["EXAMPLE=private_metadata_placeholder"]}}`,
			arch, variant, sha256.Sum256(raw))))
		return add(ociManifestMedia, marshal(ociManifest{SchemaVersion: 2, MediaType: ociManifestMedia, Config: config, Layers: []ociDescriptor{descriptor}}))
	}
	amd := makeManifest("amd64", "", layer)
	arm := makeManifest("arm64", "v8", layer)
	arm.Annotations = map[string]string{ociRefName: "arm"}
	nested := add(ociIndexMedia, marshal(ociIndex{SchemaVersion: 2, Manifests: []ociDescriptor{amd, arm, amd}}))
	nested.Annotations = map[string]string{ociRefName: "stable"}
	wrongEncoding := layer
	wrongEncoding.MediaType = ociTarMedia
	invalidEncoding := makeManifest("amd64", "", wrongEncoding)
	wrongSize := nested
	inflated := *nested.Size + 1
	wrongSize.Size = &inflated
	artifact := ociDescriptor{MediaType: ociManifestMedia, ArtifactType: "application/example"}
	wide := make([]ociDescriptor, maxOCIDescriptors+1)
	for i := range wide {
		wide[i] = amd
	}
	deep := nested
	for range maxOCIIndexDepth {
		deep = add(ociIndexMedia, marshal(ociIndex{SchemaVersion: 2, Manifests: []ociDescriptor{deep}}))
	}
	for _, tc := range []struct {
		name          string
		index         []ociDescriptor
		change        string
		reason        string
		images, finds int
	}{
		{"nested image index and shared blob", []ociDescriptor{nested}, "", "", 2, 1},
		{"artifacts leave honest partial coverage", []ociDescriptor{artifact, nested}, "", "image_media_unsupported", 2, 1},
		{"missing layer", []ociDescriptor{nested}, "missing", "image_blob_missing", 2, 0},
		{"changed layer never reaches scanner", []ociDescriptor{nested}, "changed", "image_digest_mismatch", 2, 0},
		{"descriptor size mismatch", []ociDescriptor{wrongSize}, "", "image_blob_size_mismatch", 0, 0},
		{"descriptor encoding enforced", []ociDescriptor{invalidEncoding}, "", "image_manifest_invalid", 1, 0},
		{"descriptor budget", wide, "", "image_metadata_limit", 0, 0},
		{"index depth budget", []ociDescriptor{deep}, "", "image_metadata_limit", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entries := []imageFixtureEntry{{name: "oci-layout", body: []byte(`{"imageLayoutVersion":"1.0.0"}`)},
				{name: "index.json", body: marshal(ociIndex{SchemaVersion: 2, Manifests: tc.index})}}
			for _, blob := range blobs {
				if imageBlobDigest(blob.name) == imageDigestFor(layer.Digest) {
					switch tc.change {
					case "missing":
						continue
					case "changed":
						blob.body = bytes.Clone(blob.body)
						blob.body[4] ^= 1
					}
				}
				entries = append(entries, blob)
			}
			archive := imageFixtureTar(t, entries...)
			result := InspectWithRules(bytes.NewReader(archive), int64(len(archive)), Limits{1, 1, 64, 5}, "oci.tar", engine)
			status := "inspected"
			if tc.reason != "" {
				status = "partial"
			}
			if result.Status != status || result.Reason != tc.reason || result.ImageArchive == nil || result.ImageArchive.Format != "oci_layout" ||
				len(result.ImageArchive.Images) != tc.images || result.Analysis == nil || len(result.Analysis.Findings) != tc.finds {
				t.Fatalf("unexpected result %+v, images=%+v, analysis=%+v", result, result.ImageArchive, result.Analysis)
			}
			if tc.reason == "" {
				images := result.ImageArchive.Images
				if images[0].ManifestDigest != amd.Digest || images[1].ManifestDigest != arm.Digest ||
					images[0].Reference != "stable" || images[1].Reference != "arm" || images[0].Architecture != "amd64" ||
					images[1].Architecture != "arm64" || images[1].Variant != "v8" || !result.Analysis.Findings[0].Evidence.Redacted {
					t.Fatalf("incorrect platform metadata or unredacted evidence: %+v", result.ImageArchive)
				}
				if encoded := marshal(result); bytes.Contains(encoded, []byte("placeholder")) || bytes.Contains(encoded, []byte("settings.env")) {
					t.Fatal("returned private layer content or config metadata")
				}
				for _, image := range images {
					if image.Inventory == nil || image.Inventory.Coverage != "complete" || len(image.Inventory.Packages) != 1 || image.Inventory.Packages[0].Name != "fixture" {
						t.Fatalf("missing platform-specific inventory from shared layer: %+v", image.Inventory)
					}
				}
			}
		})
	}
}
