package server

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/herayafpm/heemalscan/internal/filepipe"
)

func imageArchiveFixture(t *testing.T, format string) []byte {
	t.Helper()
	variable := "HEEMALSCAN_TEST_DOCKER_SAVE"
	if format == "oci_layout" {
		variable = "HEEMALSCAN_TEST_OCI_ARCHIVE"
	}
	if name := os.Getenv(variable); name != "" {
		file, err := os.ReadFile(name)
		if err != nil || len(file) == 0 || len(file) > filepipe.MiB {
			t.Fatalf("invalid exported image fixture: %v", err)
		}
		return file
	}
	return generatedImageArchive(t, format)
}

type imageFixtureFile struct {
	name string
	body []byte
}

func generatedImageArchive(t *testing.T, format string, extra ...imageFixtureFile) []byte {
	t.Helper()
	archive := func(items ...imageFixtureFile) []byte {
		t.Helper()
		var data bytes.Buffer
		out := tar.NewWriter(&data)
		for _, entry := range items {
			if err := out.WriteHeader(&tar.Header{Name: entry.name, Mode: 0600, Size: int64(len(entry.body))}); err != nil {
				t.Fatal(err)
			}
			if _, err := out.Write(entry.body); err != nil {
				t.Fatal(err)
			}
		}
		if err := out.Close(); err != nil {
			t.Fatal(err)
		}
		return data.Bytes()
	}
	layer := archive(append([]imageFixtureFile{{"app/settings.env", []byte("api_key=\"fixture_placeholder_token_123\"\n")},
		{"private-venv/lib/python3.12/site-packages/fixture_image-1.0.dist-info/METADATA", []byte("Metadata-Version: 2.4\nName: Fixture_Image\nVersion: 1.0\n\nprivate-distribution-placeholder")},
		{"private-app/node_modules/@fixture/demo/package.json", []byte(`{"name":"@fixture/demo","version":"1.0.0"}`)}}, extra...)...)
	config := []byte(fmt.Sprintf(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["sha256:%x"]}}`, sha256.Sum256(layer)))
	if format == "oci_layout" {
		descriptor := func(content []byte, media string) (imageFixtureFile, string) {
			digest := fmt.Sprintf("%x", sha256.Sum256(content))
			object := fmt.Sprintf(`{"mediaType":%q,"digest":"sha256:%s","size":%d}`, media, digest, len(content))
			return imageFixtureFile{"blobs/sha256/" + digest, content}, object
		}
		layerBlob, layerRef := descriptor(layer, "application/vnd.oci.image.layer.v1.tar")
		configBlob, configRef := descriptor(config, "application/vnd.oci.image.config.v1+json")
		manifest := []byte(fmt.Sprintf(`{"schemaVersion":2,"config":%s,"layers":[%s],"annotations":{"org.opencontainers.image.ref.name":"local"}}`, configRef, layerRef))
		manifestBlob, manifestRef := descriptor(manifest, "application/vnd.oci.image.manifest.v1+json")
		index := []byte(fmt.Sprintf(`{"schemaVersion":2,"manifests":[%s]}`, manifestRef))
		return archive(layerBlob, configBlob, manifestBlob, imageFixtureFile{"index.json", index}, imageFixtureFile{"oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`)})
	}
	path := strings.Repeat("a", 64) + "/layer.tar"
	configPath := fmt.Sprintf("%x.json", sha256.Sum256(config))
	manifest := []byte(fmt.Sprintf(`[{"Config":%q,"RepoTags":["hs028/fixture:local"],"Layers":[%q]}]`, configPath, path))
	return archive(imageFixtureFile{path, layer}, imageFixtureFile{configPath, config}, imageFixtureFile{"manifest.json", manifest})
}

func assertImageInspection(t *testing.T, format string, result *filepipe.Result, response []byte) {
	t.Helper()
	if result == nil || result.Status != "inspected" || result.ImageArchive == nil || result.ImageArchive.Format != format ||
		len(result.ImageArchive.Images) != 1 || result.Analysis == nil || len(result.Analysis.Findings) != 1 {
		t.Fatalf("image did not reach the rule engine: %+v", result)
	}
	metadata := result.ImageArchive.Images[0]
	finding := result.Analysis.Findings[0]
	correctIdentity := metadata.Reference == "hs028/fixture:local" || metadata.Reference == "docker.io/hs028/fixture:local"
	if format == "oci_layout" {
		correctIdentity = metadata.Reference == "local" && strings.HasPrefix(metadata.ManifestDigest, "sha256:")
	}
	if !correctIdentity || metadata.Architecture != "amd64" || metadata.OS != "linux" || metadata.LayerCount != 1 ||
		finding.RuleID != "secret.literal-credential" || !finding.Evidence.Redacted || finding.Evidence.Member == 0 ||
		bytes.Contains(response, []byte("fixture_placeholder_token_123")) || bytes.Contains(response, []byte("settings.env")) {
		t.Fatalf("incorrect image metadata or unsafe evidence: %+v %+v", metadata, finding)
	}
}
