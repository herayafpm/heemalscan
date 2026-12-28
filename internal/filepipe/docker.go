package filepipe

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"strings"

	"github.com/herayafpm/heemalscan/internal/inventory"
)

const (
	imageMetadataLimit issue = "image_metadata_limit"
	invalidImage       issue = "image_manifest_invalid"
	imageDigest        issue = "image_digest_mismatch"
	maxImageJSON             = 256 * 1024
	maxImages                = 8
	maxLayers                = 128
	maxImageReferences       = 2048
)

// ImageArchive describes image metadata recovered from a local TAR archive.
type ImageArchive struct {
	Format string         `json:"format"`
	Images []ImageSummary `json:"images"`
}

type ImageSummary struct {
	Reference      string                    `json:"reference,omitempty"`
	ConfigDigest   string                    `json:"config_digest"`
	ManifestDigest string                    `json:"manifest_digest,omitempty"`
	OS             string                    `json:"os"`
	Architecture   string                    `json:"architecture"`
	Variant        string                    `json:"variant,omitempty"`
	LayerCount     int                       `json:"layer_count"`
	Inventory      *inventory.ImageInventory `json:"inventory,omitempty"`
}

type dockerManifest struct {
	Config   string   `json:"Config"`
	RepoTags []string `json:"RepoTags"`
	Layers   []string `json:"Layers"`
}

type imageConfig struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Variant      string `json:"variant"`
	RootFS       struct {
		Type    string   `json:"type"`
		DiffIDs []string `json:"diff_ids"`
	} `json:"rootfs"`
}

type tarSection struct{ offset, size int64 }

var (
	imageDigestHex = regexp.MustCompile(`^[a-f0-9]{64}$`)
	imagePlatform  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	imageReference = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$`)
)

func imageDigestFor(qualified string) string {
	if digest, ok := strings.CutPrefix(qualified, "sha256:"); ok && imageDigestHex.MatchString(digest) {
		return digest
	}
	return ""
}

func imageBlobDigest(name string) string {
	if digest, ok := strings.CutPrefix(name, "blobs/sha256/"); ok && imageDigestHex.MatchString(digest) {
		return digest
	}
	return ""
}

func dockerLegacyPath(name, suffix string) string {
	if digest, ok := strings.CutSuffix(name, suffix); ok && imageDigestHex.MatchString(digest) {
		return digest
	}
	return ""
}

// indexImageArchive seeks over data in an already-open, size-bounded TAR. Only
// paths the image formats can reference occupy memory.
func (b *archiveBudget) indexImageArchive(input *io.SectionReader) (map[string]tarSection, int, error) {
	sections := make(map[string]tarSection)
	outer := archiveBudget{limits: b.limits}
	archive := tar.NewReader(input)
	var metadataErr error
	for {
		h, err := archive.Next()
		if err == io.EOF {
			if err := zeroPadding(input); err != nil {
				return sections, outer.entries, err
			}
			return sections, outer.entries, metadataErr
		}
		if err != nil {
			return sections, outer.entries, err
		}
		if err := outer.entry(h.Name, h.Typeflag == tar.TypeDir); err != nil {
			return sections, outer.entries, err
		}
		if h.Typeflag == tar.TypeDir && h.Size == 0 {
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return sections, outer.entries, unsupportedEntry
		}
		for key := range h.PAXRecords {
			if strings.HasPrefix(key, "GNU.sparse.") {
				return sections, outer.entries, unsupportedEntry
			}
		}
		offset, err := input.Seek(0, io.SeekCurrent)
		if err != nil || h.Size > input.Size()-offset {
			return sections, outer.entries, invalidArchive
		}
		name := strings.TrimPrefix(h.Name, "./")
		rootMetadata := name == "manifest.json" || name == "oci-layout" || name == "index.json"
		if !rootMetadata && imageBlobDigest(name) == "" && dockerLegacyPath(name, ".json") == "" &&
			dockerLegacyPath(name, "/layer.tar") == "" {
			continue
		}
		if _, duplicate := sections[name]; duplicate {
			metadataErr = invalidImage
			continue
		}
		if !rootMetadata && len(sections) >= maxImageReferences {
			metadataErr = imageMetadataLimit
			continue
		}
		sections[name] = tarSection{offset, h.Size}
	}
}

func (b *archiveBudget) inspectImageArchive(input *io.SectionReader) (*ImageArchive, error) {
	sections, entries, indexErr := b.indexImageArchive(input)
	// A Docker export can also carry an OCI index. Keep the Docker result and tags
	// when the compatibility manifest is present and recognizable.
	if image, err := b.dockerSave(input, sections, entries, indexErr); image != nil {
		return image, err
	}
	if _, ok := sections["oci-layout"]; ok {
		return b.ociLayout(input, sections, entries, indexErr)
	}
	return nil, nil
}

func (b *archiveBudget) dockerSave(input *io.SectionReader, sections map[string]tarSection, entries int, indexErr error) (*ImageArchive, error) {
	manifest, ok := sections["manifest.json"]
	if !ok || manifest.size > maxImageJSON {
		return nil, nil
	}
	content, err := io.ReadAll(io.NewSectionReader(input, manifest.offset, manifest.size))
	var items []dockerManifest
	if err != nil || json.Unmarshal(content, &items) != nil || len(items) == 0 || items[0].Config == "" || items[0].Layers == nil {
		return nil, nil
	}
	image := &ImageArchive{Format: "docker_save", Images: []ImageSummary{}}
	b.entries, b.depth, b.expanded = entries, 1, int64(len(content))
	if indexErr != nil {
		return image, indexErr
	}
	if len(items) > maxImages {
		return image, imageMetadataLimit
	}
	type verifiedLayer struct {
		diff     string
		metadata *imageMetadataLayer
	}
	seen := make(map[string]verifiedLayer)
	for _, item := range items {
		summary, diffIDs, err := b.readDockerConfig(input, sections, item)
		if err != nil {
			return image, err
		}
		summary.Inventory = incompleteImageInventory("image_layers_incomplete")
		image.Images = append(image.Images, summary)
		layers := make([]*imageMetadataLayer, 0, len(item.Layers))
		for i, name := range item.Layers {
			section, ok := sections[name]
			packed, diff := imageBlobDigest(name), diffIDs[i]
			if !ok || (packed == "" && dockerLegacyPath(name, "/layer.tar") == "") {
				return image, invalidImage
			}
			if previous, ok := seen[name]; ok {
				if diff != previous.diff {
					return image, imageDigest
				}
				layers = append(layers, previous.metadata)
				continue
			}
			metadata := b.imageMetadata.layer()
			if err := b.scanImageLayer(meteredReader{source: section.reader(input), budget: b}, packed, diff, layerAuto, metadata); err != nil {
				return image, err
			}
			seen[name] = verifiedLayer{diff, metadata}
			layers = append(layers, metadata)
		}
		image.Images[len(image.Images)-1].Inventory = b.imageMetadata.packages(summary.OS, layers)
	}
	return image, nil
}

func (b *archiveBudget) readDockerConfig(input *io.SectionReader, sections map[string]tarSection, item dockerManifest) (ImageSummary, []string, error) {
	section, ok := sections[item.Config]
	digest := imageBlobDigest(item.Config)
	if digest == "" {
		digest = dockerLegacyPath(item.Config, ".json")
	}
	if !ok || digest == "" || item.Layers == nil {
		return ImageSummary{}, nil, invalidImage
	}
	summary, diffIDs, err := b.readImageConfig(section, input, digest, len(item.Layers))
	if err != nil {
		return summary, nil, err
	}
	for _, ref := range item.RepoTags {
		if imageReference.MatchString(ref) {
			summary.Reference = ref
			break
		}
	}
	return summary, diffIDs, nil
}

func (section tarSection) reader(input *io.SectionReader) *io.SectionReader {
	return io.NewSectionReader(input, section.offset, section.size)
}

func (b *archiveBudget) readImageJSON(section tarSection, input *io.SectionReader, digest string, output any) error {
	if section.size > maxImageJSON {
		return imageMetadataLimit
	}
	content, err := io.ReadAll(meteredReader{source: section.reader(input), budget: b})
	if err != nil {
		return err
	}
	if digest != "" {
		sum := sha256.Sum256(content)
		if hex.EncodeToString(sum[:]) != digest {
			return imageDigest
		}
	}
	if json.Unmarshal(content, output) != nil {
		return invalidImage
	}
	return nil
}

func (b *archiveBudget) readImageConfig(section tarSection, input *io.SectionReader, digest string, layerCount int) (ImageSummary, []string, error) {
	if layerCount > maxLayers {
		return ImageSummary{}, nil, imageMetadataLimit
	}
	var config imageConfig
	if err := b.readImageJSON(section, input, digest, &config); err != nil {
		return ImageSummary{}, nil, err
	}
	if !imagePlatform.MatchString(config.OS) || !imagePlatform.MatchString(config.Architecture) ||
		config.RootFS.Type != "layers" || len(config.RootFS.DiffIDs) != layerCount {
		return ImageSummary{}, nil, invalidImage
	}
	for _, diff := range config.RootFS.DiffIDs {
		if imageDigestFor(diff) == "" {
			return ImageSummary{}, nil, invalidImage
		}
	}
	summary := ImageSummary{ConfigDigest: "sha256:" + digest, OS: config.OS, Architecture: config.Architecture, LayerCount: layerCount}
	if imagePlatform.MatchString(config.Variant) {
		summary.Variant = config.Variant
	}
	return summary, config.RootFS.DiffIDs, nil
}

type layerEncoding uint8

const (
	layerAuto layerEncoding = iota
	layerTar
	layerGzip
)

func (b *archiveBudget) scanImageLayer(input io.Reader, packed, diff string, expected layerEncoding, metadata *imageMetadataLayer) error {
	depth := 2
	packedHash, diffHash := sha256.New(), sha256.New()
	if packed != "" {
		input = io.TeeReader(input, packedHash)
	}
	wire := bufio.NewReader(input)
	header, err := wire.Peek(4)
	if err != nil {
		return err
	}
	var raw io.Reader = wire
	if bytes.HasPrefix(header, []byte{0x28, 0xb5, 0x2f, 0xfd}) {
		return unsupportedArchive
	}
	compressed := bytes.HasPrefix(header, []byte{0x1f, 0x8b, 0x08})
	if (expected == layerGzip && !compressed) || (expected == layerTar && compressed) {
		return invalidImage
	}
	if compressed {
		depth++
		if depth > b.limits.Depth {
			return depthLimit
		}
		decoded, err := gzip.NewReader(wire)
		if err != nil {
			return err
		}
		defer decoded.Close()
		raw = meteredReader{source: decoded, budget: b}
	}
	if depth > b.limits.Depth {
		return depthLimit
	}
	b.depth = max(b.depth, depth)
	layer := bufio.NewReader(io.TeeReader(raw, diffHash))
	if _, err := layer.Peek(1024); err != nil {
		return err
	}
	if err := b.tar(layer, depth, metadata); err != nil {
		return err
	}
	if "sha256:"+hex.EncodeToString(diffHash.Sum(nil)) != diff || (packed != "" && hex.EncodeToString(packedHash.Sum(nil)) != packed) {
		return imageDigest
	}
	return nil
}
