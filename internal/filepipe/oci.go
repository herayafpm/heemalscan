package filepipe

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
)

const (
	ociIndexMedia           = "application/vnd.oci.image.index.v1+json"
	ociManifestMedia        = "application/vnd.oci.image.manifest.v1+json"
	ociConfigMedia          = "application/vnd.oci.image.config.v1+json"
	ociTarMedia             = "application/vnd.oci.image.layer.v1.tar"
	ociTarGzipMedia         = "application/vnd.oci.image.layer.v1.tar+gzip"
	ociRefName              = "org.opencontainers.image.ref.name"
	maxOCIIndexDepth        = 4
	maxOCIDescriptors       = 256
	imageBlobMissing  issue = "image_blob_missing"
	imageBlobSize     issue = "image_blob_size_mismatch"
	imageMedia        issue = "image_media_unsupported"
)

type ociDescriptor struct {
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	Size         *int64            `json:"size"`
	ArtifactType string            `json:"artifactType"`
	Annotations  map[string]string `json:"annotations"`
}

type ociIndex struct {
	SchemaVersion int             `json:"schemaVersion"`
	MediaType     string          `json:"mediaType"`
	ArtifactType  string          `json:"artifactType"`
	Manifests     []ociDescriptor `json:"manifests"`
}

type ociManifest struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	ArtifactType  string            `json:"artifactType"`
	Config        ociDescriptor     `json:"config"`
	Layers        []ociDescriptor   `json:"layers"`
	Annotations   map[string]string `json:"annotations"`
}

type ociLayerClaim struct {
	diff     string
	encoding layerEncoding
	metadata *imageMetadataLayer
}

type ociInspection struct {
	budget      *archiveBudget
	input       *io.SectionReader
	sections    map[string]tarSection
	result      *ImageArchive
	descriptors int
	manifests   map[string]bool
	layers      map[string]ociLayerClaim
}

func (b *archiveBudget) ociLayout(input *io.SectionReader, sections map[string]tarSection, entries int, indexErr error) (*ImageArchive, error) {
	image := &ImageArchive{Format: "oci_layout", Images: []ImageSummary{}}
	b.entries, b.depth = entries, 1
	if indexErr != nil {
		return image, indexErr
	}
	var layout struct {
		Version string `json:"imageLayoutVersion"`
	}
	if err := b.readImageJSON(sections["oci-layout"], input, "", &layout); err != nil {
		return image, err
	}
	if layout.Version != "1.0.0" {
		return image, imageMedia
	}
	section, ok := sections["index.json"]
	if !ok {
		return image, invalidImage
	}
	var index ociIndex
	if err := b.readImageJSON(section, input, "", &index); err != nil {
		return image, err
	}
	scan := ociInspection{budget: b, input: input, sections: sections, result: image,
		manifests: make(map[string]bool), layers: make(map[string]ociLayerClaim)}
	err := scan.visitIndex(index, "", 1)
	if err == nil && len(image.Images) == 0 {
		err = imageMedia
	}
	return image, err
}

func (s *ociInspection) section(item ociDescriptor) (tarSection, string, error) {
	digest := imageDigestFor(item.Digest)
	if digest == "" || item.Size == nil || *item.Size < 0 {
		return tarSection{}, "", invalidImage
	}
	section, ok := s.sections["blobs/sha256/"+digest]
	if !ok {
		return tarSection{}, "", imageBlobMissing
	}
	if section.size != *item.Size {
		return tarSection{}, "", imageBlobSize
	}
	return section, digest, nil
}

func (s *ociInspection) visitIndex(index ociIndex, reference string, depth int) error {
	if index.SchemaVersion != 2 || index.Manifests == nil || (index.MediaType != "" && index.MediaType != ociIndexMedia) {
		return invalidImage
	}
	if index.ArtifactType != "" {
		return imageMedia
	}
	s.descriptors += len(index.Manifests)
	if depth > maxOCIIndexDepth || s.descriptors > maxOCIDescriptors {
		return imageMetadataLimit
	}
	var firstErr error
	for _, item := range index.Manifests {
		ref := reference
		if tag := item.Annotations[ociRefName]; imageReference.MatchString(tag) {
			ref = tag
		}
		err := s.visitDescriptor(item, ref, depth)
		if firstErr == nil {
			firstErr = err
		}
		switch err {
		case imageMetadataLimit, depthLimit, expandedLimit, entryLimit:
			return err
		}
	}
	return firstErr
}

func (s *ociInspection) visitDescriptor(item ociDescriptor, reference string, depth int) error {
	if item.ArtifactType != "" || (item.MediaType != ociIndexMedia && item.MediaType != ociManifestMedia) {
		return imageMedia
	}
	section, digest, err := s.section(item)
	if err != nil {
		return err
	}
	if item.MediaType == ociIndexMedia {
		var nested ociIndex
		if err := s.budget.readImageJSON(section, s.input, digest, &nested); err != nil {
			return err
		}
		return s.visitIndex(nested, reference, depth+1)
	}
	if s.manifests[digest] {
		return nil
	}
	return s.visitManifest(section, digest, reference)
}

func (s *ociInspection) visitManifest(section tarSection, digest, reference string) error {
	var manifest ociManifest
	if err := s.budget.readImageJSON(section, s.input, digest, &manifest); err != nil {
		return err
	}
	if manifest.SchemaVersion != 2 || manifest.Layers == nil || (manifest.MediaType != "" && manifest.MediaType != ociManifestMedia) {
		return invalidImage
	}
	if manifest.ArtifactType != "" || manifest.Config.MediaType != ociConfigMedia {
		return imageMedia
	}
	s.descriptors += len(manifest.Layers) + 1
	if s.descriptors > maxOCIDescriptors || len(s.result.Images) >= maxImages {
		return imageMetadataLimit
	}
	config, configDigest, err := s.section(manifest.Config)
	if err != nil {
		return err
	}
	image, diffs, err := s.budget.readImageConfig(config, s.input, configDigest, len(manifest.Layers))
	if err != nil {
		return err
	}
	if tag := manifest.Annotations[ociRefName]; reference == "" && imageReference.MatchString(tag) {
		reference = tag
	}
	image.Reference, image.ManifestDigest = reference, "sha256:"+digest
	image.Inventory = incompleteImageInventory("image_layers_incomplete")
	s.result.Images = append(s.result.Images, image)
	s.manifests[digest] = true
	var firstErr error
	layers := make([]*imageMetadataLayer, len(manifest.Layers))
	for i, layer := range manifest.Layers {
		layers[i], err = s.visitLayer(layer, diffs[i])
		if firstErr == nil {
			firstErr = err
		}
		switch err {
		case depthLimit, expandedLimit, entryLimit:
			return err
		}
	}
	s.result.Images[len(s.result.Images)-1].Inventory = s.budget.imageMetadata.packages(image.OS, layers)
	return firstErr
}

func (s *ociInspection) visitLayer(layer ociDescriptor, diff string) (*imageMetadataLayer, error) {
	var encoding layerEncoding
	switch layer.MediaType {
	case ociTarMedia, "application/vnd.oci.image.layer.nondistributable.v1.tar":
		encoding = layerTar
	case ociTarGzipMedia, "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip":
		encoding = layerGzip
	default:
		return nil, imageMedia
	}
	section, digest, err := s.section(layer)
	if err != nil {
		return nil, err
	}
	if prior, ok := s.layers[digest]; ok {
		if prior.diff != diff || prior.encoding != encoding {
			return nil, imageDigest
		}
		return prior.metadata, nil
	}
	if section.size > s.budget.remaining() {
		return nil, expandedLimit
	}
	// Verify the stored representation before decompression. This pass charges
	// the bytes to the shared budget; the decoder charges expansion separately.
	hash := sha256.New()
	n, err := io.Copy(hash, meteredReader{source: section.reader(s.input), budget: s.budget})
	if err != nil {
		return nil, err
	}
	if n != section.size || hex.EncodeToString(hash.Sum(nil)) != digest {
		return nil, imageDigest
	}
	metadata := s.budget.imageMetadata.layer()
	if err := s.budget.scanImageLayer(section.reader(s.input), "", diff, encoding, metadata); err != nil {
		return nil, err
	}
	s.layers[digest] = ociLayerClaim{diff, encoding, metadata}
	return metadata, nil
}
