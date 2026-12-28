package filepipe

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/herayafpm/heemalscan/internal/inventory"
)

const maxImageMetadataFile = 512 * 1024
const maxImageMetadataBytes = 8 * MiB
const maxImagePathBytes = 2 * MiB
const maxImagePaths = 20000
const maxImageMetadataPathDepth = 64
const maxImageMergeVisits = 500000
const MaxImageInventoryBytes = 128 * 1024

type imageMetadataBudget struct {
	paths, pathBytes, metadataBytes int
	outputBytes, mergeVisits        int
}

type imageMetadataNode struct {
	directory bool
	metadata  inventory.ImageMetadata
	issue     string
}

type imageMetadataLayer struct {
	budget *imageMetadataBudget
	nodes  map[string]imageMetadataNode
	remove map[string]bool
	opaque map[string]bool
	issue  string
}

func (b *imageMetadataBudget) layer() *imageMetadataLayer {
	return &imageMetadataLayer{budget: b, nodes: make(map[string]imageMetadataNode),
		remove: make(map[string]bool), opaque: make(map[string]bool)}
}

func (l *imageMetadataLayer) record(h *tar.Header, input io.Reader) (io.Reader, error) {
	if l.issue != "" {
		return input, nil
	}
	name := strings.TrimSuffix(strings.TrimPrefix(h.Name, "./"), "/")
	if name == "" || name == "." {
		return input, nil
	}
	l.budget.paths++
	l.budget.pathBytes += len(name)
	if l.budget.paths > maxImagePaths || l.budget.pathBytes > maxImagePathBytes || strings.Count(name, "/") >= maxImageMetadataPathDepth {
		l.issue = "metadata_limit"
		return input, nil
	}
	if whiteout, ok := strings.CutPrefix(path.Base(name), ".wh."); ok {
		if h.Typeflag != tar.TypeReg || h.Size != 0 || whiteout == "" || whiteout == "." || whiteout == ".." {
			l.issue = "invalid_metadata"
			return input, nil
		}
		if whiteout == ".wh..opq" {
			l.opaque[path.Dir(name)] = true
		} else {
			l.remove[path.Join(path.Dir(name), whiteout)] = true
		}
		return input, nil
	}
	if _, duplicate := l.nodes[name]; duplicate {
		l.issue = "invalid_metadata"
		return input, nil
	}
	node := imageMetadataNode{directory: h.Typeflag == tar.TypeDir}
	kind := inventory.ImageMetadataKind(name)
	osMetadata := kind == inventory.ImageEtcOSRelease || kind == inventory.ImageUsrOSRelease || kind == inventory.ImageDpkgStatus
	if osMetadata {
		node.metadata.Kind = kind
	}
	limit := int64(maxImageMetadataFile)
	if kind == inventory.ImageDpkgStatus {
		limit = 2 * MiB
	}
	if kind != "" && !node.directory {
		switch {
		case kind == inventory.ImageEtcOSRelease && h.Typeflag == tar.TypeSymlink &&
			(h.Linkname == "../usr/lib/os-release" || h.Linkname == "/usr/lib/os-release"):
			node.metadata.CanonicalLink = true
		case h.Typeflag != tar.TypeReg:
			node.issue = "unsafe_metadata"
		case h.Size > limit || h.Size > int64(maxImageMetadataBytes-l.budget.metadataBytes):
			node.issue = "metadata_limit"
		default:
			data, err := io.ReadAll(io.LimitReader(input, h.Size))
			if err != nil {
				return nil, err
			}
			if int64(len(data)) != h.Size {
				return nil, io.ErrUnexpectedEOF
			}
			l.budget.metadataBytes += len(data)
			node.metadata = inventory.ImageMetadata{Kind: kind, Data: data}
			input = bytes.NewReader(data)
		}
	}
	l.nodes[name] = node
	return input, nil
}

func (l *imageMetadataLayer) hides(name string) bool {
	if l.remove[name] {
		return true
	}
	for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
		if node, ok := l.nodes[parent]; l.remove[parent] || l.opaque[parent] || (ok && !node.directory) {
			return true
		}
	}
	return l.opaque["."]
}

func (b *imageMetadataBudget) packages(os string, layers []*imageMetadataLayer) *inventory.ImageInventory {
	if os != "linux" {
		return incompleteImageInventory("platform_unsupported")
	}
	visible := make(map[string]imageMetadataNode)
	for _, layer := range layers {
		if layer == nil {
			return incompleteImageInventory("image_layers_incomplete")
		}
		if layer.issue != "" {
			return incompleteImageInventory(layer.issue)
		}
		b.mergeVisits += len(visible) + len(layer.nodes)
		if b.mergeVisits > maxImageMergeVisits {
			return incompleteImageInventory("metadata_limit")
		}
		for name := range visible {
			if _, replaced := layer.nodes[name]; replaced || layer.hides(name) {
				delete(visible, name)
			}
		}
		for name, node := range layer.nodes {
			visible[name] = node
		}
	}
	var names []string
	for name, node := range visible {
		if node.metadata.Kind != "" || node.issue != "" {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	var files []inventory.ImageMetadata
	var issues []string
	for _, name := range names {
		node := visible[name]
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			if dir, ok := visible[parent]; ok && !dir.directory {
				node.issue = "unsafe_metadata"
				break
			}
		}
		if node.issue != "" {
			if !slices.Contains(issues, node.issue) {
				issues = append(issues, node.issue)
			}
			if node.metadata.Kind == inventory.ImageEtcOSRelease || node.metadata.Kind == inventory.ImageUsrOSRelease || node.metadata.Kind == inventory.ImageDpkgStatus {
				files = append(files, inventory.ImageMetadata{Kind: node.metadata.Kind})
			}
			continue
		}
		files = append(files, node.metadata)
	}
	result := inventory.ImagePackages(files, issues...)
	for i, item := range result.Packages {
		encoded, _ := json.Marshal(item)
		if b.outputBytes+len(encoded)+1 > MaxImageInventoryBytes {
			result.Packages = result.Packages[:i]
			result.Coverage = "partial"
			if !slices.Contains(result.Issues, "component_limit") {
				result.Issues = append(result.Issues, "component_limit")
			}
			break
		}
		b.outputBytes += len(encoded) + 1
	}
	return &result
}

func incompleteImageInventory(issue string) *inventory.ImageInventory {
	return &inventory.ImageInventory{Coverage: "partial", Issues: []string{issue}, Packages: []inventory.ImagePackage{}}
}
