package filepipe

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"errors"
	"io"
	"path"
	"strings"

	"github.com/herayafpm/heemalscan/internal/detect"
	"github.com/herayafpm/heemalscan/internal/targetpath"
)

type issue string

func (i issue) Error() string { return string(i) }

const (
	expandedLimit      issue = "archive_expansion_limit"
	entryLimit         issue = "archive_entry_limit"
	depthLimit         issue = "archive_depth_limit"
	unsafeEntry        issue = "archive_unsafe_path"
	unsupportedEntry   issue = "archive_special_entry"
	encryptedArchive   issue = "archive_encrypted"
	unsupportedArchive issue = "archive_unsupported"
	invalidArchive     issue = "archive_invalid"
	stagingFailed      issue = "archive_staging_failed"
)

type archiveBudget struct {
	limits              Limits
	expanded            int64
	entries             int
	depth               int
	analysis            *detect.Run
	imageMetadata       imageMetadataBudget
	imageContentSkipped bool
}

func (b *archiveBudget) visit(stream *bufio.Reader, kind string, depth int, name string, member int) error {
	switch kind {
	case rarType, sevenZip, bzipType, xzType, zstdType:
		return unsupportedArchive
	case zipType, tarType, gzipType:
		if depth > b.limits.Depth {
			return depthLimit
		}
		b.depth = max(b.depth, depth)
	default:
		if b.analysis != nil {
			return b.analysis.Scan(stream, name, kind, member)
		}
		_, err := io.Copy(io.Discard, stream)
		return err
	}
	switch kind {
	case zipType:
		return b.zip(stream, depth)
	case tarType:
		return b.tar(stream, depth, nil)
	default:
		return b.gzip(stream, depth)
	}
}

func (b *archiveBudget) remaining() int64 {
	return int64(b.limits.ExpandedMiB)*MiB - b.expanded
}

type meteredReader struct {
	source io.Reader
	budget *archiveBudget
}

func (r meteredReader) Read(data []byte) (int, error) {
	if int64(len(data)) > r.budget.remaining()+1 {
		data = data[:r.budget.remaining()+1]
	}
	n, err := r.source.Read(data)
	// A nested decoder can consume budget from another layer during Read.
	if int64(n) > r.budget.remaining() {
		r.budget.expanded += r.budget.remaining()
		return 0, expandedLimit
	}
	r.budget.expanded += int64(n)
	return n, err
}

func (b *archiveBudget) member(input io.Reader, depth int, name string, imageLayer bool) error {
	stream := bufio.NewReader(meteredReader{source: input, budget: b})
	kind, err := identify(stream)
	if err != nil {
		return err
	}
	err = b.visit(stream, kind, depth+1, name, b.entries)
	if imageLayer && errors.Is(err, unsupportedArchive) {
		// This member can be opaque to the content scanner while its bytes still
		// participate in physical layer verification and the expansion budget.
		b.imageContentSkipped = true
		_, err = io.Copy(io.Discard, stream)
	}
	return err
}

func (b *archiveBudget) entry(name string, directory bool) error {
	if b.entries == b.limits.Entries {
		return entryLimit
	}
	if strings.HasPrefix(name, "/") {
		return unsafeEntry
	}
	root := name == "." || name == "./"
	name = strings.TrimPrefix(name, "./")
	if directory {
		name = strings.TrimSuffix(name, "/")
		if root {
			b.entries++
			return nil
		}
	}
	first, _, _ := strings.Cut(name, "/")
	if !targetpath.Relative(name) || strings.Contains(first, ":") {
		return unsafeEntry
	}
	b.entries++
	return nil
}

func (b *archiveBudget) zip(input io.Reader, depth int) error {
	file, size, err := stageZip(input)
	if err != nil {
		return err
	}
	defer file.Close()
	container, err := zip.NewReader(file, size)
	if errors.Is(err, zip.ErrInsecurePath) {
		return unsafeEntry
	}
	if err != nil {
		return err
	}
	for _, entry := range container.File {
		if err := b.entry(entry.Name, entry.Mode().IsDir()); err != nil {
			return err
		}
		if entry.Flags&(1|1<<6|1<<13) != 0 || entry.Method == 99 {
			return encryptedArchive
		}
		if entry.Mode().IsDir() {
			if entry.UncompressedSize64 != 0 || entry.CompressedSize64 != 0 {
				return invalidArchive
			}
			continue
		}
		if !entry.Mode().IsRegular() {
			return unsupportedEntry
		}
		if entry.UncompressedSize64 > uint64(b.remaining()) {
			return expandedLimit
		}
		stream, err := entry.Open()
		if errors.Is(err, zip.ErrAlgorithm) {
			return unsupportedArchive
		}
		if err != nil {
			return err
		}
		err = b.member(stream, depth, entry.Name, false)
		stream.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func (b *archiveBudget) tar(input *bufio.Reader, depth int, layer *imageMetadataLayer) error {
	container := tar.NewReader(input)
	for {
		header, err := container.Next()
		if err == io.EOF {
			return zeroPadding(input)
		}
		if errors.Is(err, tar.ErrInsecurePath) {
			return unsafeEntry
		}
		if err != nil {
			return err
		}
		if err := b.entry(header.Name, header.Typeflag == tar.TypeDir); err != nil {
			return err
		}
		directory := header.Typeflag == tar.TypeDir
		if directory && header.Size != 0 {
			return invalidArchive
		}
		layerMetadata := layer != nil && header.Size == 0 && (header.Typeflag == tar.TypeSymlink || header.Typeflag == tar.TypeLink ||
			header.Typeflag == tar.TypeReg && strings.HasPrefix(path.Base(header.Name), ".wh."))
		if !directory && !layerMetadata && header.Typeflag != tar.TypeReg {
			return unsupportedEntry
		}
		for key := range header.PAXRecords {
			if strings.HasPrefix(key, "GNU.sparse.") {
				return unsupportedEntry
			}
		}
		if header.Size > b.remaining() {
			return expandedLimit
		}
		var member io.Reader = container
		if layer != nil {
			member, err = layer.record(header, member)
			if err != nil {
				return err
			}
		}
		if directory || layerMetadata {
			continue
		}
		if err := b.member(member, depth, header.Name, layer != nil); err != nil {
			return err
		}
	}
}

func zeroPadding(input io.Reader) error {
	var chunk [4096]byte
	for {
		n, err := input.Read(chunk[:])
		for _, value := range chunk[:n] {
			if value != 0 {
				return invalidArchive
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (b *archiveBudget) gzip(input *bufio.Reader, depth int) error {
	for {
		if _, err := input.Peek(1); err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		if b.entries == b.limits.Entries {
			return entryLimit
		}
		stream, err := gzip.NewReader(input)
		if err != nil {
			return err
		}
		stream.Multistream(false)
		name := stream.Name
		if name == "" {
			name = "member"
		}
		err = b.entry(name, false)
		if err == nil {
			err = b.member(stream, depth, name, false)
		}
		stream.Close()
		if err != nil {
			return err
		}
	}
}
