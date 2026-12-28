// Package filepipe inspects bounded streams without executing or publishing their content.
package filepipe

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"

	"github.com/herayafpm/heemalscan/internal/detect"
)

const MiB = 1 << 20

type Limits struct {
	FileMiB     int `json:"file_mib"`
	ExpandedMiB int `json:"expanded_mib"`
	Entries     int `json:"entries"`
	Depth       int `json:"depth"`
}

func (l Limits) Valid() bool {
	return l.FileMiB >= 1 && l.FileMiB <= 2048 && l.ExpandedMiB >= 1 && l.ExpandedMiB <= 8192 &&
		l.Entries >= 1 && l.Entries <= 100000 && l.Depth >= 0 && l.Depth <= 16
}

type Result struct {
	Whitelisted   bool           `json:"quarantine_whitelisted,omitempty"`
	Status        string         `json:"status"`
	Reason        string         `json:"reason,omitempty"`
	Type          string         `json:"media_type,omitempty"`
	SHA256        string         `json:"sha256,omitempty"`
	Size          int64          `json:"size_bytes"`
	Entries       int            `json:"archive_entries"`
	ExpandedBytes int64          `json:"archive_expanded_bytes"`
	Depth         int            `json:"archive_depth"`
	Analysis      *detect.Result `json:"analysis,omitempty"`
	ImageArchive  *ImageArchive  `json:"image_archive,omitempty"`
}

func Inspect(input io.Reader, size int64, limits Limits) Result {
	return inspect(input, size, limits, "", nil)
}

func InspectWithRules(input io.Reader, size int64, limits Limits, name string, engine *detect.Engine) Result {
	return inspect(input, size, limits, name, engine.NewRun())
}

func inspect(input io.Reader, size int64, limits Limits, name string, analysis *detect.Run) Result {
	if !limits.Valid() || size < 0 {
		return Result{Status: "failed", Reason: "invalid_input"}
	}
	if size > int64(limits.FileMiB)*MiB {
		return Result{Status: "partial", Reason: "file_size_limit", Size: size}
	}
	raw := &io.LimitedReader{R: input, N: size + 1}
	hash := sha256.New()
	stream := bufio.NewReader(io.TeeReader(raw, hash))
	kind, err := identify(stream)
	if err != nil {
		return Result{Status: "failed", Reason: "read_error"}
	}
	work := archiveBudget{limits: limits, analysis: analysis}
	var image *ImageArchive
	var inspection error
	// At this point the sequential reader has advanced during identify. The bytes
	// already buffered by Peek still belong to the same bounded stream.
	if kind == tarType && analysis != nil && limits.Depth > 0 {
		if file, ok := input.(interface {
			io.ReaderAt
			io.Seeker
		}); ok {
			if current, err := file.Seek(0, io.SeekCurrent); err == nil && current >= int64(stream.Buffered()) {
				image, inspection = work.inspectImageArchive(io.NewSectionReader(file, current-int64(stream.Buffered()), size))
			}
		}
	}
	if image == nil {
		inspection = work.visit(stream, kind, 1, name, 0)
	}
	if _, err := io.Copy(io.Discard, stream); err != nil {
		return Result{Status: "failed", Reason: "read_error"}
	}
	if raw.N != 1 {
		return Result{Status: "failed", Reason: "file_changed"}
	}
	result := Result{Status: "inspected", Type: kind, SHA256: hex.EncodeToString(hash.Sum(nil)), Size: size,
		Entries: work.entries, ExpandedBytes: work.expanded, Depth: work.depth, ImageArchive: image}
	if analysis != nil {
		result.Analysis = analysis.Finish(result.SHA256, inspection != nil || work.imageContentSkipped)
	}
	if inspection == nil {
		return result
	}
	result.Status = "partial"
	var reason issue
	if !errors.As(inspection, &reason) {
		reason = invalidArchive
	}
	switch reason {
	case encryptedArchive, unsupportedArchive, unsupportedEntry:
		result.Status = "unsupported"
	case stagingFailed:
		result.Status = "failed"
	}
	result.Reason = string(reason)
	return result
}

const (
	zipType  = "application/zip"
	gzipType = "application/gzip"
	tarType  = "application/x-tar"
	rarType  = "application/vnd.rar"
	sevenZip = "application/x-7z-compressed"
	bzipType = "application/x-bzip2"
	xzType   = "application/x-xz"
	zstdType = "application/zstd"
)

func identify(input *bufio.Reader) (string, error) {
	data, err := input.Peek(512)
	if err != nil && err != io.EOF {
		return "", err
	}
	for _, magic := range []struct{ prefix, kind string }{
		{"PK\x03\x04", zipType}, {"PK\x05\x06", zipType}, {"PK\x07\x08", zipType},
		{"\x1f\x8b\x08", gzipType}, {"Rar!\x1a\x07", rarType}, {"7z\xbc\xaf\x27\x1c", sevenZip},
		{"BZh", bzipType}, {"\xfd7zXZ\x00", xzType}, {"\x28\xb5\x2f\xfd", zstdType},
	} {
		if bytes.HasPrefix(data, []byte(magic.prefix)) {
			return magic.kind, nil
		}
	}
	if len(data) == 512 {
		if bytes.Equal(data[257:262], []byte("ustar")) {
			return tarType, nil
		}
		if header, _ := tar.NewReader(bytes.NewReader(data)).Next(); header != nil {
			return tarType, nil
		}
	}
	return http.DetectContentType(data), nil
}
