package updatepkg

import (
	"io"
	"slices"
	"strconv"
	"strings"
)

// Validate the container framing without unpacking tar members or running package scripts.
func validateDeb(payload io.ReaderAt, total int64) error {
	var magic [8]byte
	if _, err := payload.ReadAt(magic[:], 0); err != nil || string(magic[:]) != "!<arch>\n" {
		return ErrInvalid
	}
	offset := int64(len(magic))
	stage := 0
	for offset < total {
		var header [60]byte
		if _, err := payload.ReadAt(header[:], offset); err != nil || string(header[58:]) != "`\n" {
			return ErrInvalid
		}
		name := strings.TrimSuffix(strings.TrimSpace(string(header[:16])), "/")
		size, err := strconv.ParseInt(strings.TrimSpace(string(header[48:58])), 10, 64)
		start := offset + 60
		if err != nil || name == "" || size < 0 || size > total-start || size+size%2 > total-start {
			return ErrInvalid
		}
		switch stage {
		case 0:
			var version [4]byte
			if name != "debian-binary" || size != 4 {
				return ErrInvalid
			}
			if _, err := payload.ReadAt(version[:], start); err != nil || string(version[:]) != "2.0\n" {
				return ErrInvalid
			}
			stage++
		case 1, 2:
			if strings.HasPrefix(name, "_") {
				break
			}
			prefix := "control.tar"
			suffixes := []string{"", ".gz", ".xz", ".zst"}
			if stage == 2 {
				prefix = "data.tar"
				suffixes = append(suffixes, ".bz2", ".lzma")
			}
			suffix, ok := strings.CutPrefix(name, prefix)
			if !ok || size == 0 || !slices.Contains(suffixes, suffix) {
				return ErrInvalid
			}
			stage++
		}
		offset = start + size + size%2
	}
	if stage != 3 || offset != total {
		return ErrInvalid
	}
	return nil
}
