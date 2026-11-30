// Package targetpath validates Linux target paths without resolving links.
package targetpath

import (
	"path"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type Stamp struct {
	Device   uint64 `json:"device"`
	Inode    uint64 `json:"inode"`
	Size     int64  `json:"size"`
	Mode     uint32 `json:"mode"`
	Modified int64  `json:"modified_ns"`
	Changed  int64  `json:"changed_ns"`
}

func (s Stamp) LastChange() time.Time { return time.Unix(0, s.Changed) }

func Absolute(value string) bool {
	if value == "/" || !strings.HasPrefix(value, "/") || !clean(value) {
		return false
	}
	for _, root := range []string{"/proc", "/sys", "/dev"} {
		if Within(root, value) {
			return false
		}
	}
	return true
}

func Relative(value string) bool {
	return !strings.HasPrefix(value, "/") && value != ".." && !strings.HasPrefix(value, "../") && clean(value)
}

func clean(value string) bool {
	return len(value) > 0 && len(value) <= 4096 && utf8.ValidString(value) && value != "." && path.Clean(value) == value &&
		!strings.Contains(value, "\\") && strings.IndexFunc(value, unicode.IsControl) < 0
}

func Within(root, value string) bool {
	return root == value || strings.HasPrefix(value, root+"/")
}
