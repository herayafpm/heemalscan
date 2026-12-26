package targetpath

import (
	"strings"
	"testing"
	"time"
)

func TestAbsolute(t *testing.T) {
	cases := []struct {
		value string
		want  bool
	}{
		{"/srv/data", true},
		{"/home/user/project/file.txt", true},
		{"/proc2/data", true},
		{"/syslog/data", true},
		{"/" + strings.Repeat("a", 4095), true},
		{"/", false},
		{"relative/path", false},
		{".", false},
		{"", false},
		{"/proc", false},
		{"/proc/self/environ", false},
		{"/sys", false},
		{"/sys/kernel", false},
		{"/dev", false},
		{"/dev/null", false},
		{"/srv/../etc", false},
		{"/srv//data", false},
		{"/srv/./data", false},
		{"/srv/data/", false},
		{`/srv\data`, false},
		{"/srv/\x00data", false},
		{"/srv/\ndata", false},
		{string([]byte{'/', 0xff}), false},
		{"/" + strings.Repeat("a", 4096), false},
	}
	for _, tc := range cases {
		if got := Absolute(tc.value); got != tc.want {
			t.Errorf("Absolute(%.60q) = %v, want %v", tc.value, got, tc.want)
		}
	}
}

func TestRelative(t *testing.T) {
	cases := []struct {
		value string
		want  bool
	}{
		{"file.txt", true},
		{"dir/file.txt", true},
		{"..hidden", true},
		{"a..b", true},
		{strings.Repeat("a", 4096), true},
		{"", false},
		{".", false},
		{"..", false},
		{"../secret", false},
		{"/absolute", false},
		{"a/../b", false},
		{"a//b", false},
		{"a/./b", false},
		{"a/", false},
		{`a\b`, false},
		{"a\nb", false},
		{string([]byte{'a', 0xff}), false},
		{strings.Repeat("a", 4097), false},
	}
	for _, tc := range cases {
		if got := Relative(tc.value); got != tc.want {
			t.Errorf("Relative(%.60q) = %v, want %v", tc.value, got, tc.want)
		}
	}
}

func TestWithinAndStamp(t *testing.T) {
	cases := []struct {
		root, value string
		want        bool
	}{
		{"/srv", "/srv", true},
		{"/srv", "/srv/data", true},
		{"/srv", "/srv2/data", false},
		{"/srv", "/srv/../etc", true},
		{"/proc", "/proc/self", true},
		{"/", "/", true},
		{"/", "/srv", false},
	}
	for _, tc := range cases {
		if got := Within(tc.root, tc.value); got != tc.want {
			t.Errorf("Within(%q, %q) = %v, want %v", tc.root, tc.value, got, tc.want)
		}
	}
	stamp := Stamp{Changed: int64(2 * time.Second)}
	if got := stamp.LastChange(); !got.Equal(time.Unix(0, int64(2*time.Second))) {
		t.Errorf("LastChange() = %v", got)
	}
}
