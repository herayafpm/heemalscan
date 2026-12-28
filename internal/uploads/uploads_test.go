package uploads

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/filepipe"
	"github.com/herayafpm/heemalscan/internal/workerbox"
)

func TestSafeFilename(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
		valid bool
	}{
		{"simple", "report.pdf", "report.pdf", true},
		{"windows separator", `C:\Users\a\report.pdf`, "report.pdf", true},
		{"unix traversal", "../../etc/passwd", "passwd", true},
		{"windows traversal", `..\..\etc\passwd`, "passwd", true},
		{"nested path", "dir/file.txt", "file.txt", true},
		{"unicode", "é.txt", "é.txt", true},
		{"max length", strings.Repeat("a", 180), strings.Repeat("a", 180), true},
		{"empty", "", "", false},
		{"whitespace", "   ", "", false},
		{"slash only", "/", "", false},
		{"dot", ".", "", false},
		{"dotdot", "..", "", false},
		{"trailing dotdot", "dir/..", "", false},
		{"too long", strings.Repeat("a", 181), "", false},
		{"nul byte", "bad\x00name", "", false},
		{"control character", "bad\nname", "", false},
		{"format character", "bad\u200ename", "", false},
		{"invalid utf8", string([]byte{'a', 0xff}), "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := safeFilename(tc.input)
			if !tc.valid {
				if !errors.Is(err, ErrInvalid) || got != "" {
					t.Fatalf("safeFilename() = %q, %v; want ErrInvalid", got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("safeFilename() = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestCanUploadAndServiceLimits(t *testing.T) {
	for _, tc := range []struct {
		role auth.Role
		want bool
	}{
		{auth.Admin, true},
		{auth.Operator, true},
		{auth.Viewer, false},
		{auth.Role("unknown"), false},
	} {
		if got := CanUpload(auth.Principal{Role: tc.role}); got != tc.want {
			t.Errorf("CanUpload(%q) = %v, want %v", tc.role, got, tc.want)
		}
	}

	service := &Service{options: Options{FileMiB: 100}, receiving: make(chan struct{}, 8)}
	if got := service.MaxBytes(); got != 100*filepipe.MiB {
		t.Errorf("MaxBytes() = %d, want %d", got, 100*filepipe.MiB)
	}
	for i := range 8 {
		if !service.Acquire() {
			t.Fatalf("Acquire() failed at slot %d", i)
		}
	}
	if service.Acquire() {
		t.Fatal("Acquire() succeeded beyond capacity")
	}
	service.Release()
	if !service.Acquire() {
		t.Fatal("Acquire() failed after Release()")
	}
}

func TestNewRejectsInvalidOptionsBeforeDatabase(t *testing.T) {
	ctx := context.Background()
	validWorker := workerbox.Options{
		Binary: "/usr/bin/worker", Cgroup: "heemal", DiskPath: "/var/lib/upload",
		UID: 1000, GID: 1000, CPUPercent: 50, MemoryMiB: 256, Timeout: 30 * time.Second,
		DiskGiB: 1, DiskPercent: 10,
	}
	valid := Options{Staging: "/var/lib/upload", Worker: validWorker, FileMiB: 100, QuotaMiB: 1000}
	cases := []struct {
		name   string
		mutate func(*Options)
	}{
		{"file too small", func(o *Options) { o.FileMiB = 0 }},
		{"file too large", func(o *Options) { o.FileMiB = 2049 }},
		{"quota below file", func(o *Options) { o.QuotaMiB = 99 }},
		{"quota too large", func(o *Options) { o.QuotaMiB = 65537 }},
		{"invalid worker", func(o *Options) { o.Worker.Binary = "" }},
		{"timeout too long", func(o *Options) { o.Worker.Timeout = 61 * time.Second }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			options := valid
			tc.mutate(&options)
			if _, err := New(ctx, nil, options); !errors.Is(err, ErrInvalid) {
				t.Fatalf("New() error = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestQuotaWarningThresholds(t *testing.T) {
	const quota = int64(1000)
	for _, tc := range []struct {
		used int64
		want string
	}{
		{0, "ok"},
		{799, "ok"},
		{800, "warning"},
		{949, "warning"},
		{950, "critical"},
		{1000, "critical"},
	} {
		if got := quotaWarning(tc.used, quota, 80, 95); got != tc.want {
			t.Errorf("quotaWarning(%d) = %q, want %q", tc.used, got, tc.want)
		}
	}
	if got := quotaWarning(500, 0, 80, 95); got != "ok" {
		t.Errorf("quotaWarning with zero quota = %q, want ok", got)
	}
}

func TestContextualReader(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	reader := contextualReader{ctx: ctx, Reader: strings.NewReader("payload")}
	cancel()
	buffer := make([]byte, 4)
	if n, err := reader.Read(buffer); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("Read(canceled) = %d, %v", n, err)
	}
	reader = contextualReader{ctx: context.Background(), Reader: strings.NewReader("payload")}
	data, err := io.ReadAll(reader)
	if err != nil || string(data) != "payload" {
		t.Fatalf("ReadAll() = %q, %v", data, err)
	}
}
