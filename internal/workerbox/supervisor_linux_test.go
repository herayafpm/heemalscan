//go:build linux && (amd64 || arm64)

package workerbox

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/targetpath"
	"golang.org/x/sys/unix"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && (os.Args[1] == "--inspect-file" || os.Args[1] == "--inspect-upload") {
		if err := Enter(-1); err != nil {
			os.Exit(5)
		}
		if _, err := io.Copy(os.Stdout, os.Stdin); err != nil {
			os.Exit(6)
		}
		os.Exit(0)
	}
	if len(os.Args) != 2 || os.Args[1] != "--target-probe" {
		os.Exit(m.Run())
	}
	_ = unix.Close(4)
	if Enter(3) != nil {
		os.Exit(5)
	}
	if targetpath.ProbeDirectory(3) != nil {
		os.Exit(4)
	}
	for _, name := range []string{"/etc/passwd", "/proc/self/fd/3/escape"} {
		if file, err := os.Open(name); !errors.Is(err, os.ErrPermission) {
			if file != nil {
				file.Close()
			}
			os.Exit(6)
		}
	}
	if fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0); !errors.Is(err, unix.EPERM) {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		os.Exit(7)
	}
	if err := os.WriteFile("/proc/self/fd/3/new-file", []byte("blocked"), 0600); !errors.Is(err, os.ErrPermission) {
		os.Exit(8)
	}
	mode, err := os.ReadFile("/proc/self/fd/3/mode")
	if err != nil {
		os.Exit(9)
	}
	switch string(mode) {
	case "oom":
		memory, err := unix.Mmap(-1, 0, 192<<20, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
		if err != nil {
			os.Exit(10)
		}
		for idx := 0; idx < len(memory); idx += 4096 {
			memory[idx] = 1
		}
		os.Exit(11)
	case "timeout":
		time.Sleep(10 * time.Second)
		os.Exit(12)
	}
	_, _ = io.WriteString(os.Stdout, probeOK)
	os.Exit(0)
}

func TestWorkerIsolationOnLinux(t *testing.T) {
	group := os.Getenv("HEEMALSCAN_TEST_CGROUP_PARENT")
	if group == "" {
		t.Skip("set HEEMALSCAN_TEST_CGROUP_PARENT to a disposable cgroup v2 subtree")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir()
	if err := os.Chmod(path, 0777); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(path, "escape")); err != nil {
		t.Fatal(err)
	}
	root, _, err := targetpath.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	o := Options{Binary: binary, Cgroup: group, UID: 65534, GID: 65534, DiskPath: path,
		CPUPercent: 50, MemoryMiB: 128, Timeout: 3 * time.Second, DiskGiB: 1, DiskPercent: 1}
	t.Run("inspection output budget", func(t *testing.T) {
		for _, mode := range []string{"--inspect-file", "--inspect-upload"} {
			report := strings.Repeat("x", 9*1024)
			out, err := runWorker(context.Background(), root, o, mode, strings.NewReader(report))
			if err != nil || string(out) != report {
				t.Fatalf("%s truncated a bounded inspection report: %v", mode, err)
			}
			tooLarge := strings.Repeat("x", maxInspectionOutput+1)
			if _, err := runWorker(context.Background(), root, o, mode, strings.NewReader(tooLarge)); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("%s accepted an over-limit report: %v", mode, err)
			}
		}
	})
	for _, test := range []struct {
		name string
		want error
	}{
		{"ok", nil},
		{"oom", ErrOOM},
		{"timeout", ErrTimeout},
		{"ok-after-limit", nil},
		{"disk", ErrDisk},
		{"acl", ErrDenied},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(path, "mode"), []byte(test.name), 0644); err != nil {
				t.Fatal(err)
			}
			options := o
			if test.name == "disk" {
				options.DiskPercent = 90
				options.DiskGiB = 1000
			}
			if test.name == "acl" {
				if err := os.Chmod(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := Probe(context.Background(), root, options); !errors.Is(err, test.want) {
				t.Fatalf("probe = %v, want %v", err, test.want)
			}
			children, err := filepath.Glob(filepath.Join(group, "worker-*"))
			if err != nil || len(children) != 0 {
				t.Fatalf("worker cgroups remain: %v (%v)", children, err)
			}
		})
	}
}
