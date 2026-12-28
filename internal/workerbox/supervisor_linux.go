//go:build linux && (amd64 || arm64)

package workerbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/filepipe"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"golang.org/x/sys/unix"
)

const probeOK = "HEEMALSCAN_WORKER_OK\n"

// ProbeWorker is the fixed child mode. The only target capability is directory FD 3.
func ProbeWorker() error {
	if err := enterTarget(); err != nil {
		return err
	}
	_, err := io.WriteString(os.Stdout, probeOK)
	return err
}

func enterTarget() error {
	if unix.Geteuid() == 0 || unix.Getegid() == 0 {
		return ErrDenied
	}
	// FD 4 was needed only to pin the executable across exec.
	_ = unix.Close(4)
	if err := Enter(3); err != nil {
		return err
	}
	if err := targetpath.ProbeDirectory(3); err != nil {
		return ErrDenied
	}
	return nil
}

type cappedOutput struct {
	value []byte
	limit int
}

const maxWorkerOutput = 8 * 1024
const maxInspectionOutput = 16*1024 + filepipe.MaxImageInventoryBytes

func (c *cappedOutput) Write(data []byte) (int, error) {
	c.value = append(c.value, data[:min(len(data), c.limit+1-len(c.value))]...)
	return len(data), nil
}

func Probe(ctx context.Context, root *os.File, o Options) error {
	output, err := runWorker(ctx, root, o, "--target-probe", nil)
	if err == nil && string(output) != probeOK {
		return ErrUnavailable
	}
	return err
}

func runWorker(ctx context.Context, root *os.File, o Options, mode string, input io.Reader) ([]byte, error) {
	if !o.Valid() || root == nil || o.UID == uint32(unix.Geteuid()) || o.GID == uint32(unix.Getegid()) {
		return nil, ErrUnavailable
	}
	if err := checkDisk(o); err != nil {
		return nil, err
	}
	binary, err := targetpath.OpenExecutable(o.Binary)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer binary.Close()

	group, err := openGroup(o)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer group.Close()
	work, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	output := cappedOutput{limit: maxWorkerOutput}
	switch mode {
	case "--inventory":
		output.limit = agentlink.MaxInventoryBytes
	case "--inspect-file", "--inspect-upload":
		output.limit = maxInspectionOutput
	}
	cmd := exec.CommandContext(work, "/proc/self/fd/4", mode)
	cmd.Dir = "/"
	cmd.Env = []string{"LANG=C", "GOMAXPROCS=2"}
	cmd.Stdout = &output
	cmd.Stderr = io.Discard
	cmd.Stdin = input
	cmd.ExtraFiles = []*os.File{root, binary}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential:  &syscall.Credential{Uid: o.UID, Gid: o.GID, Groups: []uint32{}},
		UseCgroupFD: true, CgroupFD: group.child, Setpgid: true, Pdeathsig: syscall.SIGKILL,
	}
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	err = cmd.Wait()
	if work.Err() != nil {
		return nil, ErrTimeout
	}
	if err != nil {
		if group.oomKilled() {
			return nil, ErrOOM
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 4 {
			return nil, ErrDenied
		}
		return nil, ErrUnavailable
	}
	if len(output.value) > output.limit {
		return nil, ErrUnavailable
	}
	return output.value, nil
}

func checkDisk(o Options) error {
	var fs unix.Statfs_t
	if err := unix.Statfs(o.DiskPath, &fs); err != nil || fs.Bsize <= 0 {
		return ErrUnavailable
	}
	block := uint64(fs.Bsize)
	required := max(uint64(o.DiskGiB)*(1<<30)/block, fs.Blocks/100*uint64(o.DiskPercent))
	if fs.Bavail < required {
		return ErrDisk
	}
	return nil
}

type cgroup struct {
	parent int
	child  int
	name   string
}

func openGroup(o Options) (*cgroup, error) {
	if !filepath.IsAbs(o.Cgroup) || filepath.Clean(o.Cgroup) != o.Cgroup || o.Cgroup == "/sys/fs/cgroup" {
		return nil, errors.New("gunakan subgrup cgroup v2 yang didelegasikan")
	}
	parent, err := unix.Open(o.Cgroup, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(parent, &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		unix.Close(parent)
		return nil, errors.New("direktori bukan cgroup v2")
	}
	name := "worker-" + agentlink.NewID()
	if err := unix.Mkdirat(parent, name, 0700); err != nil {
		unix.Close(parent)
		return nil, err
	}
	child, err := unix.Openat(parent, name, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = unix.Unlinkat(parent, name, unix.AT_REMOVEDIR)
		unix.Close(parent)
		return nil, err
	}
	group := &cgroup{parent: parent, child: child, name: name}
	limits := []struct{ name, value string }{
		{"cpu.max", fmt.Sprintf("%d 100000", o.CPUPercent*1000)},
		{"memory.max", strconv.FormatInt(int64(o.MemoryMiB)*(1<<20), 10)},
		{"memory.swap.max", "0"}, {"memory.oom.group", "1"}, {"pids.max", "64"},
	}
	for _, limit := range limits {
		if err := group.write(limit.name, limit.value); err != nil {
			group.Close()
			return nil, err
		}
	}
	kill, err := unix.Openat(child, "cgroup.kill", unix.O_WRONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		group.Close()
		return nil, err
	}
	unix.Close(kill)
	return group, nil
}

func (g *cgroup) write(name, value string) error {
	fd, err := unix.Openat(g.child, name, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	n, err := unix.Write(fd, []byte(value))
	if err == nil && n != len(value) {
		return io.ErrShortWrite
	}
	return err
}

func (g *cgroup) oomKilled() bool {
	fd, err := unix.Openat(g.child, "memory.events", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	file := os.NewFile(uintptr(fd), "memory.events")
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 4096))
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		key, value, ok := strings.Cut(line, " ")
		if ok && key == "oom_kill" {
			count, _ := strconv.Atoi(value)
			return count > 0
		}
	}
	return false
}

func (g *cgroup) Close() {
	_ = g.write("cgroup.kill", "1")
	_ = unix.Close(g.child)
	defer unix.Close(g.parent)
	for range 25 {
		err := unix.Unlinkat(g.parent, g.name, unix.AT_REMOVEDIR)
		if !errors.Is(err, unix.EBUSY) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}
