//go:build linux && (amd64 || arm64)

package workerbox

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/inventory"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"golang.org/x/sys/unix"
)

type runtimeCommand struct {
	location string
	resolved *regexp.Regexp
	args     []string
	prefix   string
}

var runtimeCommands = map[string]runtimeCommand{
	"php":    {"usr/bin/php", regexp.MustCompile(`^/usr/bin/php(?:[0-9]+\.[0-9]+)?$`), []string{"-n", "-v"}, "PHP"},
	"node":   {"usr/bin/node", regexp.MustCompile(`^/usr/bin/node(?:js)?$`), []string{"--version"}, ""},
	"python": {"usr/bin/python3", regexp.MustCompile(`^/usr/bin/python3(?:\.[0-9]+)?$`), []string{"-I", "-S", "--version"}, "Python"},
}

func HostRuntimes(ctx context.Context, o Options, projectRoot string) ([]agentlink.Component, bool) {
	if o.InventoryRuntimes == "" {
		return nil, true
	}
	if !o.Valid() || !o.ValidInventory() || unix.Geteuid() == int(o.UID) || unix.Getegid() == int(o.GID) {
		return nil, false
	}
	var results []agentlink.Component
	complete := true
	for name := range strings.SplitSeq(o.InventoryRuntimes, ",") {
		spec := runtimeCommands[name]
		version := readRuntimeVersion(ctx, spec, o, projectRoot)
		item := agentlink.Component{Ecosystem: name, Name: name, Version: version, Source: "host_runtime", Location: spec.location, Kind: "runtime"}
		if !inventory.ValidComponent(item) {
			complete = false
			continue
		}
		results = append(results, item)
	}
	return results, complete
}

func readRuntimeVersion(ctx context.Context, spec runtimeCommand, o Options, projectRoot string) string {
	// Only root-owned, non-writable system executables at the fixed allowed names are eligible.
	for _, dir := range []string{"/usr", "/usr/bin"} {
		var st unix.Stat_t
		if unix.Lstat(dir, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0022 != 0 {
			return ""
		}
	}
	resolved, err := filepath.EvalSymlinks("/" + spec.location)
	if err != nil || !spec.resolved.MatchString(resolved) || targetpath.Within(projectRoot, resolved) {
		return ""
	}
	binary, err := targetpath.OpenExecutable(resolved)
	if err != nil {
		return ""
	}
	defer binary.Close()
	var st unix.Stat_t
	if unix.Fstat(int(binary.Fd()), &st) != nil || st.Uid != 0 || !runtimeELF(binary) {
		return ""
	}
	group, err := openGroup(o)
	if err != nil {
		return ""
	}
	defer group.Close()
	work, cancel := context.WithTimeout(ctx, min(o.Timeout, 4*time.Second))
	defer cancel()
	output := cappedOutput{limit: maxWorkerOutput}
	cmd := exec.CommandContext(work, "/proc/self/fd/3", spec.args...)
	cmd.Dir = "/"
	cmd.Env = []string{"LANG=C", "LC_ALL=C"}
	cmd.ExtraFiles = []*os.File{binary}
	cmd.Stdout, cmd.Stderr = &output, io.Discard
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential:  &syscall.Credential{Uid: o.UID, Gid: o.GID, Groups: []uint32{}},
		UseCgroupFD: true, CgroupFD: group.child, Setpgid: true, Pdeathsig: syscall.SIGKILL,
	}
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil || len(output.value) > output.limit {
		return ""
	}
	line, _, _ := strings.Cut(string(output.value), "\n")
	fields := strings.Fields(line)
	if spec.prefix == "" && len(fields) == 1 && strings.HasPrefix(fields[0], "v") {
		return fields[0]
	}
	if len(fields) >= 2 && fields[0] == spec.prefix {
		return fields[1]
	}
	return ""
}

func runtimeELF(binary *os.File) bool {
	input, err := os.Open("/proc/self/fd/" + strconv.FormatUint(uint64(binary.Fd()), 10))
	if err != nil {
		return false
	}
	defer input.Close()
	var magic [4]byte
	_, capErr := unix.Fgetxattr(int(input.Fd()), "security.capability", nil)
	if !errors.Is(capErr, unix.ENODATA) && !errors.Is(capErr, unix.ENOTSUP) {
		return false
	}
	_, err = io.ReadFull(input, magic[:])
	return err == nil && string(magic[:]) == "\x7fELF"
}
