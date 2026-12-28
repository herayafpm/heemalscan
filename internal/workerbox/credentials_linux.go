//go:build linux && (amd64 || arm64)

package workerbox

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// PrepareController retains effective UID/GID switching while preventing those capabilities from surviving a child exec.
func PrepareController() error {
	var caps [2]unix.CapUserData
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	if err := unix.Capget(&header, &caps[0]); err != nil {
		return err
	}
	if caps[0].Inheritable == 0 && caps[1].Inheritable == 0 {
		return nil
	}
	// Ambient capabilities must also be inheritable. Dropping the inheritable set clears both.
	caps[0].Inheritable, caps[1].Inheritable = 0, 0
	if _, _, errno := syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&caps[0])), 0); errno != 0 {
		return fmt.Errorf("gagal mencabut kapabilitas warisan worker: %w", errno)
	}
	return nil
}
