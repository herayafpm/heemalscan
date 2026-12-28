//go:build linux && amd64

package workerbox

import "golang.org/x/sys/unix"

// legacyDeniedSyscalls adalah syscall yang hanya ada pada ABI x86_64; arm64 hanya
// memakai varian *at yang sudah ditolak di daftar umum.
func legacyDeniedSyscalls() []uint32 {
	return []uint32{
		unix.SYS_CHMOD, unix.SYS_CHOWN, unix.SYS_LCHOWN,
		unix.SYS_UTIME, unix.SYS_UTIMES, unix.SYS_FUTIMESAT,
	}
}
