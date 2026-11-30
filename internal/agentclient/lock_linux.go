//go:build linux

package agentclient

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func lockState(file *os.File) error {
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errors.New("direktori identitas sedang dipakai atau tidak mendukung file lock")
	}
	return nil
}
