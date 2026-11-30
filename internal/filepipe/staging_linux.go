package filepipe

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func stageZip(input io.Reader) (*os.File, int64, error) {
	fd, err := unix.MemfdCreate("heemalscan-archive", unix.MFD_CLOEXEC|unix.MFD_NOEXEC_SEAL)
	if err != nil {
		return nil, 0, stagingFailed
	}
	file := os.NewFile(uintptr(fd), "archive")
	size, err := io.Copy(struct{ io.Writer }{file}, input)
	if err != nil {
		file.Close()
		var writeFailure *os.PathError
		if errors.As(err, &writeFailure) && writeFailure.Op == "write" {
			return nil, 0, stagingFailed
		}
		return nil, 0, err
	}
	_, err = unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL)
	if err != nil {
		file.Close()
		return nil, 0, stagingFailed
	}
	return file, size, nil
}
