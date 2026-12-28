//go:build linux && (amd64 || arm64)

package uploads

import (
	"errors"
	"os"

	"github.com/herayafpm/heemalscan/internal/targetpath"
	"golang.org/x/sys/unix"
)

func openStorage(path string) (*storage, error) {
	root, _, err := targetpath.OpenRoot(path)
	if err != nil {
		return nil, ErrStorage
	}
	defer root.Close()
	dir, err := targetpath.OpenDirectory(int(root.Fd()), "")
	if err != nil {
		return nil, ErrStorage
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &st); err != nil || st.Uid != uint32(unix.Geteuid()) || st.Mode&0777 != 0700 {
		dir.Close()
		return nil, errors.New("staging upload harus dimiliki proses pusat dengan izin 0700")
	}
	return &storage{dir: dir}, nil
}

func (s *storage) create(id string) (*os.File, error) {
	fd, err := unix.Openat(int(s.dir.Fd()), id+".blob", unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_WRONLY|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, ErrStorage
	}
	return os.NewFile(uintptr(fd), "upload-staging"), nil
}

func (s *storage) open(id string, size int64) (*os.File, error) {
	fd, err := unix.Openat(int(s.dir.Fd()), id+".blob", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrStorage
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Uid != uint32(unix.Geteuid()) ||
		st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Mode&0777 != 0600 || st.Size != size {
		unix.Close(fd)
		return nil, ErrStorage
	}
	return os.NewFile(uintptr(fd), "upload-staging"), nil
}

func (s *storage) remove(id string) error {
	err := unix.Unlinkat(int(s.dir.Fd()), id+".blob", 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return ErrStorage
	}
	return s.dir.Sync()
}

func (s *storage) hasSpace(reservations int64, diskGiB, diskPercent int) bool {
	var fs unix.Statfs_t
	if unix.Fstatfs(int(s.dir.Fd()), &fs) != nil || fs.Bsize <= 0 {
		return false
	}
	blocks := uint64(fs.Bsize)
	extra := (uint64(reservations) + blocks - 1) / blocks
	reserve := max((uint64(diskGiB)*(1<<30)+blocks-1)/blocks, fs.Blocks/100*uint64(diskPercent))
	return fs.Bavail >= reserve && fs.Bavail-reserve >= extra
}
