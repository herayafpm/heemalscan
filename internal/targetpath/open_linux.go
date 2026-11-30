package targetpath

import (
	"errors"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type Identity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

const confined = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS

func OpenRoot(value string) (*os.File, Identity, error) {
	if !Absolute(value) {
		return nil, Identity{}, errors.New("path target tidak valid")
	}
	fd, st, err := openAbsolute(value, unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return nil, Identity{}, err
	}
	return os.NewFile(uintptr(fd), "target-root"), Identity{Device: st.Dev, Inode: st.Ino}, nil
}

// OpenExecutable pins a trusted local executable before passing it to exec.
func OpenExecutable(value string) (*os.File, error) {
	if !Absolute(value) {
		return nil, errors.New("path binary worker tidak valid")
	}
	fd, st, err := openAbsolute(value, unix.O_PATH)
	if err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0022 != 0 || st.Mode&06000 != 0 || st.Mode&0111 == 0 ||
		(st.Uid != 0 && st.Uid != uint32(unix.Geteuid())) {
		unix.Close(fd)
		return nil, errors.New("binary worker harus executable dan hanya dapat diubah oleh pemilik tepercaya")
	}
	return os.NewFile(uintptr(fd), "worker-binary"), nil
}

func openAbsolute(value string, flags uint64) (int, unix.Stat_t, error) {
	var st unix.Stat_t
	base, err := unix.Open("/", unix.O_PATH|unix.O_CLOEXEC|unix.O_DIRECTORY, 0)
	if err != nil {
		return -1, st, err
	}
	defer unix.Close(base)
	fd, err := unix.Openat2(base, strings.TrimPrefix(value, "/"), &unix.OpenHow{Flags: flags | unix.O_CLOEXEC, Resolve: confined})
	if err != nil {
		return -1, st, err
	}
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return -1, st, err
	}
	return fd, st, nil
}

// ProbeDirectory checks read and search permissions under the worker's own UID.
func ProbeDirectory(root int) error {
	if err := unix.Faccessat(root, "", unix.R_OK|unix.X_OK, unix.AT_EMPTY_PATH|unix.AT_EACCESS); err != nil {
		return err
	}
	fd, err := unix.Openat2(root, ".", &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: confined | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

// OpenDirectory reopens a directory beneath the pinned root without mount or symlink traversal.
func OpenDirectory(root int, relative string) (*os.File, error) {
	if relative == "" {
		relative = "."
	} else if !Relative(relative) {
		return nil, ErrUnsafeFile
	}
	fd, err := unix.Openat2(root, relative, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: confined | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "/proc/self/fd/"+strconv.Itoa(fd)), nil
}

func stamp(st unix.Stat_t) Stamp {
	return Stamp{st.Dev, st.Ino, st.Size, st.Mode, st.Mtim.Nano(), st.Ctim.Nano()}
}

func RegularStamp(root int, relative string) (Stamp, error) {
	fd, st, err := regularMetadata(root, relative)
	if err != nil {
		return Stamp{}, err
	}
	defer unix.Close(fd)
	return stamp(st), nil
}

func ExecutableStamp(path string) (Stamp, error) {
	file, err := OpenExecutable(path)
	if err != nil {
		return Stamp{}, err
	}
	defer file.Close()
	var st unix.Stat_t
	err = unix.Fstat(int(file.Fd()), &st)
	return stamp(st), err
}

// CheckRegular opens metadata only, so checking a FIFO or device never opens it for I/O.
func CheckRegular(root int, relative string) error {
	fd, _, err := regularMetadata(root, relative)
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

var ErrUnsafeFile = errors.New("file bukan file reguler dalam cakupan target")

func regularMetadata(root int, relative string) (int, unix.Stat_t, error) {
	var st unix.Stat_t
	if !Relative(relative) {
		return -1, st, ErrUnsafeFile
	}
	fd, err := unix.Openat2(root, relative, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: confined | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EXDEV) {
			err = ErrUnsafeFile
		}
		return -1, st, err
	}
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return -1, st, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
		unix.Close(fd)
		return -1, st, ErrUnsafeFile
	}
	return fd, st, nil
}

type RegularFile struct {
	*os.File
	before unix.Stat_t
}

func OpenRegular(root int, relative string) (*RegularFile, error) {
	fd, before, err := regularMetadata(root, relative)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	// Reopen the verified inode, so name replacement cannot turn this into a device open.
	readFD, err := unix.Open("/proc/self/fd/"+strconv.Itoa(fd), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	var opened unix.Stat_t
	if err := unix.Fstat(readFD, &opened); err != nil || !sameFile(before, opened) {
		unix.Close(readFD)
		return nil, ErrUnsafeFile
	}
	return &RegularFile{File: os.NewFile(uintptr(readFD), "target-file"), before: before}, nil
}

func (f *RegularFile) Size() int64 { return f.before.Size }

func (f *RegularFile) Unchanged(root int, relative string) bool {
	fd, current, err := regularMetadata(root, relative)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	return sameFile(f.before, current)
}

func sameFile(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Size == b.Size && a.Nlink == b.Nlink &&
		a.Ctim == b.Ctim && a.Mtim == b.Mtim && a.Mode == b.Mode
}
