package targetwatch

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path"
	"slices"
	"strconv"
	"time"

	"github.com/herayafpm/heemalscan/internal/targetpath"
	"golang.org/x/sys/unix"
)

const maxWatches = 8192
const maxPending = 4096

type Change struct {
	Path    string
	Removed bool
}

type pending struct {
	Due     time.Time // zero until a writer closes or moves the file into the target
	Removed bool
}

type Monitor struct {
	fd       int
	dirs     map[int32]string
	pending  map[string]pending
	Rebuild  bool
	Overflow bool
	Degraded bool
}

func New() *Monitor {
	return &Monitor{fd: -1, pending: make(map[string]pending), Rebuild: true}
}

func (m *Monitor) Reset() {
	m.Close()
	clear(m.pending)
	m.dirs = make(map[int32]string)
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	m.Rebuild, m.Overflow = false, false
	m.Degraded = err != nil
	if err == nil {
		m.fd = fd
	}
}

func (m *Monitor) Close() {
	if m.fd >= 0 {
		_ = unix.Close(m.fd)
		m.fd = -1
	}
}

func (m *Monitor) Add(relative string, directory *os.File) {
	if m.fd < 0 || len(m.dirs) == maxWatches {
		m.Degraded = true
		return
	}
	const events = unix.IN_ONLYDIR | unix.IN_CREATE | unix.IN_MODIFY | unix.IN_CLOSE_WRITE |
		unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_DELETE | unix.IN_ATTRIB | unix.IN_MOVE_SELF |
		unix.IN_DELETE_SELF | unix.IN_UNMOUNT
	descriptor, err := unix.InotifyAddWatch(m.fd, "/proc/self/fd/"+strconv.FormatUint(uint64(directory.Fd()), 10), events)
	if err != nil {
		m.Degraded = true
		return
	}
	m.dirs[int32(descriptor)] = relative
}

func (m *Monitor) Poll(now time.Time, delay time.Duration, excluded []string) {
	if m.fd < 0 {
		return
	}
	var data [64 * 1024]byte
	for range 4 {
		n, err := unix.Read(m.fd, data[:])
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			return
		}
		if err != nil || n <= 0 {
			m.markOverflow()
			return
		}
		for event := data[:n]; len(event) >= unix.SizeofInotifyEvent; {
			wd := int32(binary.NativeEndian.Uint32(event[:4]))
			mask := binary.NativeEndian.Uint32(event[4:8])
			size := int(binary.NativeEndian.Uint32(event[12:16]))
			if size > len(event)-unix.SizeofInotifyEvent {
				m.markOverflow()
				return
			}
			entry := event[unix.SizeofInotifyEvent : unix.SizeofInotifyEvent+size]
			name, _, _ := bytes.Cut(entry, []byte{0})
			m.event(wd, mask, string(name), now, delay, excluded)
			event = event[unix.SizeofInotifyEvent+size:]
		}
	}
}

func (m *Monitor) event(wd int32, mask uint32, name string, now time.Time, delay time.Duration, excluded []string) {
	if mask&unix.IN_Q_OVERFLOW != 0 {
		m.markOverflow()
		return
	}
	directory, exists := m.dirs[wd]
	if !exists {
		return
	}
	if mask&(unix.IN_MOVE_SELF|unix.IN_DELETE_SELF|unix.IN_IGNORED|unix.IN_UNMOUNT) != 0 {
		m.dropDirectory(directory)
		m.Rebuild = true
		return
	}
	relative := path.Join(directory, name)
	if name == "" || !targetpath.Relative(relative) || Excluded(excluded, relative) {
		return
	}
	if mask&unix.IN_ISDIR != 0 {
		if mask&(unix.IN_CREATE|unix.IN_MOVED_FROM|unix.IN_MOVED_TO|unix.IN_DELETE) != 0 {
			m.Rebuild = true
			if mask&(unix.IN_MOVED_FROM|unix.IN_DELETE) != 0 {
				m.dropDirectory(relative)
				for file := range m.pending {
					if targetpath.Within(relative, file) {
						delete(m.pending, file)
					}
				}
			}
		}
		return
	}
	if m.Overflow {
		return
	}
	current, exists := m.pending[relative]
	if !exists && len(m.pending) >= maxPending {
		m.markOverflow()
		return
	}
	switch {
	case mask&(unix.IN_DELETE|unix.IN_MOVED_FROM) != 0:
		m.pending[relative] = pending{Due: now, Removed: true}
	case mask&(unix.IN_CLOSE_WRITE|unix.IN_MOVED_TO) != 0:
		m.pending[relative] = pending{Due: now.Add(delay)}
	case mask&(unix.IN_CREATE|unix.IN_MODIFY) != 0:
		m.pending[relative] = pending{}
	case mask&unix.IN_ATTRIB != 0 && (!exists || !current.Due.IsZero()):
		m.pending[relative] = pending{Due: now.Add(delay)}
	}
}

func (m *Monitor) markOverflow() {
	m.Overflow = true
	m.Rebuild = true
	clear(m.pending)
}

func (m *Monitor) dropDirectory(relative string) {
	for descriptor, name := range m.dirs {
		if relative == "" || targetpath.Within(relative, name) {
			delete(m.dirs, descriptor)
			_, _ = unix.InotifyRmWatch(m.fd, uint32(descriptor))
		}
	}
}

func (m *Monitor) Blocked(name string, now time.Time) bool {
	change, exists := m.pending[name]
	return exists && (change.Removed || change.Due.IsZero() || now.Before(change.Due))
}

func (m *Monitor) Defer(name string, due time.Time) {
	if _, exists := m.pending[name]; !exists && len(m.pending) >= maxPending {
		m.markOverflow()
		return
	}
	if !m.Blocked(name, time.Now()) {
		m.pending[name] = pending{Due: due}
	}
}

func (m *Monitor) Done(name string) { delete(m.pending, name) }

func (m *Monitor) Current(change Change, now time.Time) bool {
	entry, exists := m.pending[change.Path]
	return exists && entry.Removed == change.Removed && !entry.Due.IsZero() && !now.Before(entry.Due)
}

func (m *Monitor) Ready(now time.Time, limit int) []Change {
	ready := make([]Change, 0, len(m.pending))
	for name, change := range m.pending {
		if !change.Due.IsZero() && !now.Before(change.Due) {
			ready = append(ready, Change{Path: name, Removed: change.Removed})
		}
	}
	slices.SortFunc(ready, func(a, b Change) int {
		if a.Path < b.Path {
			return -1
		}
		if a.Path > b.Path {
			return 1
		}
		return 0
	})
	return ready[:min(limit, len(ready))]
}
