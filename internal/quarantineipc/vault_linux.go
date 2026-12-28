package quarantineipc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"golang.org/x/sys/unix"
)

const maxJournal = 16 * 1024
const maxActions = 4096
const gib = int64(1 << 30)

type journal struct {
	Request Request             `json:"request"`
	Root    targetpath.Identity `json:"root"`
	Parent  targetpath.Identity `json:"parent"`
	Hold    targetpath.Identity `json:"hold"`
	UID     uint32              `json:"uid"`
	GID     uint32              `json:"gid"`
	At      time.Time           `json:"created_at"`
	Phase   string              `json:"phase"`
	Result  Outcome             `json:"result"`
}

type vault struct {
	dir        *os.File
	owner      uint32
	o          Options
	entries    map[string]entry
	records    map[string]journal
	actions    map[string]lifecycle
	checkpoint func(string) error
}

func newVault(o Options, entries map[string]entry) (*vault, error) {
	if !targetpath.Absolute(o.Vault) || o.QuotaGiB < 1 || o.QuotaGiB > 10000 ||
		o.DiskGiB < 1 || o.DiskGiB > 1000 || o.DiskPercent < 1 || o.DiskPercent > 90 {
		return nil, ErrUnavailable
	}
	for id, target := range entries {
		if overlaps(o.Vault, target.Root) {
			return nil, ErrUnavailable
		}
		if target.HoldPath == "" {
			continue
		}
		if !targetpath.Absolute(target.HoldPath) || overlaps(o.Vault, target.HoldPath) {
			return nil, ErrUnavailable
		}
		for otherID, other := range entries {
			if overlaps(target.HoldPath, other.Root) || (otherID != id && other.HoldPath != "" && overlaps(target.Root, other.Root)) {
				return nil, ErrUnavailable
			}
		}
	}
	dir, vaultID, err := privateDir(o.Vault)
	if err != nil {
		return nil, err
	}
	for _, target := range entries {
		if target.Identity == vaultID {
			dir.Close()
			return nil, ErrUnavailable
		}
	}
	return loadVault(dir, uint32(unix.Geteuid()), o, entries)
}

func loadVault(dir *os.File, owner uint32, o Options, entries map[string]entry) (*vault, error) {
	if err := unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		dir.Close()
		return nil, ErrUnavailable
	}
	out := &vault{dir: dir, owner: owner, o: o, entries: entries, records: make(map[string]journal), actions: make(map[string]lifecycle)}
	for {
		items, err := dir.ReadDir(64)
		for _, item := range items {
			name := item.Name()
			if id, ok := strings.CutSuffix(name, ".act"); ok {
				data, readErr := out.read(name)
				var action lifecycle
				if readErr != nil || len(out.actions) >= maxActions || !decode(data, &action) ||
					!action.Request.validLifecycle() || action.Request.ID != id || action.Result.ID != id ||
					(action.Phase != "prepared" && action.Phase != "ready" && action.Phase != "terminal") {
					dir.Close()
					return nil, errors.New("jurnal pemulihan karantina tidak valid")
				}
				out.actions[id] = action
				continue
			}
			id, ok := strings.CutSuffix(name, ".json")
			if !ok {
				continue
			}
			if !agentlink.IDPattern.MatchString(id) || len(out.records) == maxActions {
				dir.Close()
				return nil, ErrUnavailable
			}
			data, err := out.read(name)
			var rec journal
			if err != nil || !decode(data, &rec) || !rec.Request.valid() || rec.Request.ID != id || rec.Result.ID != id {
				dir.Close()
				return nil, errors.New("jurnal karantina tidak valid")
			}
			switch rec.Phase {
			case "prepared", "staged", "captured", "removed", "terminal":
			default:
				dir.Close()
				return nil, ErrUnavailable
			}
			out.records[id] = rec
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			dir.Close()
			return nil, err
		}
	}
	return out, nil
}

func overlaps(a, b string) bool { return targetpath.Within(a, b) || targetpath.Within(b, a) }

func privateDir(name string) (*os.File, targetpath.Identity, error) {
	return ownedDirectory(name, uint32(unix.Geteuid()))
}

func ownedDirectory(name string, uid uint32) (*os.File, targetpath.Identity, error) {
	root, id, err := targetpath.OpenRoot(name)
	if err != nil {
		return nil, id, err
	}
	defer root.Close()
	dir, err := targetpath.OpenDirectory(int(root.Fd()), "")
	if err != nil {
		return nil, id, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &st); err != nil || st.Mode&0777 != 0700 || st.Uid != uid {
		dir.Close()
		return nil, id, errors.New("direktori karantina harus privat dengan izin 0700")
	}
	return dir, id, nil
}

func (v *vault) close() { _ = v.dir.Close() }

func (v *vault) read(name string) ([]byte, error) {
	file, err := targetpath.OpenRegular(int(v.dir.Fd()), name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if file.Size() > maxJournal {
		return nil, ErrUnavailable
	}
	var st unix.Stat_t
	if unix.Fstat(int(file.Fd()), &st) != nil || st.Uid != v.owner || st.Mode&0777 != 0600 {
		return nil, ErrUnavailable
	}
	return io.ReadAll(io.LimitReader(file, maxJournal+1))
}

func createPrivate(directory *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(directory.Fd()), name, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_CREAT|unix.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "quarantine-private"), nil
}

func (v *vault) save(rec *journal, phase string) error {
	rec.Phase = phase
	if err := v.writeJournal(rec.Request.ID+".json", rec); err != nil {
		return err
	}
	v.records[rec.Request.ID] = *rec
	return v.stopAt(phase)
}

func (v *vault) writeJournal(name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil || len(data) > maxJournal {
		return ErrUnavailable
	}
	fd := int(v.dir.Fd())
	tmp := name + ".write"
	_ = unix.Unlinkat(fd, tmp, 0)
	file, err := createPrivate(v.dir, tmp)
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := unix.Renameat(fd, tmp, fd, name); err != nil {
		return err
	}
	if err := v.dir.Sync(); err != nil {
		return err
	}
	return nil
}

func (v *vault) stopAt(phase string) error {
	if v.checkpoint != nil {
		return v.checkpoint(phase)
	}
	return nil
}

func (v *vault) end(rec *journal, status, reason string) Outcome {
	rec.Result = Outcome{ID: rec.Request.ID, Status: status, Reason: reason}
	if err := v.save(rec, "terminal"); err != nil {
		return Outcome{ID: rec.Request.ID, Status: "pending", Reason: "journal_unavailable"}
	}
	return rec.Result
}

func (v *vault) hasSpace(size int64, quota int) string {
	deleted := make(map[string]bool)
	for _, action := range v.actions {
		if action.Result.Status == "deleted" {
			deleted[action.Request.ObjectID] = true
		}
	}
	reserved := int64(0)
	for _, rec := range v.records {
		if deleted[rec.Request.ID] {
			continue
		}
		switch rec.Result.Status {
		case "contained", "partial", "pending":
			reserved += rec.Request.Stamp.Size
		default:
			var st unix.Stat_t
			if unix.Fstatat(int(v.dir.Fd()), rec.Request.ID+".blob", &st, unix.AT_SYMLINK_NOFOLLOW) == nil {
				reserved += st.Size
			}
		}
		if rec.Result.Status == "partial" || rec.Result.Status == "pending" {
			target, ok := v.entries[rec.Request.TargetID]
			if !ok {
				return "quarantine_accounting"
			}
			hold, id, err := privateDir(target.HoldPath)
			if err != nil {
				return "quarantine_accounting"
			}
			var st unix.Stat_t
			err = unix.Fstatat(int(hold.Fd()), rec.Request.ID+".hold", &st, unix.AT_SYMLINK_NOFOLLOW)
			hold.Close()
			if id != rec.Hold || (err != nil && !errors.Is(err, unix.ENOENT)) || (err == nil && st.Mode&unix.S_IFMT != unix.S_IFREG) {
				return "quarantine_accounting"
			}
			if err == nil {
				reserved += st.Size
			}
		}
	}
	if len(v.records) >= maxActions || reserved+size > int64(min(v.o.QuotaGiB, quota))*gib {
		return "quarantine_quota"
	}
	if !v.diskSpace(v.dir, size) {
		return "disk_limit"
	}
	return ""
}

func (v *vault) diskSpace(dir *os.File, size int64) bool {
	var st unix.Statfs_t
	if unix.Fstatfs(int(dir.Fd()), &st) != nil || st.Bsize <= 0 {
		return false
	}
	block := uint64(st.Bsize)
	reserve := max((uint64(v.o.DiskGiB)*uint64(gib)+block-1)/block, st.Blocks/100*uint64(v.o.DiskPercent))
	required := (uint64(size) + maxJournal + block - 1) / block
	return st.Bavail >= reserve && st.Bavail-reserve >= required
}

func (v *vault) recover(ctx context.Context) {
	for _, rec := range v.records {
		if ctx.Err() != nil {
			return
		}
		if rec.Phase != "terminal" {
			v.resume(ctx, &rec)
		}
	}
}
