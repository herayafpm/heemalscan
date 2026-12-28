package quarantineipc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"

	"github.com/herayafpm/heemalscan/internal/targetpath"
	"golang.org/x/sys/unix"
)

type sourceScope struct {
	target           entry
	parent, hold     *os.File
	parentPath, name string
	parentID, holdID targetpath.Identity
}

func identity(file *os.File) (targetpath.Identity, error) {
	var st unix.Stat_t
	err := unix.Fstat(int(file.Fd()), &st)
	return targetpath.Identity{Device: st.Dev, Inode: st.Ino}, err
}

func openScope(target entry, relative string) (*sourceScope, error) {
	if target.HoldPath == "" {
		return nil, ErrUnavailable
	}
	root, id, err := targetpath.OpenRoot(target.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if id != target.Identity {
		return nil, ErrUnavailable
	}
	parentPath := path.Dir(relative)
	if parentPath == "." {
		parentPath = ""
	}
	parent, err := targetpath.OpenDirectory(int(root.Fd()), parentPath)
	if err != nil {
		return nil, err
	}
	parentID, err := identity(parent)
	if err != nil {
		parent.Close()
		return nil, err
	}
	hold, holdID, err := privateDir(target.HoldPath)
	if err != nil {
		parent.Close()
		return nil, err
	}
	if holdID.Device != parentID.Device || holdID == parentID || holdID == target.Identity {
		parent.Close()
		hold.Close()
		return nil, ErrUnavailable
	}
	return &sourceScope{target: target, parent: parent, hold: hold, parentPath: parentPath, name: path.Base(relative), parentID: parentID, holdID: holdID}, nil
}

func (s *sourceScope) close() { s.parent.Close(); s.hold.Close() }

func (s *sourceScope) current() bool {
	root, id, err := targetpath.OpenRoot(s.target.Root)
	if err != nil {
		return false
	}
	defer root.Close()
	if id != s.target.Identity {
		return false
	}
	parent, err := targetpath.OpenDirectory(int(root.Fd()), s.parentPath)
	if err != nil {
		return false
	}
	defer parent.Close()
	id, err = identity(parent)
	return err == nil && id == s.parentID
}

func absent(directory *os.File, name string) bool {
	var st unix.Stat_t
	return errors.Is(unix.Fstatat(int(directory.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT)
}

func leaseRead(file *os.File) bool {
	_, err := unix.FcntlInt(file.Fd(), unix.F_SETLEASE, unix.F_RDLCK)
	return err == nil
}

func stillLeased(file *os.File) bool {
	lease, err := unix.FcntlInt(file.Fd(), unix.F_GETLEASE, 0)
	return err == nil && lease == unix.F_RDLCK
}

func (v *vault) run(ctx context.Context, r Request) Outcome {
	fail := func(reason string) Outcome { return Outcome{ID: r.ID, Status: "failed", Reason: reason} }
	if !r.valid() {
		return fail("invalid_request")
	}
	if rec, ok := v.records[r.ID]; ok {
		if rec.Request.TargetID != r.TargetID || rec.Request.Relative != r.Relative || rec.Request.SHA256 != r.SHA256 || rec.Request.Stamp != r.Stamp {
			return fail("action_conflict")
		}
		if rec.Phase != "terminal" {
			return v.resume(ctx, &rec)
		}
		return rec.Result
	}
	target, ok := v.entries[r.TargetID]
	if !ok || target.HoldPath == "" {
		return fail("scope_denied")
	}
	scope, err := openScope(target, r.Relative)
	if err != nil {
		return fail("scope_unavailable")
	}
	defer scope.close()
	fd := int(scope.parent.Fd())
	source, err := targetpath.OpenRegular(fd, scope.name)
	if err != nil {
		return fail("source_unavailable")
	}
	defer source.Close()
	stamp, err := targetpath.RegularStamp(fd, scope.name)
	if err != nil || stamp != r.Stamp || !source.Unchanged(fd, scope.name) {
		return fail("source_changed")
	}
	if !leaseRead(source.File) {
		return fail("source_busy_or_lease_unavailable")
	}
	if reason := v.hasSpace(stamp.Size, r.QuotaGiB); reason != "" {
		return fail(reason)
	}
	var st unix.Stat_t
	if unix.Fstat(int(source.Fd()), &st) != nil {
		return fail("source_unavailable")
	}
	rec := journal{Request: r, Root: target.Identity, Parent: scope.parentID, Hold: scope.holdID, UID: st.Uid, GID: st.Gid,
		At: timeNow(), Result: Outcome{ID: r.ID, Status: "pending"}}
	if err := v.save(&rec, "prepared"); err != nil {
		return rec.Result
	}
	reason := v.stage(ctx, &rec, source.File)
	if reason != "" {
		return v.end(&rec, "failed", reason)
	}
	if err := v.stopAt("after_blob"); err != nil {
		return rec.Result
	}
	if !v.verify(ctx, &rec) {
		return v.end(&rec, "failed", "vault_verification_failed")
	}
	if err := v.save(&rec, "staged"); err != nil {
		return rec.Result
	}
	if ctx.Err() != nil || !scope.current() || !source.Unchanged(fd, scope.name) || !stillLeased(source.File) {
		return v.end(&rec, "failed", "source_changed")
	}
	if err := v.stopAt("before_capture"); err != nil {
		return rec.Result
	}
	holding := r.ID + ".hold"
	if err := unix.Renameat2(fd, scope.name, int(scope.hold.Fd()), holding, unix.RENAME_NOREPLACE); err != nil {
		return v.end(&rec, "failed", "capture_failed")
	}
	if err := v.stopAt("after_capture"); err != nil {
		return rec.Result
	}
	held, err := targetpath.RegularStamp(int(scope.hold.Fd()), holding)
	if err != nil || !sameCaptured(held, r.Stamp) || !scope.current() || !stillLeased(source.File) {
		// Restore the name removed by this rename without replacing any newer file.
		err := unix.Renameat2(int(scope.hold.Fd()), holding, fd, scope.name, unix.RENAME_NOREPLACE)
		if err == nil && scope.parent.Sync() == nil && scope.hold.Sync() == nil {
			return v.end(&rec, "failed", "source_changed")
		}
		return v.end(&rec, "partial", "rollback_conflict")
	}
	return v.commit(&rec, scope, source.File)
}

func sameCaptured(actual, expected targetpath.Stamp) bool {
	// rename can update ctime even when the leased inode and its contents did not change.
	actual.Changed = expected.Changed
	return actual == expected
}

func (v *vault) commit(rec *journal, scope *sourceScope, held *os.File) Outcome {
	if !scope.current() || !absent(scope.parent, scope.name) {
		return v.end(rec, "partial", "source_reappeared")
	}
	if scope.parent.Sync() != nil || scope.hold.Sync() != nil {
		return Outcome{ID: rec.Request.ID, Status: "pending", Reason: "directory_sync"}
	}
	if err := v.save(rec, "captured"); err != nil {
		return rec.Result
	}
	// The original inode may be removed only after the verified private copy and capture are durable.
	name := rec.Request.ID + ".hold"
	stamp, err := targetpath.RegularStamp(int(scope.hold.Fd()), name)
	if err != nil || !sameCaptured(stamp, rec.Request.Stamp) || !stillLeased(held) {
		return v.end(rec, "partial", "held_source_changed")
	}
	if err := unix.Unlinkat(int(scope.hold.Fd()), name, 0); err != nil {
		return v.end(rec, "partial", "held_source_retained")
	}
	if scope.hold.Sync() != nil {
		return Outcome{ID: rec.Request.ID, Status: "pending", Reason: "directory_sync"}
	}
	var removed unix.Stat_t
	if unix.Fstat(int(held.Fd()), &removed) != nil || removed.Nlink != 0 {
		return v.end(rec, "partial", "source_link_unconfirmed")
	}
	if err := v.stopAt("after_unlink"); err != nil {
		return rec.Result
	}
	if err := v.save(rec, "removed"); err != nil {
		return rec.Result
	}
	if !scope.current() || !absent(scope.parent, scope.name) {
		return v.end(rec, "partial", "source_reappeared")
	}
	return v.end(rec, "contained", "")
}

func (v *vault) resume(ctx context.Context, rec *journal) Outcome {
	target, ok := v.entries[rec.Request.TargetID]
	if !ok || target.Identity != rec.Root {
		return v.end(rec, "partial", "scope_changed")
	}
	scope, err := openScope(target, rec.Request.Relative)
	if err != nil {
		return v.end(rec, "partial", "scope_changed")
	}
	defer scope.close()
	if scope.parentID != rec.Parent || scope.holdID != rec.Hold {
		return v.end(rec, "partial", "scope_changed")
	}
	name := rec.Request.ID + ".hold"
	if absent(scope.hold, name) {
		if rec.Phase == "removed" && absent(scope.parent, scope.name) && v.verify(ctx, rec) {
			if scope.hold.Sync() != nil || scope.parent.Sync() != nil {
				return rec.Result
			}
			return v.end(rec, "contained", "")
		}
		if rec.Phase == "prepared" || rec.Phase == "staged" {
			_ = unix.Unlinkat(int(v.dir.Fd()), rec.Request.ID+".copy", 0)
			stamp, err := targetpath.RegularStamp(int(scope.parent.Fd()), scope.name)
			if err == nil && stamp == rec.Request.Stamp {
				return v.end(rec, "failed", "interrupted_before_capture")
			}
		}
		return v.end(rec, "partial", "capture_unconfirmed")
	}
	held, err := targetpath.OpenRegular(int(scope.hold.Fd()), name)
	if err != nil {
		return v.end(rec, "partial", "held_source_changed")
	}
	defer held.Close()
	stamp, err := targetpath.RegularStamp(int(scope.hold.Fd()), name)
	if err != nil || !sameCaptured(stamp, rec.Request.Stamp) || !leaseRead(held.File) || !v.verify(ctx, rec) ||
		!sourceHash(ctx, held.File, rec.Request.Stamp.Size, rec.Request.SHA256) || !held.Unchanged(int(scope.hold.Fd()), name) {
		return v.end(rec, "partial", "recovery_verification_failed")
	}
	return v.commit(rec, scope, held.File)
}

type interruptible struct {
	context.Context
	io.Reader
}

func (r interruptible) Read(p []byte) (int, error) {
	if err := r.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

func sourceHash(ctx context.Context, source io.Reader, size int64, expected string) bool {
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(interruptible{ctx, source}, size+1))
	return err == nil && n == size && hex.EncodeToString(hash.Sum(nil)) == expected
}
