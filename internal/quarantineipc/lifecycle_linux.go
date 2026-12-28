package quarantineipc

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"golang.org/x/sys/unix"
)

type lifecycle struct {
	Request Request          `json:"request"`
	Result  Outcome          `json:"result"`
	Phase   string           `json:"phase"`
	Staged  targetpath.Stamp `json:"staged,omitempty,omitzero"`
	At      time.Time        `json:"created_at"`
}

func (r Request) validLifecycle() bool {
	return (r.Operation == "restore" || r.Operation == "restore_with_whitelist" || r.Operation == "delete") &&
		agentlink.IDPattern.MatchString(r.ID) && agentlink.IDPattern.MatchString(r.ObjectID) && r.ObjectID != r.ID &&
		agentlink.IDPattern.MatchString(r.TargetID) && agentlink.IDPattern.MatchString(r.ActorID) &&
		digestPattern.MatchString(r.SHA256) && strings.TrimSpace(r.Reason) != "" && len(r.Reason) <= 512 &&
		strings.IndexFunc(r.Reason, unicode.IsControl) < 0 &&
		r.Relative == "" && r.Stamp == (targetpath.Stamp{}) && r.RuleID == "" && r.RuleVersion == "" && r.QuotaGiB == 0
}

func (v *vault) objectState(id string) string {
	state := "contained"
	for _, action := range v.actions {
		if action.Request.ObjectID != id {
			continue
		}
		switch action.Result.Status {
		case "deleted":
			return "deleted"
		case "partial":
			state = "partial"
		case "restored":
			if state != "partial" {
				state = "restored"
			}
		}
	}
	return state
}

func (v *vault) saveLifecycle(action *lifecycle, phase string) error {
	action.Phase = phase
	if err := v.writeJournal(action.Request.ID+".act", action); err != nil {
		return err
	}
	v.actions[action.Request.ID] = *action
	return v.stopAt("lifecycle_" + phase)
}

func (v *vault) endLifecycle(action *lifecycle, state, reason string) Outcome {
	action.Result.Status, action.Result.Reason = state, reason
	if err := v.saveLifecycle(action, "terminal"); err != nil {
		return Outcome{ID: action.Request.ID, Status: "pending", Reason: "journal_unavailable"}
	}
	return action.Result
}

func (v *vault) applyLifecycle(ctx context.Context, r Request) Outcome {
	fail := func(reason string) Outcome { return Outcome{ID: r.ID, Status: "failed", Reason: reason} }
	if !r.validLifecycle() {
		return fail("invalid_request")
	}
	action, exists := v.actions[r.ID]
	if exists {
		if action.Request != r {
			return fail("action_conflict")
		}
		if action.Phase == "terminal" {
			return action.Result
		}
	}
	rec, ok := v.records[r.ObjectID]
	if !ok || rec.Result.Status != "contained" || rec.Request.TargetID != r.TargetID || rec.Request.SHA256 != r.SHA256 {
		return fail("object_unavailable")
	}
	target, ok := v.entries[r.TargetID]
	if !ok || target.HoldPath == "" || target.Identity != rec.Root {
		return fail("scope_denied")
	}
	if !exists {
		for _, other := range v.actions {
			if other.Request.ObjectID == r.ObjectID && other.Phase != "terminal" {
				return fail("action_conflict")
			}
		}
		state := v.objectState(r.ObjectID)
		if len(v.actions) >= maxActions || (state != "contained" && !(state == "restored" && r.Operation == "delete")) {
			return fail("object_unavailable")
		}
		if !v.verify(ctx, &rec) {
			return fail("vault_verification_failed")
		}
		action = lifecycle{Request: r, Result: Outcome{ID: r.ID, Status: "pending"}, At: time.Now().UTC()}
		if err := v.saveLifecycle(&action, "prepared"); err != nil {
			return action.Result
		}
	}
	if r.Operation == "delete" {
		return v.deleteBlob(ctx, &action, &rec)
	}
	return v.restoreBlob(ctx, &action, &rec, target)
}

func (v *vault) deleteBlob(ctx context.Context, action *lifecycle, rec *journal) Outcome {
	blob := rec.Request.ID + ".blob"
	if !absent(v.dir, blob) {
		if !v.verify(ctx, rec) {
			return v.endLifecycle(action, "failed", "vault_verification_failed")
		}
		if ctx.Err() != nil {
			return action.Result
		}
		if err := unix.Unlinkat(int(v.dir.Fd()), blob, 0); err != nil {
			return v.endLifecycle(action, "failed", "delete_failed")
		}
	}
	if v.dir.Sync() != nil || v.stopAt("lifecycle_after_delete") != nil {
		return action.Result
	}
	return v.endLifecycle(action, "deleted", "")
}

func (v *vault) restoreBlob(ctx context.Context, action *lifecycle, rec *journal, target entry) Outcome {
	scope, err := openScope(target, rec.Request.Relative)
	if err != nil || scope.parentID != rec.Parent || scope.holdID != rec.Hold {
		if scope != nil {
			scope.close()
		}
		status := "failed"
		if action.Phase == "ready" {
			status = "partial"
		}
		return v.endLifecycle(action, status, "scope_changed")
	}
	defer scope.close()
	name := action.Request.ID + ".restore"
	hold, parent := int(scope.hold.Fd()), int(scope.parent.Fd())
	removeTemp := func() {
		_ = unix.Unlinkat(hold, name, 0)
		_ = scope.hold.Sync()
	}
	if action.Phase == "ready" && absent(scope.hold, name) {
		return v.confirmRestore(ctx, action, rec, scope)
	}
	if !absent(scope.parent, scope.name) {
		removeTemp()
		return v.endLifecycle(action, "failed", "destination_conflict")
	}
	if action.Phase == "prepared" {
		removeTemp()
		if !v.diskSpace(scope.hold, rec.Request.Stamp.Size) {
			return v.endLifecycle(action, "failed", "disk_limit")
		}
		if err := v.copyRestore(ctx, scope.hold, name, rec); err != nil {
			removeTemp()
			return v.endLifecycle(action, "failed", "restore_copy_or_metadata_failed")
		}
		stamp, err := targetpath.RegularStamp(hold, name)
		if err != nil || scope.hold.Sync() != nil {
			removeTemp()
			return v.endLifecycle(action, "failed", "restore_staging_failed")
		}
		action.Staged = stamp
		if err := v.saveLifecycle(action, "ready"); err != nil {
			return action.Result
		}
	}
	staged, err := targetpath.OpenRegular(hold, name)
	if err != nil {
		return v.endLifecycle(action, "partial", "restore_stage_unconfirmed")
	}
	defer staged.Close()
	stamp, err := targetpath.RegularStamp(hold, name)
	if err != nil || stamp != action.Staged || !sourceHash(ctx, staged, rec.Request.Stamp.Size, rec.Request.SHA256) ||
		!staged.Unchanged(hold, name) || !scope.current() || ctx.Err() != nil {
		return v.endLifecycle(action, "partial", "restore_verification_failed")
	}
	if err := unix.Renameat2(hold, name, parent, scope.name, unix.RENAME_NOREPLACE); err != nil {
		removeTemp()
		if !absent(scope.parent, scope.name) {
			return v.endLifecycle(action, "failed", "destination_conflict")
		}
		return v.endLifecycle(action, "failed", "restore_publish_failed")
	}
	if v.stopAt("lifecycle_after_restore") != nil {
		return action.Result
	}
	return v.confirmRestore(ctx, action, rec, scope)
}

func (v *vault) copyRestore(ctx context.Context, dir *os.File, name string, rec *journal) error {
	blob, err := targetpath.OpenRegular(int(v.dir.Fd()), rec.Request.ID+".blob")
	if err != nil {
		return err
	}
	defer blob.Close()
	dest, err := createPrivate(dir, name)
	if err != nil {
		return err
	}
	defer dest.Close()
	n, err := io.Copy(dest, io.LimitReader(interruptible{ctx, blob}, rec.Request.Stamp.Size+1))
	if err != nil || n != rec.Request.Stamp.Size || !blob.Unchanged(int(v.dir.Fd()), rec.Request.ID+".blob") {
		return ErrUnavailable
	}
	fd := int(dest.Fd())
	if err := unix.Fchown(fd, int(rec.UID), int(rec.GID)); err != nil {
		return err
	}
	// Apply ordinary permission bits only. A fresh inode carries no source xattrs or capabilities.
	if err := unix.Fremovexattr(fd, "system.posix_acl_access"); err != nil &&
		!errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) {
		return err
	}
	if err := unix.Fchmod(fd, rec.Request.Stamp.Mode&0777); err != nil {
		return err
	}
	return dest.Sync()
}

func (v *vault) confirmRestore(ctx context.Context, action *lifecycle, rec *journal, scope *sourceScope) Outcome {
	fd := int(scope.parent.Fd())
	file, err := targetpath.OpenRegular(fd, scope.name)
	if err != nil {
		return v.endLifecycle(action, "partial", "restored_path_unconfirmed")
	}
	defer file.Close()
	stamp, err := targetpath.RegularStamp(fd, scope.name)
	if err != nil || !sameCaptured(stamp, action.Staged) || !sourceHash(ctx, file, rec.Request.Stamp.Size, rec.Request.SHA256) ||
		!file.Unchanged(fd, scope.name) || !scope.current() {
		return v.endLifecycle(action, "partial", "restored_path_unconfirmed")
	}
	if scope.parent.Sync() != nil || scope.hold.Sync() != nil {
		return action.Result
	}
	return v.endLifecycle(action, "restored", "")
}
