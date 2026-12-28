package quarantineipc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"time"

	"github.com/herayafpm/heemalscan/internal/targetpath"
	"golang.org/x/sys/unix"
)

func timeNow() time.Time { return time.Now().UTC() }

func (v *vault) stage(ctx context.Context, rec *journal, source *os.File) string {
	r := rec.Request
	tmp := r.ID + ".copy"
	out, err := createPrivate(v.dir, tmp)
	if err != nil {
		return "vault_write_failed"
	}
	defer out.Close()
	published := false
	fd := int(v.dir.Fd())
	defer func() {
		if !published {
			_ = unix.Unlinkat(fd, tmp, 0)
		}
	}()
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, hash), io.LimitReader(interruptible{ctx, source}, r.Stamp.Size+1))
	if err != nil {
		return "vault_copy_failed"
	}
	if n != r.Stamp.Size || hex.EncodeToString(hash.Sum(nil)) != r.SHA256 || !stillLeased(source) {
		return "source_hash_mismatch"
	}
	if out.Sync() != nil || out.Close() != nil {
		return "vault_sync_failed"
	}
	if err := unix.Renameat2(fd, tmp, fd, r.ID+".blob", unix.RENAME_NOREPLACE); err != nil {
		return "vault_publish_failed"
	}
	published = true
	if v.dir.Sync() != nil {
		return "vault_sync_failed"
	}
	return ""
}

func (v *vault) verify(ctx context.Context, rec *journal) bool {
	name := rec.Request.ID + ".blob"
	fd := int(v.dir.Fd())
	blob, err := targetpath.OpenRegular(fd, name)
	if err != nil {
		return false
	}
	defer blob.Close()
	var st unix.Stat_t
	return unix.Fstat(int(blob.Fd()), &st) == nil && st.Uid == v.owner && st.Mode&0777 == 0600 &&
		blob.Size() == rec.Request.Stamp.Size && sourceHash(ctx, blob, blob.Size(), rec.Request.SHA256) && blob.Unchanged(fd, name)
}
