package quarantineipc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/herayafpm/heemalscan/internal/targetpath"
	"golang.org/x/sys/unix"
)

// BackupVault holds the helper's exclusive lock while exporting closed journals and their verified blobs.
func BackupVault(ctx context.Context, path string, owner uint32, save func(string, io.Reader, int64, string) error) error {
	dir, _, err := ownedDirectory(path, owner)
	if err != nil {
		return err
	}
	v, err := loadVault(dir, owner, Options{}, nil)
	if err != nil {
		return err
	}
	defer v.close()
	deleted := map[string]bool{}
	for id, action := range v.actions {
		if action.Phase != "terminal" || action.Result.Status == "partial" || action.Result.Status == "pending" {
			return fmt.Errorf("tindakan karantina belum lengkap: %s", id)
		}
		if action.Result.Status == "deleted" {
			deleted[action.Request.ObjectID] = true
		}
	}
	for id, record := range v.records {
		if record.Phase != "terminal" || record.Result.Status == "partial" || record.Result.Status == "pending" {
			return fmt.Errorf("jurnal karantina belum lengkap: %s", id)
		}
		if record.Result.Status == "contained" && !deleted[id] {
			if err := targetpath.CheckRegular(int(dir.Fd()), id+".blob"); err != nil {
				return fmt.Errorf("blob karantina hilang atau tidak valid: %s", id)
			}
		}
	}
	if _, err := dir.Seek(0, io.SeekStart); err != nil {
		return err
	}
	for {
		names, readErr := dir.Readdirnames(64)
		for _, name := range names {
			id, isBlob := strings.CutSuffix(name, ".blob")
			record, known := v.records[id]
			if isBlob && (!known || deleted[id]) {
				return fmt.Errorf("blob karantina tidak memiliki jurnal aktif: %s", name)
			}
			if !isBlob && !strings.HasSuffix(name, ".json") && !strings.HasSuffix(name, ".act") {
				if strings.HasSuffix(name, ".copy") || strings.HasSuffix(name, ".write") {
					return errors.New("terdapat staging karantina yang belum ditutup")
				}
				continue
			}
			if err := v.backupFile(ctx, name, isBlob, record, save); err != nil {
				return err
			}
		}
		if errors.Is(readErr, io.EOF) {
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
}

func (v *vault) backupFile(ctx context.Context, name string, blob bool, record journal, save func(string, io.Reader, int64, string) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	fd := int(v.dir.Fd())
	f, err := targetpath.OpenRegular(fd, name)
	if err != nil {
		return err
	}
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil || st.Uid != v.owner || st.Mode&0777 != 0600 {
		return ErrUnavailable
	}
	var expected string
	if blob {
		expected = record.Request.SHA256
		if f.Size() != record.Request.Stamp.Size {
			return errors.New("ukuran blob karantina berbeda dari jurnal")
		}
	}
	if err := save(name, interruptible{ctx, f.File}, f.Size(), expected); err != nil {
		return err
	}
	if !f.Unchanged(fd, name) {
		return errors.New("file karantina berubah selama backup")
	}
	return nil
}
