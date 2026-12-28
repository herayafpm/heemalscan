package backup

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"
	"github.com/herayafpm/heemalscan/internal/buildinfo"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"golang.org/x/sys/unix"
)

func checkSQLite(ctx context.Context, root int, expected string) error {
	for _, suffix := range []string{"-journal", "-wal", "-shm"} {
		var st unix.Stat_t
		if err := unix.Fstatat(root, "queue.sqlite"+suffix, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
			return errors.New("antrean SQLite masih memiliki jurnal transaksi")
		}
	}
	f, err := targetpath.OpenRegular(root, "queue.sqlite")
	if err != nil {
		return err
	}
	defer f.Close()
	location := url.URL{Scheme: "file", Path: fmt.Sprintf("/proc/self/fd/%d", f.Fd()), RawQuery: "mode=ro&immutable=1"}
	db, err := sql.Open("sqlite", location.String())
	if err != nil {
		return err
	}
	defer db.Close()
	var result, id string
	if err := db.QueryRowContext(ctx, "PRAGMA quick_check(1)").Scan(&result); err != nil || result != "ok" {
		return errors.New("pemeriksaan integritas antrean SQLite gagal")
	}
	if err := db.QueryRowContext(ctx, "SELECT agent_id FROM meta WHERE id=1").Scan(&id); err != nil || id != expected {
		return errors.New("antrean SQLite berbeda dari identitas agent")
	}
	return nil
}

func copyRecoveryFile(ctx context.Context, destination string, input io.Reader, uid, gid int, mode os.FileMode) error {
	f, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.Copy(f, reader{ctx, input}); err != nil {
		return err
	}
	if err := f.Chown(uid, gid); err != nil {
		return err
	}
	if err := f.Chmod(mode); err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

// Extract verifies and writes a backup to a new private directory for offline inspection.
func Extract(ctx context.Context, f *os.File, identities []age.Identity, checksum, destination string) (Receipt, error) {
	if !digest.MatchString(checksum) || !targetpath.Absolute(destination) {
		return Receipt{}, errors.New("ekstraksi memerlukan checksum dan direktori baru absolut")
	}
	if err := os.Mkdir(destination, 0700); err != nil {
		return Receipt{}, err
	}
	r, err := Inspect(f, identities, checksum, func(entry Entry, in io.Reader) error {
		target := filepath.Join(destination, entry.Path)
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		return copyRecoveryFile(ctx, target, in, os.Geteuid(), os.Getegid(), 0600)
	})
	if err != nil {
		return Receipt{}, errors.Join(err, os.RemoveAll(destination))
	}
	return r, nil
}

type recovery struct {
	role       string
	config     string
	state      string
	dump       string
	uid, gid   int
	quid, qgid int
}

func (m Managed) Restore(ctx context.Context, f *os.File, identities []age.Identity, checksum, dsn, dbConfig string) (Receipt, error) {
	if !digest.MatchString(checksum) || (m.Role != "server" && m.Role != "agent") {
		return Receipt{}, errors.New("restore memerlukan checksum SHA-256 dan peran paket")
	}
	if err := m.fresh(); err != nil {
		return Receipt{}, err
	}
	configStage, err := os.MkdirTemp(filepath.Dir(m.Config), ".heemalscan-restore-config-")
	if err != nil {
		return Receipt{}, err
	}
	defer os.RemoveAll(configStage)
	stateStage, err := os.MkdirTemp(filepath.Dir(m.State), ".heemalscan-restore-state-")
	if err != nil {
		return Receipt{}, err
	}
	defer os.RemoveAll(stateStage)
	work := recovery{role: m.Role, config: filepath.Join(configStage, "config"), state: filepath.Join(stateStage, "state"), dump: filepath.Join(stateStage, "database.dump")}
	work.uid, work.gid, err = userIDs("heemalscan-" + m.Role)
	if err != nil {
		return Receipt{}, err
	}
	if m.Role == "agent" {
		if work.quid, work.qgid, err = userIDs("heemalscan-quarantine"); err != nil {
			return Receipt{}, err
		}
	}
	configs, states := directories(m.Role)
	for _, name := range []string{"config", "state"} {
		if err := work.mkdir(name); err != nil {
			return Receipt{}, err
		}
	}
	for _, name := range append(configs, states...) {
		if err := work.mkdir(name); err != nil {
			return Receipt{}, err
		}
	}
	result, err := Inspect(f, identities, checksum, func(entry Entry, in io.Reader) error {
		if !allowed(m.Role, entry.Path) {
			return errors.New("isi arsip berbeda dari peran paket")
		}
		return work.save(ctx, entry, in)
	})
	if err != nil {
		return Receipt{}, err
	}
	if result.Role != m.Role || result.AppVersion != buildinfo.Current().Version {
		return Receipt{}, errors.New("paket pemulihan harus sama dengan peran dan versi pada backup")
	}
	if m.Role == "agent" {
		if err := work.checkAgent(ctx, result.Source); err != nil {
			return Receipt{}, err
		}
	} else if err := work.configureDatabase(ctx, dbConfig); err != nil {
		return Receipt{}, err
	}
	if err := m.fresh(); err != nil {
		return Receipt{}, err
	}
	if err := exchangeDirs(work.config, m.Config); err != nil {
		return Receipt{}, err
	}
	if err := exchangeDirs(work.state, m.State); err != nil {
		return Receipt{}, errors.Join(err, exchangeDirs(work.config, m.Config))
	}
	if m.Role == "server" {
		if err := RestoreDatabase(ctx, dsn, work.dump); err != nil {
			return Receipt{}, errors.Join(err, exchangeDirs(work.state, m.State), exchangeDirs(work.config, m.Config))
		}
	}
	return result, nil
}

func exchangeDirs(staging, target string) error {
	if err := unix.Renameat2(unix.AT_FDCWD, staging, unix.AT_FDCWD, target, unix.RENAME_EXCHANGE); err != nil {
		return fmt.Errorf("publikasi direktori restore: %w", err)
	}
	return nil
}

func directories(role string) (config, state []string) {
	if role == "server" {
		return []string{"config/tls", "config/license-trust", "config/update-trust"}, []string{"state/uploads"}
	}
	return []string{"config/quarantine"}, []string{"state/identity", "state/quarantine"}
}

func (m Managed) fresh() error {
	c, s := directories(m.Role)
	config := map[string]bool{"service.env": true}
	state := map[string]bool{}
	for _, name := range c {
		config[strings.TrimPrefix(name, "config/")] = true
	}
	for _, name := range s {
		state[strings.TrimPrefix(name, "state/")] = true
	}
	for dir, expected := range map[string]map[string]bool{m.Config: config, m.State: state} {
		if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
			return errors.New("restore memerlukan direktori paket baru")
		}
		files, err := os.ReadDir(dir)
		if err != nil || len(files) != len(expected) {
			return errors.New("restore memerlukan instalasi baru tanpa konfigurasi atau state sebelumnya")
		}
		for _, entry := range files {
			if !expected[entry.Name()] {
				return errors.New("restore menolak direktori berisi data sebelumnya")
			}
			name := filepath.Join(dir, entry.Name())
			if entry.Name() == "service.env" && entry.Type().IsRegular() {
				defaultEnv, e1 := os.ReadFile("/usr/share/heemalscan-" + m.Role + "/service.env")
				current, e2 := os.ReadFile(name)
				if e1 != nil || e2 != nil || !bytes.Equal(defaultEnv, current) {
					return errors.New("konfigurasi layanan tujuan telah diubah")
				}
				continue
			}
			if !entry.IsDir() {
				return errors.New("struktur direktori paket tujuan tidak valid")
			}
			members, err := os.ReadDir(name)
			if err != nil || len(members) != 0 {
				return errors.New("direktori tujuan restore sudah berisi data")
			}
		}
	}
	return nil
}

func (w recovery) path(name string) string {
	switch name {
	case "config":
		return w.config
	case "state":
		return w.state
	case "database.dump":
		return w.dump
	}
	parent, child, _ := strings.Cut(name, "/")
	return filepath.Join(w.path(parent), child)
}

func (w recovery) attributes(name string, dir bool) (uid, gid int, mode os.FileMode) {
	if name == "state" {
		return 0, 0, 0751
	}
	if strings.HasPrefix(name, "state/") {
		if strings.HasPrefix(name, "state/quarantine") {
			uid, gid = w.quid, w.qgid
		} else {
			uid, gid = w.uid, w.gid
		}
		if dir {
			return uid, gid, 0700
		}
		return uid, gid, 0600
	}
	if name == "database.dump" || name == "config/db.env" || name == "config/auth.env" {
		return 0, 0, 0600
	}
	gid = w.gid
	if name == "config/quarantine" || strings.HasPrefix(name, "config/quarantine/") {
		gid = w.qgid
	}
	if dir {
		return 0, gid, 0750
	}
	if strings.HasPrefix(name, "config/pki/") {
		return w.uid, gid, 0400
	}
	return 0, gid, 0640
}

func (w recovery) mkdir(name string) error {
	if name == "." {
		return nil
	}
	p := w.path(name)
	if err := os.Mkdir(p, 0700); errors.Is(err, os.ErrNotExist) {
		if err := w.mkdir(filepath.Dir(name)); err != nil {
			return err
		}
		return w.mkdir(name)
	} else if errors.Is(err, os.ErrExist) {
		return nil
	} else if err != nil {
		return err
	}
	uid, gid, mode := w.attributes(name, true)
	return errors.Join(os.Chown(p, uid, gid), os.Chmod(p, mode))
}

func (w recovery) save(ctx context.Context, entry Entry, in io.Reader) error {
	if err := w.mkdir(filepath.Dir(entry.Path)); err != nil {
		return err
	}
	uid, gid, mode := w.attributes(entry.Path, false)
	return copyRecoveryFile(ctx, w.path(entry.Path), in, uid, gid, mode)
}

func (w recovery) checkAgent(ctx context.Context, expected string) error {
	root, _, err := targetpath.OpenRoot(w.path("state/identity"))
	if err != nil {
		return err
	}
	defer root.Close()
	id, err := agentID(int(root.Fd()))
	if err != nil || id != expected {
		return errors.New("identitas agent berbeda dari manifest")
	}
	if err := checkSQLite(ctx, int(root.Fd()), id); err != nil {
		return err
	}
	return w.save(ctx, Entry{Path: "state/identity/.lock"}, strings.NewReader(""))
}

func (w recovery) configureDatabase(ctx context.Context, dbConfig string) error {
	if !targetpath.Absolute(dbConfig) {
		return errors.New("gunakan file konfigurasi PostgreSQL tujuan yang privat")
	}
	var st unix.Stat_t
	if unix.Lstat(dbConfig, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Uid != 0 || st.Size > 16<<10 {
		return errors.New("konfigurasi PostgreSQL tujuan harus dimiliki root dengan mode 0600")
	}
	input, err := os.Open(dbConfig)
	if err != nil {
		return err
	}
	defer input.Close()
	name := "config/db.env"
	if err := os.Remove(w.path(name)); err != nil {
		return err
	}
	return w.save(ctx, Entry{Path: name}, input)
}
