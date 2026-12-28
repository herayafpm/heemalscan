package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/herayafpm/heemalscan/internal/agentclient"
	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/buildinfo"
	"github.com/herayafpm/heemalscan/internal/quarantineipc"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"golang.org/x/sys/unix"
)

type Managed struct {
	Role   string
	Config string
	State  string
}

func ForRole(role string) Managed {
	return Managed{Role: role, Config: "/etc/heemalscan-" + role, State: "/var/lib/heemalscan-" + role}
}

func (m Managed) Create(ctx context.Context, repository, dsn string, recipients []age.Recipient, keep int) (receipt Receipt, result error) {
	receipt = Receipt{Status: "failed", Role: m.Role, CreatedAt: time.Now().UTC()}
	if m.Role == "agent" {
		receipt.Status = "partial"
	}
	if keep < 1 || keep > 365 || (m.Role != "server" && m.Role != "agent") {
		return receipt, errors.New("peran atau retensi backup tidak valid")
	}
	if !targetpath.Absolute(repository) || targetpath.Within(m.Config, repository) || targetpath.Within(m.State, repository) {
		return receipt, errors.New("gunakan direktori backup absolut di luar konfigurasi dan state paket")
	}
	root, _, err := targetpath.OpenRoot(repository)
	if err != nil {
		return receipt, err
	}
	defer root.Close()
	dir, err := targetpath.OpenDirectory(int(root.Fd()), "")
	if err != nil {
		return receipt, err
	}
	defer dir.Close()
	var st unix.Stat_t
	if unix.Fstat(int(dir.Fd()), &st) != nil || st.Mode&0777 != 0700 || int(st.Uid) != os.Geteuid() {
		return receipt, errors.New("direktori backup harus privat (0700) dan dimiliki akun backup")
	}
	if err := unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return receipt, errors.New("repositori backup sedang digunakan")
	}
	anchored := fmt.Sprintf("/proc/self/fd/%d", dir.Fd())
	manifest := Manifest{Role: m.Role, CreatedAt: receipt.CreatedAt, AppVersion: buildinfo.Current().Version}
	var collect func(*Builder) error
	if m.Role == "server" {
		db, err := openSnapshot(ctx, dsn, filepath.Join(m.Config, "pki"))
		if err != nil {
			return receipt, err
		}
		defer db.close()
		manifest.Source, manifest.ExpectedAgents = db.source, db.agents
		collect = func(b *Builder) error { return m.collectServer(ctx, b, db) }
	} else {
		root, _, err := targetpath.OpenRoot(filepath.Join(m.State, "identity"))
		if err != nil {
			return receipt, err
		}
		defer root.Close()
		lock, err := lockAgent(int(root.Fd()))
		if err != nil {
			return receipt, err
		}
		defer lock.Close()
		manifest.Source, err = agentID(int(root.Fd()))
		if err != nil {
			return receipt, err
		}
		collect = func(b *Builder) error { return m.collectAgent(ctx, b, int(root.Fd()), manifest.Source) }
	}
	receipt.Source = manifest.Source
	tmp, err := os.CreateTemp(anchored, ".heemalscan-incomplete-")
	if err != nil {
		return receipt, err
	}
	defer func() { tmp.Close(); os.Remove(tmp.Name()) }()
	hash := sha256.New()
	err = Write(io.MultiWriter(tmp, hash), recipients, manifest, func(b *Builder) error {
		if err := m.collectConfig(ctx, b); err != nil {
			return err
		}
		if err := collect(b); err != nil {
			return err
		}
		manifest.Files = b.manifest.Files
		return ctx.Err()
	})
	if err != nil {
		return receipt, err
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return receipt, err
	}
	if err := ctx.Err(); err != nil {
		return receipt, err
	}
	prefix := m.Role + "-" + manifest.Source + "-"
	name := prefix + manifest.CreatedAt.Format("20060102T150405.000000000Z") + "-" + agentlink.NewID() + ".hsbackup"
	if err := os.Link(tmp.Name(), filepath.Join(anchored, name)); err != nil {
		return receipt, err
	}
	if err := dir.Sync(); err != nil {
		_ = os.Remove(filepath.Join(anchored, name))
		return receipt, err
	}
	receipt = manifest.receipt(filepath.Join(repository, name), hex.EncodeToString(hash.Sum(nil)))
	if err := prune(dir, anchored, prefix, name, keep); err != nil {
		receipt.Reason = "retention_failed"
		return receipt, err
	}
	return receipt, nil
}

func prune(dir *os.File, repository, prefix, newest string, keep int) error {
	entries, err := os.ReadDir(repository)
	if err != nil {
		return err
	}
	var others []string
	for _, entry := range entries {
		name := entry.Name()
		if name != newest && entry.Type().IsRegular() && strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ".hsbackup") {
			id := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".hsbackup")
			const clockLayout = "20060102T150405.000000000Z"
			if len(id) == len(clockLayout)+1+36 && id[len(clockLayout)] == '-' && agentlink.IDPattern.MatchString(id[len(clockLayout)+1:]) {
				if _, err := time.Parse(clockLayout, id[:len(clockLayout)]); err == nil {
					others = append(others, name)
				}
			}
		}
	}
	sort.Strings(others)
	for _, name := range others[:max(0, len(others)-keep+1)] {
		if err := os.Remove(filepath.Join(repository, name)); err != nil {
			return fmt.Errorf("hapus snapshot lama: %w", err)
		}
	}
	return dir.Sync()
}

func lockAgent(root int) (*targetpath.RegularFile, error) {
	f, err := targetpath.OpenRegular(root, ".lock")
	if err != nil {
		return nil, errors.New("state agent belum diinisialisasi atau file lock tidak aman")
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("state agent masih digunakan")
	}
	return f, nil
}

func agentID(root int) (string, error) {
	f, err := targetpath.OpenRegular(root, "identity.json")
	if err != nil {
		return "", err
	}
	defer f.Close()
	var state agentclient.State
	data, err := io.ReadAll(io.LimitReader(f, (256<<10)+1))
	if err != nil || len(data) > 256<<10 || json.Unmarshal(data, &state) != nil || !agentlink.IDPattern.MatchString(state.AgentID) || state.Key == "" {
		return "", errors.New("identitas agent tidak tersedia")
	}
	return state.AgentID, nil
}

func userIDs(name string) (int, int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, err
	}
	uid, e1 := strconv.Atoi(u.Uid)
	gid, e2 := strconv.Atoi(u.Gid)
	return uid, gid, errors.Join(e1, e2)
}

func (m Managed) collectServer(ctx context.Context, b *Builder, db *databaseSnapshot) error {
	root, _, err := targetpath.OpenRoot(filepath.Join(m.State, "uploads"))
	if err != nil {
		return err
	}
	defer root.Close()
	if _, err := b.Add("database.dump", func(out io.Writer) error { return db.dump(ctx, out) }); err != nil {
		return err
	}
	for _, f := range db.uploads {
		if !agentlink.IDPattern.MatchString(f.id) {
			return errors.New("identitas upload tidak valid")
		}
		name := f.id + ".blob"
		entry, err := addFile(ctx, b, int(root.Fd()), name, "state/uploads/"+name)
		if err != nil || entry.Bytes != f.size || entry.SHA256 != f.digest {
			return errors.Join(fmt.Errorf("upload %s tidak cocok dengan database", f.id), err)
		}
	}
	return nil
}

func (m Managed) collectAgent(ctx context.Context, b *Builder, root int, id string) error {
	if err := checkSQLite(ctx, root, id); err != nil {
		return err
	}
	for _, name := range []string{"identity.json", "queue.sqlite"} {
		if _, err := addFile(ctx, b, root, name, "state/identity/"+name); err != nil {
			return err
		}
	}
	uid, _, err := userIDs("heemalscan-quarantine")
	if err != nil {
		return err
	}
	return quarantineipc.BackupVault(ctx, filepath.Join(m.State, "quarantine"), uint32(uid), func(name string, in io.Reader, size int64, digest string) error {
		entry, err := b.Add("state/quarantine/"+name, func(w io.Writer) error {
			_, err := io.Copy(w, in)
			return err
		})
		if err == nil && (entry.Bytes != size || (digest != "" && entry.SHA256 != digest)) {
			return errors.New("checksum blob karantina berbeda dari jurnal")
		}
		return err
	})
}

func (m Managed) collectConfig(ctx context.Context, b *Builder) error {
	root, _, err := targetpath.OpenRoot(m.Config)
	if err != nil {
		return err
	}
	defer root.Close()
	return collectConfigFiles(ctx, b, int(root.Fd()), "")
}

func collectConfigFiles(ctx context.Context, b *Builder, root int, relative string) error {
	dir, err := targetpath.OpenDirectory(root, relative)
	if err != nil {
		return err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(maxEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(entries) > maxEntries {
		return errors.New("terlalu banyak file dalam direktori konfigurasi")
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || (relative == "" && name == "backup.env") {
			continue
		}
		next := filepath.Join(relative, name)
		if !allowed(b.manifest.Role, "config/"+next) {
			return errors.New("nama file konfigurasi di luar format backup")
		}
		if e.IsDir() {
			if err := collectConfigFiles(ctx, b, root, next); err != nil {
				return err
			}
			continue
		}
		if _, err := addFile(ctx, b, root, next, "config/"+next); err != nil {
			return err
		}
	}
	return nil
}

func addFile(ctx context.Context, b *Builder, root int, name, dest string) (Entry, error) {
	f, err := targetpath.OpenRegular(root, name)
	if err != nil {
		return Entry{}, err
	}
	defer f.Close()
	entry, err := b.Add(dest, func(w io.Writer) error { _, err := io.Copy(w, reader{ctx, f}); return err })
	if err == nil && (entry.Bytes != f.Size() || !f.Unchanged(root, name)) {
		return entry, errors.New("file berubah selama backup")
	}
	return entry, err
}

type reader struct {
	ctx context.Context
	in  io.Reader
}

func (r reader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.in.Read(p)
}
