package upgrade

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"filippo.io/age"
	"github.com/herayafpm/heemalscan/internal/agentclient"
	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/agents"
	"github.com/herayafpm/heemalscan/internal/backup"
	"github.com/herayafpm/heemalscan/internal/licensing"
	"github.com/herayafpm/heemalscan/internal/maintenance"
	"github.com/herayafpm/heemalscan/internal/schemaplan"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"github.com/herayafpm/heemalscan/internal/updatepkg"
	"github.com/herayafpm/heemalscan/internal/versioncmp"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sys/unix"
)

const (
	prepared        = "prepared"
	capturing       = "capturing"
	backedUp        = "backed_up"
	installing      = "installing"
	migrating       = "migrating"
	checking        = "checking"
	committing      = "committing"
	complete        = "complete"
	rollingBack     = "rolling_back"
	rollbackCommit  = "rollback_committing"
	rolledBack      = "rolled_back"
	restoreRequired = "restore_required"
)

type Journal struct {
	ID          string          `json:"id"`
	Role        string          `json:"role"`
	Phase       string          `json:"phase"`
	Previous    Release         `json:"previous"`
	Candidate   Release         `json:"candidate"`
	PreviousDeb string          `json:"previous_deb"`
	Backup      *backup.Receipt `json:"backup,omitempty"`
	Timer       bool            `json:"backup_timer_active"`
	Touched     bool            `json:"package_touched"`
	Reason      string          `json:"reason,omitempty"`
}

func (h Host) Status() (Journal, error) {
	var j Journal
	data, err := os.ReadFile(filepath.Join(h.dir(), "current.json"))
	if err != nil {
		return j, err
	}
	if len(data) > 4<<20 || json.Unmarshal(data, &j) != nil || !agentlink.IDPattern.MatchString(j.ID) || j.Role != h.Role {
		return Journal{}, errors.New("jurnal upgrade tidak valid")
	}
	return j, nil
}

func (h Host) save(j *Journal, phase string) error {
	prior := j.Phase
	j.Phase = phase
	data, err := json.Marshal(j)
	if err == nil {
		err = atomicFile(filepath.Join(h.dir(), "current.json"), append(data, '\n'), 0600)
	}
	if err != nil {
		j.Phase = prior
	}
	return err
}

func atomicFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".upgrade-write-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err = errors.Join(err, f.Chmod(mode), f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	file, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer file.Close()
	return file.Sync()
}

func (h Host) Operate(ctx context.Context, operation, candidate, previous string) (Journal, error) {
	if os.Geteuid() != 0 || (h.Role != "server" && h.Role != "agent") {
		return Journal{}, errors.New("upgrade paket memerlukan root dan peran yang sesuai")
	}
	leaseDir := "/run/" + h.packageName() + "-admin"
	if err := os.MkdirAll(leaseDir, 0700); err != nil {
		return Journal{}, err
	}
	lock, err := os.OpenFile(filepath.Join(leaseDir, "setup.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return Journal{}, err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return Journal{}, errors.New("operasi administrasi lain sedang berlangsung")
	}
	if err := os.MkdirAll(h.dir(), 0700); err != nil {
		return Journal{}, err
	}
	var st unix.Stat_t
	if unix.Lstat(h.dir(), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0777 != 0700 || st.Uid != 0 {
		return Journal{}, errors.New("direktori jurnal upgrade tidak privat")
	}
	j, err := h.Status()
	if operation == "apply" {
		if err == nil && j.Phase != complete && j.Phase != rolledBack {
			return j, errors.New("lanjutkan atau pulihkan upgrade yang belum selesai")
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return j, err
		}
	} else {
		if err != nil {
			return j, err
		}
		if j.Phase == complete || j.Phase == rolledBack {
			return j, nil
		}
		if j.Phase == restoreRequired {
			return j, errors.New("gunakan snapshot pra-upgrade dan paket sebelumnya pada instalasi bersih")
		}
		if j.Phase == committing && operation == "rollback" {
			return j, errors.New("rilis telah melewati titik commit, gunakan upgrade resume")
		}
	}
	var db *pgxpool.Pool
	if h.Role == "server" {
		if err := backup.CheckDatabaseURL(h.DB); err != nil {
			return j, err
		}
		db, err = pgxpool.New(ctx, h.DB)
		if err != nil {
			return j, errors.New("konfigurasi PostgreSQL tidak valid")
		}
		defer db.Close()
	}
	if operation == "apply" {
		j, err = h.prepare(ctx, db, candidate, previous)
		if err != nil {
			return j, err
		}
	}
	if operation == "rollback" || j.Phase == rollingBack || j.Phase == rollbackCommit {
		err = h.rollback(ctx, db, &j)
	} else {
		err = h.run(ctx, db, &j)
	}
	if err != nil && operation != "rollback" && ctx.Err() == nil && j.Phase != rollingBack && j.Phase != rollbackCommit && j.Phase != committing && j.Phase != restoreRequired {
		j.Reason = err.Error()
		err = errors.Join(err, h.rollback(ctx, db, &j))
	}
	return j, err
}

func (h Host) prepare(ctx context.Context, db *pgxpool.Pool, candidate, previous string) (Journal, error) {
	var j Journal
	for _, path := range []string{candidate, previous, h.Repository} {
		if !targetpath.Absolute(path) {
			return j, errors.New("gunakan path absolut untuk kedua arsip dan repositori backup")
		}
	}
	if err := h.diskPreflight(); err != nil {
		return j, err
	}
	if _, err := h.recipients(); err != nil {
		return j, err
	}
	version, err := h.version(ctx)
	if err != nil {
		return j, err
	}
	installed, err := h.installed(ctx)
	if err != nil {
		return j, err
	}
	if err := wait(ctx, 15*time.Second, func(ctx context.Context) error { return h.check(ctx, version, maintenance.Active) }); err != nil {
		return j, err
	}
	keys, authorize, err := h.entitlement(ctx, db)
	if err != nil {
		return j, err
	}
	id := agentlink.NewID()
	work := filepath.Join(h.dir(), id)
	if err := os.Mkdir(work, 0700); err != nil {
		return j, err
	}
	retained := false
	defer func() {
		if !retained {
			_ = os.RemoveAll(work)
		}
	}()
	oldDeb := filepath.Join(work, "previous.deb")
	old, _, err := stageRelease(ctx, previous, oldDeb, h.Role, version, keys)
	if err != nil {
		return j, fmt.Errorf("paket sebelumnya: %w", err)
	}
	if old.Version != version || old.Debian != installed {
		return j, errors.New("paket rollback berbeda dari versi terpasang")
	}
	next, m, err := stageRelease(ctx, candidate, filepath.Join(work, "candidate.deb"), h.Role, version, keys)
	if err != nil {
		return j, fmt.Errorf("kandidat upgrade: %w", err)
	}
	if order, ok := versioncmp.Semver(next.Version, old.Version); !ok || order <= 0 {
		return j, errors.New("kandidat upgrade harus lebih baru")
	}
	if h.Role == "server" {
		if !schemaplan.Prefix(old.Schema, next.Schema) {
			return j, errors.New("rilis mengubah atau menghapus sejarah migrasi")
		}
		if err := schemaplan.Require(ctx, db, old.Schema); err != nil {
			return j, err
		}
	} else if old.Spool != next.Spool || old.Spool != agentclient.SpoolSchema {
		return j, errors.New("versi antrean agent memerlukan jalur migrasi tersendiri")
	}
	if err := authorize(m); err != nil {
		return j, err
	}
	if err := syncDir(work); err != nil {
		return j, err
	}
	j = Journal{ID: id, Role: h.Role, Previous: old, Candidate: next, PreviousDeb: oldDeb, Timer: h.active(ctx, h.timer())}
	if err := h.save(&j, prepared); err != nil {
		return Journal{}, err
	}
	retained = true
	return j, nil
}

func (h Host) entitlement(ctx context.Context, db *pgxpool.Pool) (map[string]ed25519.PublicKey, func(updatepkg.Manifest) error, error) {
	if h.Role == "agent" {
		s, err := agentclient.ReadIdentity(filepath.Join(h.State, "identity"))
		if err != nil {
			return nil, nil, err
		}
		if len(s.UpdateKeys) == 0 || !updatepkg.SeparateKeys(s.UpdateKeys, s.LicenseKeys) {
			return nil, nil, errors.New("trust software agent belum dikonfigurasi")
		}
		return s.UpdateKeys, func(m updatepkg.Manifest) error {
			if !s.AllowsPaidUpdate(m.Feature(), m.Release(), time.Now()) {
				return licensing.ErrDenied
			}
			return nil
		}, nil
	}
	updates, err := keyFiles(filepath.Join(h.Config, "update-trust"))
	if err != nil || len(updates) == 0 {
		return nil, nil, errors.New("trust software pusat belum dikonfigurasi")
	}
	licenses, err := keyFiles(filepath.Join(h.Config, "license-trust"))
	if err != nil {
		return nil, nil, err
	}
	if !updatepkg.SeparateKeys(updates, licenses) {
		return nil, nil, errors.New("kunci software harus terpisah dari kunci lisensi")
	}
	verifier, err := licensing.NewVerifier(licenses)
	if err != nil {
		return nil, nil, err
	}
	key, err := agents.InstallationSigner(filepath.Join(h.Config, "pki"))
	if err != nil {
		return nil, nil, err
	}
	defer clear(key)
	customer, err := licensing.NewCustomer(ctx, db, key, verifier, nil)
	if err != nil {
		return nil, nil, err
	}
	return updates, func(m updatepkg.Manifest) error { return customer.AuthorizeUpdate(ctx, m.Feature(), m.Release()) }, nil
}

func (h Host) recipients() ([]age.Recipient, error) {
	if len(h.Recipients) == 0 || len(h.Recipients) > 16 {
		return nil, errors.New("siapkan 1–16 penerima backup sebelum upgrade")
	}
	var out []age.Recipient
	for _, key := range h.Recipients {
		r, err := age.ParseX25519Recipient(key)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func (h Host) capture(ctx context.Context, j *Journal) error {
	if err := atomicFile(h.marker(), []byte(maintenance.Frozen+"\n"), 0644); err != nil {
		return err
	}
	if err := h.stop(ctx); err != nil {
		return err
	}
	keys, err := h.recipients()
	if err != nil {
		return err
	}
	root, _, err := targetpath.OpenRoot(h.Repository)
	if err != nil {
		return err
	}
	defer root.Close()
	var st unix.Stat_t
	if unix.Fstat(int(root.Fd()), &st) != nil || st.Mode&0777 != 0700 || st.Uid != 0 {
		return errors.New("repositori backup harus privat dan dimiliki root")
	}
	name := "upgrade-" + j.ID
	if err := unix.Mkdirat(int(root.Fd()), name, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	receipt, err := backup.ForRole(h.Role).Create(ctx, filepath.Join(h.Repository, name), h.DB, keys, 1)
	if err != nil {
		return err
	}
	j.Backup = &receipt
	return h.save(j, backedUp)
}

func (h Host) run(ctx context.Context, db *pgxpool.Pool, j *Journal) error {
	candidate := filepath.Join(h.dir(), j.ID, "candidate.deb")
	if j.Phase == prepared {
		if err := h.drain(ctx, db, j.Previous.Version); err != nil {
			return err
		}
		if err := h.save(j, capturing); err != nil {
			return err
		}
	}
	if j.Phase == capturing {
		if err := h.capture(ctx, j); err != nil {
			return err
		}
	}
	if j.Phase == backedUp || j.Phase == installing {
		j.Touched = true
		if err := h.save(j, installing); err != nil {
			return err
		}
		if err := h.stop(ctx); err != nil {
			return err
		}
		if err := h.putDeb(ctx, candidate, j.Candidate, false); err != nil {
			return err
		}
		if err := h.save(j, migrating); err != nil {
			return err
		}
	}
	if j.Phase == migrating {
		if db != nil {
			history, err := schemaplan.History(ctx, db)
			if err != nil {
				return err
			}
			if !samePlan(history, j.Previous.Schema) && !samePlan(history, j.Candidate.Schema) {
				return errors.New("riwayat PostgreSQL berubah di luar upgrade")
			}
			if !samePlan(history, j.Candidate.Schema) {
				if err := verifyDeb(candidate, j.Candidate.SHA256); err != nil {
					return err
				}
				name := "usr/share/heemalscan-server/migrate.sql"
				files, err := debFiles(ctx, candidate, map[string]int64{name: 32 << 20})
				if err != nil {
					return err
				}
				if err := backup.Migrate(ctx, h.DB, bytes.NewReader(files[name]), h.Log); err != nil {
					return fmt.Errorf("migrasi kandidat gagal: %w", err)
				}
			}
			if err := schemaplan.Require(ctx, db, j.Candidate.Schema); err != nil {
				return err
			}
		}
		if err := h.save(j, checking); err != nil {
			return err
		}
	}
	if j.Phase == checking {
		if err := h.start(ctx); err != nil {
			return err
		}
		if err := wait(ctx, 30*time.Second, func(ctx context.Context) error { return h.check(ctx, j.Candidate.Version, maintenance.Frozen) }); err != nil {
			return err
		}
		if err := h.save(j, committing); err != nil {
			return err
		}
	}
	if j.Phase != committing {
		return errors.New("fase upgrade tidak dikenal")
	}
	if err := h.release(ctx, j); err != nil {
		return err
	}
	return h.save(j, complete)
}

func (h Host) release(ctx context.Context, j *Journal) error {
	if err := os.Remove(h.marker()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := syncDir(h.State); err != nil {
		return err
	}
	if j.Timer {
		return h.systemctl(ctx, "start", h.timer())
	}
	return nil
}

func (h Host) rollback(ctx context.Context, db *pgxpool.Pool, j *Journal) error {
	if j.Phase == rollbackCommit {
		if err := h.release(ctx, j); err != nil {
			return err
		}
		return h.save(j, rolledBack)
	}
	if err := h.save(j, rollingBack); err != nil {
		return err
	}
	if !j.Touched {
		if err := h.release(ctx, j); err != nil {
			return err
		}
		if err := h.start(ctx); err != nil {
			return err
		}
		if err := wait(ctx, 30*time.Second, func(ctx context.Context) error { return h.check(ctx, j.Previous.Version, maintenance.Active) }); err != nil {
			return err
		}
		return h.save(j, rolledBack)
	}
	if err := atomicFile(h.marker(), []byte(maintenance.Frozen+"\n"), 0644); err != nil {
		return err
	}
	if err := h.stop(ctx); err != nil {
		return err
	}
	if db != nil {
		history, err := schemaplan.History(ctx, db)
		if err != nil {
			return err
		}
		if !slices.Equal(history, j.Previous.Schema) {
			if err := atomicFile(h.blocked(), []byte(j.ID+"\n"), 0644); err != nil {
				return err
			}
			if err := h.save(j, restoreRequired); err != nil {
				return err
			}
			return errors.New("skema sudah berubah, pulihkan snapshot pra-upgrade dengan paket sebelumnya pada instalasi bersih")
		}
	}
	old := filepath.Join(h.dir(), j.ID, "previous.deb")
	if err := h.putDeb(ctx, old, j.Previous, true); err != nil {
		return err
	}
	if err := h.start(ctx); err != nil {
		return err
	}
	if err := wait(ctx, 30*time.Second, func(ctx context.Context) error { return h.check(ctx, j.Previous.Version, maintenance.Frozen) }); err != nil {
		return err
	}
	// Persist the verified previous binary before reopening writes.
	if err := h.save(j, rollbackCommit); err != nil {
		return err
	}
	if err := h.release(ctx, j); err != nil {
		return err
	}
	return h.save(j, rolledBack)
}
