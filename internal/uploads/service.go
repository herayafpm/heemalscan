// Package uploads manages private dashboard uploads and central scan jobs.
package uploads

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"time"
	"unicode"

	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/detect"
	"github.com/herayafpm/heemalscan/internal/filepipe"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"github.com/herayafpm/heemalscan/internal/vulnerabilities"
	"github.com/herayafpm/heemalscan/internal/workerbox"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrForbidden = errors.New("akses upload ditolak")
	ErrNotFound  = errors.New("upload tidak tersedia")
	ErrInvalid   = errors.New("upload tidak valid")
	ErrTooLarge  = errors.New("batas ukuran upload terlampaui")
	ErrQuota     = errors.New("kuota upload terlampaui")
	ErrStorage   = errors.New("staging upload tidak tersedia")
	ErrPreview   = errors.New("preview teks tidak tersedia")
)

type Options struct {
	Staging       string
	Worker        workerbox.Options
	FileMiB       int
	QuotaMiB      int
	Rules         func(context.Context) ([]byte, error)
	Signatures    func(context.Context) (*detect.SignatureSet, error)
	AssessImage   func(context.Context, *filepipe.ImageArchive) (*vulnerabilities.ImageAssessment, error)
	QuotaWarnings func(context.Context) (int, int, error)
}

type Service struct {
	db        *pgxpool.Pool
	storage   *storage
	options   Options
	receiving chan struct{}
}

type Record struct {
	ID        string    `json:"id"`
	TargetID  string    `json:"target_id"`
	Filename  string    `json:"filename"`
	Size      int64     `json:"size_bytes"`
	SHA256    string    `json:"sha256"`
	Status    string    `json:"status"`
	ErrorCode string    `json:"error_code,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Result    *Result   `json:"result,omitempty"`
}

type Result struct {
	filepipe.Result
	ImageAdvisories *vulnerabilities.ImageAssessment `json:"image_advisories,omitempty"`
}

type Page struct {
	Items        []Record `json:"items"`
	NextCursor   string   `json:"next_cursor,omitempty"`
	MaxFileBytes int64    `json:"max_file_bytes"`
	QuotaBytes   int64    `json:"quota_bytes"`
	UsedBytes    int64    `json:"used_bytes"`
	QuotaWarning string   `json:"quota_warning"`
}

func quotaWarning(used, quota int64, low, high int) string {
	if quota <= 0 {
		return "ok"
	}
	switch {
	case used*100 >= quota*int64(high):
		return "critical"
	case used*100 >= quota*int64(low):
		return "warning"
	default:
		return "ok"
	}
}

func New(ctx context.Context, db *pgxpool.Pool, options Options) (*Service, error) {
	options.Worker.DiskPath = options.Staging
	if options.FileMiB < 1 || options.FileMiB > 2048 || options.QuotaMiB < options.FileMiB || options.QuotaMiB > 65536 ||
		!options.Worker.Valid() || options.Worker.Timeout > 60*time.Second {
		return nil, ErrInvalid
	}
	var version int
	if err := db.QueryRow(ctx, `SELECT version FROM heemalscan.schema_migrations WHERE version=7 AND name='0007_dashboard_uploads.sql'`).Scan(&version); err != nil {
		return nil, errors.New("migrasi 0007_dashboard_uploads.sql diperlukan untuk upload")
	}
	store, err := openStorage(options.Staging)
	if err != nil {
		return nil, err
	}
	return &Service{db: db, storage: store, options: options, receiving: make(chan struct{}, 8)}, nil
}

func (s *Service) Close() error { return s.storage.close() }

func (s *Service) MaxBytes() int64 { return int64(s.options.FileMiB) * filepipe.MiB }

func (s *Service) Acquire() bool {
	select {
	case s.receiving <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *Service) Release() { <-s.receiving }

func CanUpload(actor auth.Principal) bool {
	return actor.Role == auth.Admin || actor.Role == auth.Operator
}

func safeFilename(name string) (string, error) {
	name = path.Base(strings.ReplaceAll(name, "\\", "/"))
	if len(name) > 180 || strings.TrimSpace(name) == "" || !targetpath.Relative(name) ||
		strings.IndexFunc(name, func(r rune) bool { return unicode.Is(unicode.Cf, r) }) >= 0 {
		return "", ErrInvalid
	}
	return name, nil
}

func activeOwner(ctx context.Context, tx pgx.Tx, actor auth.Principal) error {
	if !CanUpload(actor) {
		return ErrForbidden
	}
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM heemalscan.users WHERE id=$1 AND disabled_at IS NULL
		AND role_code IN ('admin','operator') FOR SHARE`, actor.UserID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrForbidden
	}
	return err
}

func (s *Service) reserve(ctx context.Context, actor auth.Principal, filename string) (Record, error) {
	var record Record
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		// Serialize reservations so concurrent uploaders cannot oversubscribe the staging quota.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(442073187)"); err != nil {
			return err
		}
		if err := activeOwner(ctx, tx, actor); err != nil {
			return err
		}
		var total, reserved, ownerRows, ownerActive, allRows int64
		err := tx.QueryRow(ctx, `SELECT COALESCE(sum(u.bytes_reserved),0)::bigint,
			COALESCE(sum(u.bytes_reserved) FILTER(WHERE u.job_id IS NULL),0)::bigint,
			count(*) FILTER(WHERE u.owner_id=$1),
			count(*) FILTER(WHERE u.owner_id=$1 AND (u.job_id IS NULL OR j.status IN ('queued','running'))),count(*)
			FROM heemalscan.dashboard_uploads u LEFT JOIN heemalscan.jobs j ON j.id=u.job_id`, actor.UserID).
			Scan(&total, &reserved, &ownerRows, &ownerActive, &allRows)
		if err != nil {
			return err
		}
		limit := s.MaxBytes()
		if ownerActive >= 3 || ownerRows >= 64 || allRows >= 256 || total+limit > int64(s.options.QuotaMiB)*filepipe.MiB {
			return ErrQuota
		}
		worker := s.options.Worker
		if !s.storage.hasSpace(reserved+limit, worker.DiskGiB, worker.DiskPercent) {
			return ErrStorage
		}
		var target string
		var kind, targetStatus string
		err = tx.QueryRow(ctx, `SELECT t.id::text,t.kind,t.status FROM heemalscan.dashboard_upload_targets ut
			JOIN heemalscan.targets t ON t.id=ut.target_id WHERE ut.owner_id=$1`, actor.UserID).Scan(&target, &kind, &targetStatus)
		if errors.Is(err, pgx.ErrNoRows) {
			if err := tx.QueryRow(ctx, `INSERT INTO heemalscan.targets(name,kind,status)
				VALUES('Upload dashboard','dashboard_upload','active') RETURNING id::text`).Scan(&target); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.dashboard_upload_targets(owner_id,target_id) VALUES($1,$2)`, actor.UserID, target); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.target_grants(user_id,target_id,capability)
				VALUES($1,$2,'read'),($1,$2,'scan')`, actor.UserID, target); err != nil {
				return err
			}
		} else {
			if err != nil {
				return err
			}
			if kind != "dashboard_upload" || targetStatus != "active" {
				return ErrForbidden
			}
		}
		record.TargetID, record.Filename = target, filename
		return tx.QueryRow(ctx, `INSERT INTO heemalscan.dashboard_uploads(owner_id,target_id,filename,bytes_reserved)
			VALUES($1,$2,$3,$4) RETURNING id::text,created_at,expires_at`, actor.UserID, target, filename, limit).
			Scan(&record.ID, &record.CreatedAt, &record.ExpiresAt)
	})
	return record, err
}

type contextualReader struct {
	ctx context.Context
	io.Reader
}

func (r contextualReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

// Stage durably reserves an ID before opening a private file, then publishes a job only after fsync.
func (s *Service) Stage(ctx context.Context, actor auth.Principal, name, correlation string, source io.Reader, finishBody func() error) (Record, error) {
	filename, err := safeFilename(name)
	if err != nil {
		return Record{}, err
	}
	record, err := s.reserve(ctx, actor, filename)
	if err != nil {
		return Record{}, err
	}
	published := false
	defer func() {
		if published {
			return
		}
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		// A lost commit response can still mean success. Abort removes receiving rows only.
		_ = s.abort(cleanup, record.ID)
	}()
	dest, err := s.storage.create(record.ID)
	if err != nil {
		return Record{}, err
	}
	defer dest.Close()
	hash := sha256.New()
	input := contextualReader{ctx, source}
	n, err := io.Copy(io.MultiWriter(dest, hash), io.LimitReader(input, s.MaxBytes()))
	if err == nil && n == s.MaxBytes() {
		var extra [1]byte
		_, err = io.ReadFull(input, extra[:])
		switch {
		case err == nil:
			return Record{}, ErrTooLarge
		case errors.Is(err, io.EOF):
			err = nil
		}
	}
	if err != nil {
		var pathError *os.PathError
		if errors.As(err, &pathError) && pathError.Op == "write" {
			return Record{}, ErrStorage
		}
		return Record{}, errors.Join(ErrInvalid, err)
	}
	if err := finishBody(); err != nil {
		return Record{}, err
	}
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	if dest.Sync() != nil || dest.Close() != nil || s.storage.dir.Sync() != nil {
		return Record{}, ErrStorage
	}
	sum := hash.Sum(nil)
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := activeOwner(ctx, tx, actor); err != nil {
			return err
		}
		var locked string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM heemalscan.dashboard_uploads WHERE id=$1 AND owner_id=$2 AND job_id IS NULL
			FOR UPDATE`, record.ID, actor.UserID).Scan(&locked); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.jobs(id,target_id,trigger,profile,priority,requested_by,deadline_at)
			VALUES($1,$2,'upload','full',100,$3,clock_timestamp()+interval '1 hour')`, record.ID, record.TargetID, actor.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE heemalscan.dashboard_uploads SET job_id=id,size_bytes=$2,bytes_reserved=$2,sha256=$3
			WHERE id=$1`, record.ID, n, sum); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO heemalscan.audit_events(correlation_id,actor_id,action,object_type,object_id,outcome)
			VALUES($1,$2,'upload.queued','upload',$3,'success')`, correlation, actor.UserID, record.ID)
		return err
	})
	if err != nil {
		return Record{}, err
	}
	published = true
	record.Size, record.SHA256, record.Status = n, hex.EncodeToString(sum), "queued"
	return record, nil
}

func (s *Service) abort(ctx context.Context, id string) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var locked string
		err := tx.QueryRow(ctx, `SELECT id::text FROM heemalscan.dashboard_uploads WHERE id=$1 AND job_id IS NULL FOR UPDATE`, id).Scan(&locked)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return s.deleteFileAndRow(ctx, tx, locked)
	})
}

func (s *Service) deleteFileAndRow(ctx context.Context, tx pgx.Tx, id string) error {
	if err := s.storage.remove(id); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "DELETE FROM heemalscan.dashboard_uploads WHERE id=$1", id)
	return err
}
