// Package issuer stores the seller's license revisions and signed artifacts.
package issuer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/herayafpm/heemalscan/internal/licensing"
	_ "modernc.org/sqlite"
)

var (
	ErrConflict = errors.New("lisensi sudah berubah atau operasi tidak berlaku untuk status ini")
	ErrNotFound = errors.New("lisensi atau artefak belum tercatat")
)

const schema = `
	CREATE TABLE seller_signing_keys (
		key_id TEXT PRIMARY KEY,
		public_key BLOB NOT NULL CHECK (length(public_key)=32)
	) STRICT;
	CREATE TABLE seller_license_events (
		license_id TEXT NOT NULL,
		revision INTEGER NOT NULL CHECK (revision > 0),
		kind TEXT NOT NULL CHECK (kind IN ('issue','renew','revoke','transfer')),
		recorded_at TEXT NOT NULL,
		key_id TEXT NOT NULL,
		claims BLOB NOT NULL,
		license BLOB,
		revocation BLOB,
		PRIMARY KEY (license_id,revision),
		CHECK ((kind IN ('issue','renew','transfer')) = (license IS NOT NULL)),
		CHECK ((kind IN ('revoke','transfer')) = (revocation IS NOT NULL))
	) STRICT;
	PRAGMA user_version=1;
`

type Registry struct{ db *sql.DB }

func Open(ctx context.Context, path string, create bool) (*Registry, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if path == "" {
		return nil, licensing.ErrInvalid
	}
	dir, err := os.Stat(filepath.Dir(absolute))
	if err != nil {
		return nil, err
	}
	if !dir.IsDir() || (runtime.GOOS != "windows" && dir.Mode().Perm()&0022 != 0) {
		return nil, errors.New("direktori registri harus terbatas untuk penulisan")
	}
	info, err := os.Lstat(absolute)
	if create && errors.Is(err, os.ErrNotExist) {
		file, openErr := os.OpenFile(absolute, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if openErr == nil {
			openErr = file.Close()
		}
		if openErr != nil && !errors.Is(openErr, os.ErrExist) {
			return nil, openErr
		}
		info, err = os.Lstat(absolute)
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return nil, errors.New("file registri harus berupa file privat")
	}
	if runtime.GOOS == "windows" {
		absolute = "/" + filepath.ToSlash(absolute)
	}
	location := url.URL{Scheme: "file", Path: absolute}
	options := url.Values{"mode": {"rw"}, "_txlock": {"immediate"},
		"_pragma": {"busy_timeout(5000)", "synchronous(FULL)"}}
	location.RawQuery = options.Encode()
	db, err := sql.Open("sqlite", location.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	registry := &Registry{db: db}
	if err = registry.init(ctx, create); err != nil {
		db.Close()
		return nil, err
	}
	return registry, nil
}

func (r *Registry) Close() error { return r.db.Close() }

func (r *Registry) init(ctx context.Context, create bool) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err = tx.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if version == 0 && create {
		var tables int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE type='table'`).Scan(&tables); err != nil {
			return err
		}
		if tables != 0 {
			return errors.New("file SQLite bukan registri penerbit")
		}
		if _, err = tx.ExecContext(ctx, schema); err != nil {
			return err
		}
		version = 1
	} else if version != 1 && version != 2 {
		return errors.New("versi registri penerbit tidak didukung")
	}
	var table string
	if err = tx.QueryRowContext(ctx, `SELECT name FROM sqlite_schema WHERE type='table' AND name='seller_license_events'`).Scan(&table); err != nil {
		return errors.New("file SQLite bukan registri penerbit")
	}
	if version == 1 {
		if _, err = tx.ExecContext(ctx, activationSchema); err != nil {
			return err
		}
	}
	return tx.Commit()
}

type Event struct {
	LicenseID  string `json:"license_id"`
	Revision   int64  `json:"revision"`
	Kind       string `json:"kind"`
	RecordedAt string `json:"recorded_at"`
	KeyID      string `json:"key_id"`
	License    []byte `json:"-"`
	Revocation []byte `json:"-"`
}

type Change struct {
	Kind             string
	LicenseID        string
	ExpectedRevision int64
	CustomerID       string
	Binding          string
	Plan             licensing.Plan
	MaxAgents        *int
	Features         []string
	ValidFrom        string
	ExpiresAt        *string
	UpdatesUntil     string
	KeyID            string
}

func newLicenseID() string {
	var id [16]byte
	rand.Read(id[:])
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}

func (r *Registry) Apply(ctx context.Context, in Change, key ed25519.PrivateKey, now time.Time) (Event, error) {
	var event Event
	now = now.UTC().Truncate(time.Second)
	if len(key) != ed25519.PrivateKeySize || now.IsZero() || (in.Kind != "issue" && in.Kind != "renew" && in.Kind != "transfer" && in.Kind != "revoke") ||
		(in.Kind != "issue" && (in.ExpectedRevision < 1 || !licensing.ValidLicenseID(in.LicenseID))) {
		return event, licensing.ErrInvalid
	}
	if in.Kind == "issue" && in.LicenseID == "" {
		in.LicenseID = newLicenseID()
	}
	if !licensing.ValidLicenseID(in.LicenseID) {
		return event, licensing.ErrInvalid
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return event, err
	}
	defer tx.Rollback()

	var prior Event
	var previous licensing.Claims
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT revision,kind,recorded_at,claims FROM seller_license_events
		WHERE license_id=? ORDER BY revision DESC LIMIT 1`, in.LicenseID).Scan(&prior.Revision, &prior.Kind, &prior.RecordedAt, &raw)
	switch {
	case in.Kind == "issue":
		if err == nil {
			return event, ErrConflict
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return event, err
		}
	case errors.Is(err, sql.ErrNoRows):
		return event, ErrNotFound
	case err != nil:
		return event, err
	default:
		if prior.Kind == "revoke" || prior.Revision != in.ExpectedRevision || prior.Revision == math.MaxInt64 || now.Format(time.RFC3339) < prior.RecordedAt {
			return event, ErrConflict
		}
		if err = json.Unmarshal(raw, &previous); err != nil {
			return event, err
		}
	}
	event = Event{LicenseID: in.LicenseID, Revision: prior.Revision + 1, Kind: in.Kind, RecordedAt: now.Format(time.RFC3339), KeyID: in.KeyID}
	next, err := nextClaims(in, event, previous, now)
	if err != nil {
		return Event{}, err
	}
	if in.Kind != "revoke" {
		event.License, err = licensing.SignLicense(next, key)
		if err != nil {
			return Event{}, err
		}
	}
	if in.Kind == "transfer" || in.Kind == "revoke" {
		reason := "revoked"
		if in.Kind == "transfer" {
			reason = "transferred"
		}
		event.Revocation, err = licensing.SignRevocation(licensing.Revocation{
			Version: licensing.Version, LicenseID: previous.LicenseID, Binding: previous.Binding, ThroughRevision: prior.Revision,
			RevokedAt: event.RecordedAt, Reason: reason, KeyID: in.KeyID,
		}, key)
		if err != nil {
			return Event{}, err
		}
	}
	public := key.Public().(ed25519.PublicKey)
	_, err = tx.ExecContext(ctx, `INSERT INTO seller_signing_keys(key_id,public_key) VALUES(?,?) ON CONFLICT(key_id) DO NOTHING`, in.KeyID, []byte(public))
	if err != nil {
		return Event{}, err
	}
	var registered []byte
	if err = tx.QueryRowContext(ctx, `SELECT public_key FROM seller_signing_keys WHERE key_id=?`, in.KeyID).Scan(&registered); err != nil {
		return Event{}, err
	}
	if !bytes.Equal(registered, public) {
		return Event{}, errors.New("key_id sudah tercatat untuk kunci publik lain")
	}
	raw, err = json.Marshal(next)
	if err != nil {
		return Event{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO seller_license_events(license_id,revision,kind,recorded_at,key_id,claims,license,revocation)
		VALUES(?,?,?,?,?,?,?,?)`, event.LicenseID, event.Revision, event.Kind, event.RecordedAt, event.KeyID, raw, event.License, event.Revocation)
	if err != nil {
		return Event{}, err
	}
	if err = tx.Commit(); err != nil {
		return Event{}, err
	}
	return event, nil
}

func (r *Registry) Export(ctx context.Context, id string, revision int64) (Event, error) {
	if !licensing.ValidLicenseID(id) || revision < 0 {
		return Event{}, licensing.ErrInvalid
	}
	out := Event{LicenseID: id}
	err := r.db.QueryRowContext(ctx, `SELECT revision,kind,recorded_at,key_id,license,revocation FROM seller_license_events
		WHERE license_id=? AND (?=0 OR revision=?) ORDER BY revision DESC LIMIT 1`, id, revision, revision).
		Scan(&out.Revision, &out.Kind, &out.RecordedAt, &out.KeyID, &out.License, &out.Revocation)
	if errors.Is(err, sql.ErrNoRows) {
		return Event{}, ErrNotFound
	}
	return out, err
}

func (r *Registry) History(ctx context.Context, id string) ([]Event, error) {
	if !licensing.ValidLicenseID(id) {
		return nil, licensing.ErrInvalid
	}
	rows, err := r.db.QueryContext(ctx, `SELECT revision,kind,recorded_at,key_id FROM seller_license_events WHERE license_id=? ORDER BY revision`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		event := Event{LicenseID: id}
		if err := rows.Scan(&event.Revision, &event.Kind, &event.RecordedAt, &event.KeyID); err != nil {
			return nil, err
		}
		out = append(out, event)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, ErrNotFound
	}
	return out, nil
}
