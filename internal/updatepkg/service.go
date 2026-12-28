package updatepkg

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/herayafpm/heemalscan/internal/advisories"
	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/detect"
	"github.com/herayafpm/heemalscan/internal/licensing"
	"github.com/herayafpm/heemalscan/internal/versioncmp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrConflict    = errors.New("rilis atau versi aktif paket sudah berubah")
	ErrNotFound    = errors.New("paket pembaruan tidak tersedia")
	ErrUnavailable = errors.New("paket aturan aktif tidak dapat diverifikasi")
)

type Service struct {
	db         *pgxpool.Pool
	keys       map[string]ed25519.PublicKey
	engine     string
	license    *licensing.Customer
	advisories *advisories.Service
	importing  chan struct{}

	catalogMu     sync.Mutex
	catalog       *detect.SignatureSet
	catalogDigest [32]byte
}

func NewService(ctx context.Context, db *pgxpool.Pool, engine string, keys map[string]ed25519.PublicKey,
	license *licensing.Customer, advice *advisories.Service) (*Service, error) {
	var migration int
	if err := db.QueryRow(ctx, `SELECT version FROM heemalscan.schema_migrations
		WHERE version=15 AND name='0015_signed_updates.sql'`).Scan(&migration); err != nil {
		return nil, errors.New("migrasi 0015_signed_updates.sql belum diterapkan")
	}
	if len(keys) == 0 || !SeparateKeys(keys, nil) {
		return nil, ErrInvalid
	}
	trust := make(map[string]ed25519.PublicKey, len(keys))
	for id, key := range keys {
		trust[id] = slices.Clone(key)
	}
	return &Service{db: db, engine: engine, keys: trust, license: license, advisories: advice, importing: make(chan struct{}, 1)}, nil
}

type Record struct {
	ID         string    `json:"id"`
	Manifest   Manifest  `json:"manifest"`
	Active     bool      `json:"active"`
	ImportedAt time.Time `json:"imported_at"`
}

func (s *Service) Import(ctx context.Context, actor auth.Principal, correlation string, input io.Reader) (Manifest, error) {
	var manifest Manifest
	if actor.Role != auth.Admin {
		return manifest, auth.ErrForbidden
	}
	if s.license == nil {
		return manifest, licensing.ErrDenied
	}
	select {
	case s.importing <- struct{}{}:
		defer func() { <-s.importing }()
	default:
		return manifest, ErrConflict
	}
	p, err := Read(ctx, input, s.keys, s.engine, time.Now())
	if err != nil {
		return manifest, err
	}
	defer p.Close()
	m := p.Manifest
	if err = s.license.AuthorizeUpdate(ctx, m.Feature(), m.Release()); err != nil {
		return m, err
	}
	if m.Kind == "advisory" {
		if s.advisories == nil {
			return m, ErrUnavailable
		}
		keyID := sha256.Sum256(s.keys[m.KeyID])
		err = s.advisories.ImportSignedUpdate(ctx, actor, correlation, p.Payload(), advisories.Manifest{
			Schema: 1, Source: m.Channel, Serial: m.Serial, DataAt: m.DataTime(), ArchiveBytes: m.Bytes, SHA256: m.SHA256, KeyID: hex.EncodeToString(keyID[:]),
		}, p.ManifestHash(), p.rawManifest, func(ctx context.Context, tx pgx.Tx) error {
			return s.license.GuardUpdate(ctx, tx, m.Feature(), m.Release())
		})
		return m, err
	}
	body, err := io.ReadAll(p.Envelope())
	if err != nil {
		return m, err
	}
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := administrator(ctx, tx, actor); err != nil {
			return err
		}
		if err := s.license.GuardUpdate(ctx, tx, m.Feature(), m.Release()); err != nil {
			return err
		}
		if err := lockChannel(ctx, tx, m.Kind, m.Channel); err != nil {
			return err
		}
		var latestSerial int64
		var latestVersion string
		var identical bool
		err := tx.QueryRow(ctx, `SELECT serial,version,envelope=$3 FROM heemalscan.installed_update_packages
			WHERE kind=$1 AND channel=$2 ORDER BY serial DESC LIMIT 1`, m.Kind, m.Channel, body).Scan(&latestSerial, &latestVersion, &identical)
		if err == nil {
			if identical {
				return nil
			}
			order, valid := versioncmp.Semver(m.Version, latestVersion)
			if m.Serial <= latestSerial || !valid || order <= 0 {
				return ErrConflict
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE heemalscan.installed_update_packages SET active=false WHERE kind=$1 AND channel=$2 AND active`,
			m.Kind, m.Channel); err != nil {
			return err
		}
		var id string
		err = tx.QueryRow(ctx, `INSERT INTO heemalscan.installed_update_packages(kind,channel,version,serial,manifest,envelope,active)
			VALUES($1,$2,$3,$4,$5,$6,true) RETURNING id::text`, m.Kind, m.Channel, m.Version, m.Serial, m, body).Scan(&id)
		if err != nil {
			return err
		}
		if err = audit(ctx, tx, actor.UserID, correlation, id, "update.imported", m.Kind, m.Channel); err != nil {
			return err
		}
		retain := 6
		if m.Kind == "software" || m.Kind == "signatures" {
			retain = 3
		}
		_, err = tx.Exec(ctx, `DELETE FROM heemalscan.installed_update_packages WHERE kind=$1 AND channel=$2 AND NOT active
			AND id NOT IN (SELECT id FROM heemalscan.installed_update_packages
			 WHERE kind=$1 AND channel=$2 ORDER BY serial DESC LIMIT $3)`, m.Kind, m.Channel, retain)
		return err
	})
	return m, err
}

type Rollback struct {
	Kind     string `json:"kind"`
	Channel  string `json:"channel"`
	Expected string `json:"expected_active_id"`
	Target   string `json:"target_id,omitempty"`
}

func (s *Service) Rollback(ctx context.Context, actor auth.Principal, correlation string, in Rollback) error {
	// Aturan dan katalog signature boleh dikosongkan: aturan kembali ke bawaan, katalog dinonaktifkan.
	optional := (in.Kind == "rules" && in.Channel == "baseline") || (in.Kind == "signatures" && in.Channel == "malware-hashes")
	if (in.Kind != "rules" && in.Kind != "software" && in.Kind != "signatures") || !token.MatchString(in.Channel) ||
		(in.Expected != "" && !agentlink.IDPattern.MatchString(in.Expected)) || in.Expected == in.Target ||
		(in.Expected == "" && !optional) || (in.Target == "" && !optional) ||
		(in.Target != "" && !agentlink.IDPattern.MatchString(in.Target)) {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := administrator(ctx, tx, actor); err != nil {
			return err
		}
		if err := lockChannel(ctx, tx, in.Kind, in.Channel); err != nil {
			return err
		}
		var active string
		err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT id::text FROM heemalscan.installed_update_packages
			WHERE kind=$1 AND channel=$2 AND active),'')`, in.Kind, in.Channel).Scan(&active)
		if err != nil {
			return err
		}
		if active != in.Expected {
			return ErrConflict
		}
		if active != "" {
			if _, err = tx.Exec(ctx, `UPDATE heemalscan.installed_update_packages SET active=false WHERE id=$1`, active); err != nil {
				return err
			}
		}
		if in.Target != "" {
			var body []byte
			err = tx.QueryRow(ctx, `SELECT envelope FROM heemalscan.installed_update_packages WHERE kind=$1 AND channel=$2 AND id=$3`,
				in.Kind, in.Channel, in.Target).Scan(&body)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
			p, err := Read(ctx, bytes.NewReader(body), s.keys, s.engine, time.Now())
			if err != nil {
				return err
			}
			p.Close()
			if p.Manifest.Kind != in.Kind || p.Manifest.Channel != in.Channel {
				return ErrUntrusted
			}
			if _, err = tx.Exec(ctx, `UPDATE heemalscan.installed_update_packages SET active=true WHERE id=$1`, in.Target); err != nil {
				return err
			}
		}
		return audit(ctx, tx, actor.UserID, correlation, in.Target, "update.rollback", in.Kind, in.Channel)
	})
}

func (s *Service) List(ctx context.Context) ([]Record, error) {
	rows, err := s.db.Query(ctx, `SELECT id::text,manifest,active,imported_at FROM heemalscan.installed_update_packages
		ORDER BY kind,channel,active DESC,serial DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []Record{}
	for rows.Next() {
		var r Record
		if err := rows.Scan(&r.ID, &r.Manifest, &r.Active, &r.ImportedAt); err != nil {
			return nil, err
		}
		items = append(items, r)
	}
	return items, rows.Err()
}

func (s *Service) Software(ctx context.Context, id string) ([]byte, Manifest, error) {
	if !agentlink.IDPattern.MatchString(id) {
		return nil, Manifest{}, ErrInvalid
	}
	if s.license == nil {
		return nil, Manifest{}, licensing.ErrDenied
	}
	var body []byte
	err := s.db.QueryRow(ctx, `SELECT envelope FROM heemalscan.installed_update_packages WHERE id=$1 AND kind='software'`, id).Scan(&body)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	if err != nil {
		return nil, Manifest{}, err
	}
	p, err := Read(ctx, bytes.NewReader(body), s.keys, s.engine, time.Now())
	if err != nil {
		return nil, Manifest{}, err
	}
	defer p.Close()
	m := p.Manifest
	if m.Kind != "software" {
		return nil, m, ErrUntrusted
	}
	if err = s.license.AuthorizeUpdate(ctx, m.Feature(), m.Release()); err != nil {
		return nil, m, err
	}
	return body, m, nil
}

func (s *Service) RulePackage(ctx context.Context) ([]byte, error) {
	p, body, err := s.selected(ctx, "rules", "baseline")
	if p != nil {
		p.Close()
	}
	return body, err
}

func (s *Service) Rules(ctx context.Context) ([]byte, error) {
	p, _, err := s.selected(ctx, "rules", "baseline")
	if err != nil || p == nil {
		return nil, err
	}
	defer p.Close()
	return io.ReadAll(p.Payload())
}

// SignaturePackage mengembalikan amplop katalog signature terpilih untuk dikirim ke agent.
func (s *Service) SignaturePackage(ctx context.Context) ([]byte, error) {
	p, body, err := s.selected(ctx, "signatures", "malware-hashes")
	if p != nil {
		p.Close()
	}
	return body, err
}

// Signatures mengembalikan katalog terpilih yang sudah diparse. Hasil parse disimpan per amplop
// agar pemeriksaan upload tidak mengurai ulang katalog besar untuk setiap file.
func (s *Service) Signatures(ctx context.Context) (*detect.SignatureSet, error) {
	// Digest dihitung di PostgreSQL agar katalog hingga 24 MiB tidak dibaca ulang untuk setiap upload.
	// Amplop yang berubah menghasilkan digest berbeda dan melewati cache untuk diverifikasi ulang.
	var active []byte
	err := s.db.QueryRow(ctx, `SELECT sha256(envelope) FROM heemalscan.installed_update_packages
		WHERE kind='signatures' AND channel='malware-hashes' AND active`).Scan(&active)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s.catalogMu.Lock()
	if s.catalog != nil && bytes.Equal(s.catalogDigest[:], active) {
		cached := s.catalog
		s.catalogMu.Unlock()
		return cached, nil
	}
	s.catalogMu.Unlock()
	p, body, err := s.selected(ctx, "signatures", "malware-hashes")
	if err != nil || p == nil {
		return nil, err
	}
	defer p.Close()
	digest := sha256.Sum256(body)
	s.catalogMu.Lock()
	defer s.catalogMu.Unlock()
	if s.catalog != nil && s.catalogDigest == digest {
		return s.catalog, nil
	}
	set, err := detect.ParseSignatures(p.Payload())
	if err != nil {
		return nil, ErrUnavailable
	}
	s.catalog, s.catalogDigest = set, digest
	return set, nil
}

// selected membaca paket aktif pada kanal. Bila paket aktif tidak lagi terverifikasi, paket
// lebih lama yang masih valid dipakai agar pemeriksaan tidak berjalan tanpa paket sama sekali.
func (s *Service) selected(ctx context.Context, kind, channel string) (*Package, []byte, error) {
	rows, err := s.db.Query(ctx, `SELECT envelope FROM heemalscan.installed_update_packages
		WHERE kind=$1 AND channel=$2 AND serial<=(
		 SELECT serial FROM heemalscan.installed_update_packages WHERE kind=$1 AND channel=$2 AND active)
		ORDER BY active DESC,serial DESC LIMIT 7`, kind, channel)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		found = true
		var body []byte
		if err := rows.Scan(&body); err != nil {
			return nil, nil, err
		}
		p, err := Read(ctx, bytes.NewReader(body), s.keys, s.engine, time.Now())
		if err == nil {
			if p.Manifest.Kind == kind && p.Manifest.Channel == channel {
				return p, body, nil
			}
			p.Close()
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if found {
		return nil, nil, ErrUnavailable
	}
	return nil, nil, nil
}

func administrator(ctx context.Context, tx pgx.Tx, actor auth.Principal) error {
	if actor.Role != auth.Admin {
		return auth.ErrForbidden
	}
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM heemalscan.users WHERE id=$1
		AND role_code='admin' AND disabled_at IS NULL FOR SHARE`, actor.UserID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.ErrForbidden
	}
	return err
}

func lockChannel(ctx context.Context, tx pgx.Tx, kind, channel string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,8962114))`, kind+"|"+channel)
	return err
}

func audit(ctx context.Context, tx pgx.Tx, actor, correlation, id, event, kind, channel string) error {
	details, err := json.Marshal(map[string]string{"kind": kind, "channel": channel})
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events(correlation_id,actor_id,action,object_type,object_id,outcome,redacted_details)
		VALUES(COALESCE(NULLIF($1,'')::uuid,gen_random_uuid()),$2,$3,'update_package',NULLIF($4,'')::uuid,'success',$5)`,
		correlation, actor, event, id, details)
	return err
}
