package issuer

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"time"

	"github.com/herayafpm/heemalscan/internal/licensing"
)

const activationSchema = `
	CREATE TABLE seller_activation_codes (
		license_id TEXT NOT NULL, revision INTEGER NOT NULL,
		hash BLOB NOT NULL UNIQUE CHECK(length(hash)=32),
		expires_at INTEGER NOT NULL, consumed_at INTEGER,
		PRIMARY KEY(license_id,revision)
	) STRICT;
	CREATE TABLE seller_activation_challenges (
		hash BLOB PRIMARY KEY CHECK(length(hash)=32),
		expires_at INTEGER NOT NULL
	) STRICT;
	CREATE INDEX seller_activation_challenges_expiry ON seller_activation_challenges(expires_at);
	PRAGMA user_version=2;
`

func randomToken() (string, []byte) {
	var random [32]byte
	rand.Read(random[:])
	token := base64.RawURLEncoding.EncodeToString(random[:])
	hash, _ := licensing.TokenHash(token)
	return token, hash
}

func (r *Registry) CreateCode(ctx context.Context, id string, revision int64, lifetime time.Duration, now time.Time) (string, error) {
	if !licensing.ValidLicenseID(id) || revision < 1 || lifetime < time.Minute || lifetime > 7*24*time.Hour {
		return "", licensing.ErrInvalid
	}
	token, hash := randomToken()
	result, err := r.db.ExecContext(ctx, `INSERT INTO seller_activation_codes(license_id,revision,hash,expires_at)
		SELECT e.license_id,e.revision,?,? FROM seller_license_events e
		WHERE e.license_id=? AND e.revision=? AND e.license IS NOT NULL
		AND e.revision=(SELECT max(n.revision) FROM seller_license_events n WHERE n.license_id=e.license_id)
		AND (json_extract(CAST(e.claims AS TEXT),'$.expires_at') IS NULL OR
		     json_extract(CAST(e.claims AS TEXT),'$.expires_at')>?)
		ON CONFLICT(license_id,revision) DO UPDATE SET hash=excluded.hash,expires_at=excluded.expires_at
		WHERE seller_activation_codes.consumed_at IS NULL`, hash, now.Add(lifetime).Unix(), id, revision, now.UTC().Format(time.RFC3339))
	if err != nil {
		return "", err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return "", err
	}
	if count != 1 {
		return "", ErrConflict
	}
	return token, nil
}

func (r *Registry) Challenge(ctx context.Context, now time.Time) (string, error) {
	token, hash := randomToken()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `DELETE FROM seller_activation_challenges WHERE expires_at<=?`, now.Unix()); err != nil {
		return "", err
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO seller_activation_challenges(hash,expires_at)
		SELECT ?,? WHERE (SELECT count(*) FROM seller_activation_challenges)<4096`, hash, now.Add(5*time.Minute).Unix())
	if err != nil {
		return "", err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return "", err
	}
	if count != 1 {
		return "", ErrConflict
	}
	return token, tx.Commit()
}

func (r *Registry) Exchange(ctx context.Context, path string, in licensing.ExchangeRequest, now time.Time) (licensing.ExchangeResult, error) {
	var out licensing.ExchangeResult
	binding, nonce, err := licensing.VerifyProof(path, in)
	if err != nil {
		return out, err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	tag, err := tx.ExecContext(ctx, `DELETE FROM seller_activation_challenges WHERE hash=? AND expires_at>?`, nonce, now.Unix())
	if err != nil {
		return out, err
	}
	count, err := tag.RowsAffected()
	if err != nil {
		return out, err
	}
	if count != 1 {
		return out, licensing.ErrCode
	}
	switch path {
	case licensing.ActivatePath:
		hash, _ := licensing.TokenHash(in.Subject)
		err = tx.QueryRowContext(ctx, `SELECT e.license FROM seller_activation_codes c
			JOIN seller_license_events e ON e.license_id=c.license_id AND e.revision=c.revision
			WHERE c.hash=? AND c.expires_at>? AND e.license IS NOT NULL
			 AND json_extract(CAST(e.claims AS TEXT),'$.installation_public_key_hash')=?
			 AND json_extract(CAST(e.claims AS TEXT),'$.valid_from')<=?
			 AND (json_extract(CAST(e.claims AS TEXT),'$.expires_at') IS NULL OR json_extract(CAST(e.claims AS TEXT),'$.expires_at')>?)
			 AND e.revision=(SELECT max(n.revision) FROM seller_license_events n WHERE n.license_id=e.license_id)`,
			hash, now.Unix(), binding, now.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339)).Scan(&out.License)
		if errors.Is(err, sql.ErrNoRows) {
			if err = tx.Commit(); err != nil {
				return out, err
			}
			return out, licensing.ErrCode
		}
		if err == nil {
			_, err = tx.ExecContext(ctx, `UPDATE seller_activation_codes SET consumed_at=COALESCE(consumed_at,?) WHERE hash=?`, now.Unix(), hash)
		}
	case licensing.StatusPath:
		err = tx.QueryRowContext(ctx, `SELECT revocation FROM seller_license_events WHERE license_id=? AND revocation IS NOT NULL
			AND json_extract(CAST(revocation AS TEXT),'$.payload.installation_public_key_hash')=?
			ORDER BY revision DESC LIMIT 1`, in.Subject, binding).Scan(&out.Revocation)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
	}
	if err != nil {
		return out, err
	}
	return out, tx.Commit()
}
