package agentclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/herayafpm/heemalscan/internal/buildinfo"
	"github.com/herayafpm/heemalscan/internal/updatepkg"
)

func (s *Spool) syncRules(ctx context.Context, state State, client *http.Client) error {
	if len(state.UpdateKeys) == 0 {
		return nil
	}
	if !updatepkg.SeparateKeys(state.UpdateKeys, state.LicenseKeys) {
		return updatepkg.ErrUntrusted
	}
	origin, err := HTTPSOrigin(state.Server)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/agent/v1/rules", nil)
	if err != nil {
		return err
	}
	var cached []byte
	err = s.db.QueryRowContext(ctx, `SELECT envelope FROM installed_rules WHERE active=1`).Scan(&cached)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if len(cached) > 0 {
		hash := sha256.Sum256(cached)
		req.Header.Set("If-None-Match", `"`+hex.EncodeToString(hash[:])+`"`)
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusNotModified, http.StatusNotFound:
		return nil
	case http.StatusNoContent:
		_, err := s.db.ExecContext(ctx, `UPDATE installed_rules SET active=0 WHERE active=1`)
		return err
	case http.StatusOK:
	default:
		return HTTPError{Status: res.StatusCode}
	}
	envelope, err := io.ReadAll(io.LimitReader(res.Body, int64(updatepkg.MaxRuleEnvelope+1)))
	if err != nil {
		return err
	}
	if len(envelope) > updatepkg.MaxRuleEnvelope {
		return updatepkg.ErrTooLarge
	}
	now := latestTime(time.Now(), state.LicenseSeenAt)
	p, err := updatepkg.Read(ctx, bytes.NewReader(envelope), state.UpdateKeys, buildinfo.Current().Version, now)
	if err != nil {
		return err
	}
	defer p.Close()
	m := p.Manifest
	if m.Kind != "rules" || m.Channel != "baseline" {
		return updatepkg.ErrInvalid
	}
	return s.transact(ctx, func(tx *sql.Tx) error {
		var prior []byte
		err := tx.QueryRowContext(ctx, `SELECT envelope FROM installed_rules WHERE serial=?`, m.Serial).Scan(&prior)
		switch {
		case err == nil:
			if !bytes.Equal(prior, envelope) {
				return updatepkg.ErrConflict
			}
		case errors.Is(err, sql.ErrNoRows):
			if !state.AllowsPaidUpdate(m.Feature(), m.Release(), now) {
				return nil
			}
			if _, err = tx.ExecContext(ctx, `INSERT INTO installed_rules(serial,envelope) VALUES(?,?)`, m.Serial, envelope); err != nil {
				return err
			}
		default:
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE installed_rules SET active=0 WHERE active=1`); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE installed_rules SET active=1 WHERE serial=?`, m.Serial); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM installed_rules WHERE active=0 AND serial NOT IN
			(SELECT serial FROM installed_rules ORDER BY serial DESC LIMIT 6)`)
		return err
	})
}

func (s *Spool) rulePayload(ctx context.Context, state State) ([]byte, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT envelope FROM installed_rules
		WHERE serial<=(SELECT serial FROM installed_rules WHERE active=1) ORDER BY active DESC,serial DESC LIMIT 7`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		found = true
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if !updatepkg.SeparateKeys(state.UpdateKeys, state.LicenseKeys) || len(raw) > updatepkg.MaxRuleEnvelope {
			return nil, updatepkg.ErrUntrusted
		}
		p, err := updatepkg.Read(ctx, bytes.NewReader(raw), state.UpdateKeys, buildinfo.Current().Version, latestTime(time.Now(), state.LicenseSeenAt))
		if err != nil {
			continue
		}
		if p.Manifest.Kind != "rules" || p.Manifest.Channel != "baseline" {
			p.Close()
			continue
		}
		rules, err := io.ReadAll(p.Payload())
		p.Close()
		return rules, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if found {
		return nil, updatepkg.ErrUnavailable
	}
	return nil, nil
}
