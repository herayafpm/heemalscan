package licensing

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
)

func (s *Customer) Activate(ctx context.Context, actor auth.Principal, correlation, code string) (CustomerStatus, error) {
	if actor.Role != auth.Admin {
		return CustomerStatus{}, auth.ErrForbidden
	}
	if s.verify == nil {
		return CustomerStatus{}, ErrUnknownKey
	}
	if s.remote == nil {
		return CustomerStatus{}, ErrOffline
	}
	if _, err := TokenHash(code); err != nil {
		return CustomerStatus{}, ErrCode
	}
	result, err := s.remote.exchange(ctx, ActivatePath, code, s.key)
	if err != nil {
		return CustomerStatus{}, err
	}
	if len(result.License) == 0 {
		return CustomerStatus{}, ErrRemote
	}
	return s.Import(ctx, actor, correlation, result.License)
}

func (s *Customer) ImportRevocation(ctx context.Context, actor auth.Principal, correlation string, proof []byte) (CustomerStatus, error) {
	var out CustomerStatus
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := licenseAdmin(ctx, tx, actor); err != nil {
			return err
		}
		state, err := s.evaluate(ctx, tx)
		if err != nil {
			return err
		}
		if err = s.storeRevocation(ctx, tx, state, proof, actor.UserID, correlation); err != nil {
			return err
		}
		state, err = s.evaluate(ctx, tx)
		if err != nil {
			return err
		}
		out, err = s.summary(ctx, tx, state, actor.UserID)
		return err
	})
	return out, err
}

func (s *Customer) storeRevocation(ctx context.Context, tx pgx.Tx, state localState, proof []byte, actor, correlation string) error {
	if s.verify == nil {
		return ErrUnknownKey
	}
	rev, at, err := s.verify.verifyRevocation(proof)
	if err != nil {
		return err
	}
	if rev.Binding != s.binding {
		return ErrBinding
	}
	if at.After(state.now) {
		return ErrNotYetValid
	}
	tag, err := tx.Exec(ctx, `INSERT INTO heemalscan.installation_license_revocations(installation_id,issuer_license_id,through_revision,envelope)
		VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, s.id, rev.LicenseID, rev.ThroughRevision, proof)
	if err != nil || tag.RowsAffected() == 0 || state.id == "" || state.issuer != rev.LicenseID {
		return err
	}
	return s.audit(ctx, tx, state.id, actor, correlation, "revocation_received")
}

func (s *Customer) remind(ctx context.Context, tx pgx.Tx, state localState) error {
	if state.status != Active || state.verified.claims.ExpiresAt == "" {
		return nil
	}
	expires, _ := parseDate(state.verified.claims.ExpiresAt)
	left := expires.Sub(state.now)
	days := 0
	for _, threshold := range []int{1, 7, 30} {
		if left <= time.Duration(threshold)*24*time.Hour {
			days = threshold
			break
		}
	}
	if days == 0 {
		return nil
	}
	kind := "license.expiry." + strconv.Itoa(days)
	_, err := tx.Exec(ctx, `INSERT INTO heemalscan.notifications(user_id,dedup_key,kind,installation_id)
		SELECT id,$2,$3,$1 FROM heemalscan.users WHERE role_code='admin' AND disabled_at IS NULL
		ON CONFLICT(user_id,dedup_key) DO NOTHING`, s.id, state.issuer+"|"+state.verified.claims.ExpiresAt+"|"+kind, kind)
	return err
}

func (s *Customer) reminders(ctx context.Context, tx pgx.Tx, actor string) ([]Reminder, error) {
	rows, err := tx.Query(ctx, `SELECT id::text,split_part(kind,'.',3)::integer,created_at
		FROM heemalscan.notifications WHERE user_id=$1 AND installation_id=$2 AND kind IN ('license.expiry.1','license.expiry.7','license.expiry.30')
		ORDER BY created_at DESC,id DESC LIMIT 15`, actor, s.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Reminder{}
	for rows.Next() {
		var item Reminder
		if err := rows.Scan(&item.ID, &item.Days, &item.Created); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Customer) Refresh(ctx context.Context) error {
	var selected localState
	var claimed bool
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var err error
		selected, err = s.evaluate(ctx, tx)
		if err != nil {
			return err
		}
		if err = s.remind(ctx, tx, selected); err != nil {
			return err
		}
		if s.remote == nil || selected.status != Active {
			return nil
		}
		tag, err := tx.Exec(ctx, `UPDATE heemalscan.installation_license_state SET remote_attempt_at=$2 WHERE installation_id=$1
			AND (remote_attempt_at IS NULL OR remote_attempt_at<=$2::timestamptz-interval '24 hours')`, s.id, selected.now)
		claimed = tag.RowsAffected() > 0
		return err
	})
	if err != nil || !claimed {
		return err
	}
	result, failure := s.remote.exchange(ctx, StatusPath, selected.issuer, s.key)
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		current, err := s.evaluate(ctx, tx)
		if err != nil || current.id != selected.id {
			return err
		}
		if failure == nil && len(result.Revocation) > 0 {
			rev, at, verifyErr := s.verify.verifyRevocation(result.Revocation)
			if verifyErr != nil || rev.Binding != s.binding || rev.LicenseID != current.issuer || at.After(current.now) {
				failure = ErrRemote
			} else if rev.ThroughRevision >= current.revision {
				if err = s.storeRevocation(ctx, tx, current, result.Revocation, "", ""); err != nil {
					return err
				}
				if _, err = s.evaluate(ctx, tx); err != nil {
					return err
				}
			}
		}
		_, err = tx.Exec(ctx, `UPDATE heemalscan.installation_license_state SET remote_failed=$2,
			remote_success_at=CASE WHEN $2 THEN remote_success_at ELSE $3 END WHERE installation_id=$1`, s.id, failure != nil, current.now)
		return err
	})
	return errors.Join(err, failure)
}

func (s *Customer) Run(ctx context.Context, report func(error)) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for ctx.Err() == nil {
		work, cancel := context.WithTimeout(ctx, 25*time.Second)
		err := s.Refresh(work)
		cancel()
		if err != nil && ctx.Err() == nil {
			report(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
