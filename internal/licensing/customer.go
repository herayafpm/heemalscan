package licensing

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const Unlicensed Status = "unlicensed"

var (
	ErrConflict = errors.New("revisi lisensi sudah diganti atau dicabut")
	ErrOffline  = errors.New("layanan aktivasi daring belum dikonfigurasi")
	ErrRemote   = errors.New("layanan penerbit sementara tidak dapat dihubungi")
	ErrCode     = errors.New("kode aktivasi tidak valid untuk instalasi ini")
)

type Customer struct {
	db      *pgxpool.Pool
	id      string
	key     ed25519.PrivateKey
	public  ed25519.PublicKey
	binding string
	verify  *Verifier
	remote  *OnlineClient
	now     func() time.Time
}

func NewCustomer(ctx context.Context, db *pgxpool.Pool, key ed25519.PrivateKey, verify *Verifier, remote *OnlineClient) (*Customer, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, ErrInvalid
	}
	var migration int
	if err := db.QueryRow(ctx, `SELECT version FROM heemalscan.schema_migrations WHERE version=14 AND name='0014_license_activation.sql'`).Scan(&migration); err != nil {
		return nil, errors.New("migrasi 0014_license_activation.sql belum diterapkan")
	}
	public := key.Public().(ed25519.PublicKey)
	binding, err := InstallationBinding(public)
	if err != nil {
		return nil, err
	}
	s := &Customer{db: db, key: bytes.Clone(key), public: public, binding: binding, verify: verify, remote: remote, now: time.Now}
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.installations(public_key) VALUES($1) ON CONFLICT(singleton) DO NOTHING`, []byte(public)); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT id::text FROM heemalscan.installations WHERE singleton AND public_key=$1`, []byte(public)).Scan(&s.id); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrBinding
			}
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO heemalscan.installation_license_state(installation_id,max_clock) VALUES($1,$2)
			ON CONFLICT(installation_id) DO NOTHING`, s.id, s.now())
		return err
	})
	return s, err
}

type Reminder struct {
	ID      string    `json:"id"`
	Days    int       `json:"days"`
	Created time.Time `json:"created_at"`
}

type CustomerStatus struct {
	Status           Status     `json:"status"`
	Binding          string     `json:"installation_public_key_hash"`
	Claims           *Claims    `json:"claims,omitempty"`
	AgentCount       int        `json:"agent_count"`
	OverLimit        bool       `json:"over_limit"`
	CanEnroll        bool       `json:"can_enroll"`
	ClockAnomaly     bool       `json:"clock_anomaly"`
	TrustConfigured  bool       `json:"trust_configured"`
	OnlineConfigured bool       `json:"online_configured"`
	RemoteFailed     bool       `json:"remote_failed"`
	RemoteSuccess    *time.Time `json:"remote_success_at,omitempty"`
	Reminders        []Reminder `json:"reminders"`
}

type localState struct {
	id, issuer    string
	revision      int64
	now           time.Time
	status        Status
	clockAnomaly  bool
	remoteFailed  bool
	remoteSuccess *time.Time
	verified      Verified
	document      []byte
	revocation    []byte
}

func storedDocument(payload, signature []byte) ([]byte, error) {
	return json.Marshal(artifact{Kind: licenseKind, Payload: json.RawMessage(payload), Signature: base64.RawURLEncoding.EncodeToString(signature)})
}

// evaluate serializes changes, imports and reservations for this installation.
func (s *Customer) evaluate(ctx context.Context, tx pgx.Tx) (localState, error) {
	var state localState
	var maxClock time.Time
	var previous Status
	var priorAnomaly bool
	err := tx.QueryRow(ctx, `SELECT COALESCE(license_id::text,''),max_clock,status,clock_anomaly,remote_failed,remote_success_at
		FROM heemalscan.installation_license_state WHERE installation_id=$1 FOR UPDATE`, s.id).
		Scan(&state.id, &maxClock, &previous, &priorAnomaly, &state.remoteFailed, &state.remoteSuccess)
	if err != nil {
		return state, err
	}
	state.now = s.now().UTC()
	state.clockAnomaly = state.now.Before(maxClock.Add(-time.Minute))
	if state.now.Before(maxClock) {
		state.now = maxClock
	}
	state.status = Unlicensed
	if state.id != "" {
		var payload, signature []byte
		err = tx.QueryRow(ctx, `SELECT issuer_license_id::text,COALESCE(issuer_revision,0),signed_payload,signature
			FROM heemalscan.licenses WHERE id=$1 AND installation_id=$2`, state.id, s.id).
			Scan(&state.issuer, &state.revision, &payload, &signature)
		if err != nil {
			return state, err
		}
		state.status = Invalid
		if len(payload) <= MaxArtifactBytes && s.verify != nil {
			state.document, err = storedDocument(payload, signature)
			if err == nil {
				state.revocation, err = s.loadRevocation(ctx, tx, state.issuer, state.revision)
				if err != nil {
					return state, err
				}
				if s.validRevocation(state, state.revocation) {
					state.verified, err = s.check(state.document, state.now, state.revocation)
					if err == nil && state.verified.claims.LicenseID == state.issuer && state.verified.claims.Revision == state.revision {
						state.status = state.verified.Status()
					}
				}
			}
		}
	}
	_, err = tx.Exec(ctx, `UPDATE heemalscan.installation_license_state SET max_clock=$2,status=$3,clock_anomaly=$4 WHERE installation_id=$1`,
		s.id, state.now, state.status, state.clockAnomaly)
	if err != nil || state.id == "" {
		return state, err
	}
	if state.clockAnomaly && !priorAnomaly {
		if err = s.audit(ctx, tx, state.id, "", "", "clock_rollback"); err != nil {
			return state, err
		}
	}
	if previous == state.status {
		return state, nil
	}
	if _, err = tx.Exec(ctx, `UPDATE heemalscan.licenses SET status=$2 WHERE id=$1`, state.id, state.status); err != nil {
		return state, err
	}
	return state, s.audit(ctx, tx, state.id, "", "", string(state.status))
}

func (s *Customer) validRevocation(state localState, proof []byte) bool {
	if len(proof) == 0 {
		return true
	}
	rev, at, err := s.verify.verifyRevocation(proof)
	return err == nil && rev.Binding == s.binding && rev.LicenseID == state.issuer && rev.ThroughRevision >= state.revision && !at.After(state.now)
}

func (s *Customer) check(document []byte, now time.Time, revocation []byte) (Verified, error) {
	if s.verify == nil {
		return Verified{}, ErrUnknownKey
	}
	if len(revocation) > 0 {
		return s.verify.Verify(document, s.public, now, revocation)
	}
	return s.verify.Verify(document, s.public, now)
}

func (s *Customer) loadRevocation(ctx context.Context, tx pgx.Tx, id string, revision int64) ([]byte, error) {
	var out []byte
	err := tx.QueryRow(ctx, `SELECT envelope FROM heemalscan.installation_license_revocations WHERE installation_id=$1
		AND issuer_license_id=$2 AND through_revision>=$3 ORDER BY through_revision DESC LIMIT 1`, s.id, id, revision).Scan(&out)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return out, err
}

func (s *Customer) Summary(ctx context.Context, actor string) (CustomerStatus, error) {
	var out CustomerStatus
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		state, err := s.evaluate(ctx, tx)
		if err != nil {
			return err
		}
		out, err = s.summary(ctx, tx, state, actor)
		return err
	})
	return out, err
}

func (s *Customer) summary(ctx context.Context, tx pgx.Tx, state localState, actor string) (CustomerStatus, error) {
	out := CustomerStatus{Status: state.status, Binding: s.binding, ClockAnomaly: state.clockAnomaly,
		TrustConfigured: s.verify != nil, OnlineConfigured: s.remote != nil, RemoteFailed: state.remoteFailed, RemoteSuccess: state.remoteSuccess, Reminders: []Reminder{}}
	count, err := s.agentCount(ctx, tx)
	if err != nil {
		return out, err
	}
	out.AgentCount = count
	if state.status != Invalid && state.status != Unlicensed {
		claims := state.verified.Claims()
		out.Claims = &claims
		out.OverLimit = count > claims.MaxAgents
		out.CanEnroll = state.verified.AllowsEnrollment(count)
	}
	if actor != "" {
		if err = s.remind(ctx, tx, state); err != nil {
			return out, err
		}
		out.Reminders, err = s.reminders(ctx, tx, actor)
	}
	return out, err
}

func (s *Customer) agentCount(ctx context.Context, tx pgx.Tx) (int, error) {
	var count int
	err := tx.QueryRow(ctx, `SELECT count(*) FROM heemalscan.agents WHERE installation_id=$1 AND revoked_at IS NULL`, s.id).Scan(&count)
	return count, err
}

func (s *Customer) GuardEnrollment(ctx context.Context, tx pgx.Tx, installation string) ([]byte, error) {
	if installation != s.id {
		return nil, ErrBinding
	}
	state, err := s.evaluate(ctx, tx)
	if err != nil {
		return nil, err
	}
	if state.status != Active {
		return nil, ErrDenied
	}
	count, err := s.agentCount(ctx, tx)
	if err != nil {
		return nil, err
	}
	if !state.verified.AllowsEnrollment(count) {
		return nil, ErrDenied
	}
	return state.document, nil
}

func (s *Customer) AuthorizeUpdate(ctx context.Context, feature string, releasedAt time.Time) error {
	var allowed bool
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		state, err := s.evaluate(ctx, tx)
		allowed = state.status == Active && state.verified.AllowsUpdate(feature, releasedAt)
		return err
	})
	if err == nil && !allowed {
		return ErrDenied
	}
	return err
}

// GuardUpdate verifies entitlement in the same transaction as package promotion.
func (s *Customer) GuardUpdate(ctx context.Context, tx pgx.Tx, feature string, releasedAt time.Time) error {
	state, err := s.evaluate(ctx, tx)
	if err != nil {
		return err
	}
	if state.status != Active || !state.verified.AllowsUpdate(feature, releasedAt) {
		return ErrDenied
	}
	return nil
}

func (s *Customer) Import(ctx context.Context, actor auth.Principal, correlation string, document []byte) (CustomerStatus, error) {
	var out CustomerStatus
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := licenseAdmin(ctx, tx, actor); err != nil {
			return err
		}
		state, err := s.evaluate(ctx, tx)
		if err != nil {
			return err
		}
		verified, err := s.check(document, state.now, nil)
		if err != nil {
			return err
		}
		claims := verified.claims
		if state.id != "" && state.issuer == claims.LicenseID && state.revision == claims.Revision &&
			bytes.Equal(bytes.TrimSuffix(document, []byte{'\n'}), state.document) {
			out, err = s.summary(ctx, tx, state, actor.UserID)
			return err
		}
		if verified.Status() != Active {
			return ErrConflict
		}
		revocation, err := s.loadRevocation(ctx, tx, claims.LicenseID, claims.Revision)
		if err != nil {
			return err
		}
		if len(revocation) > 0 {
			return ErrConflict
		}
		var seen bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.licenses
			WHERE installation_id=$1 AND issuer_license_id=$2 AND issuer_revision>=$3)`, s.id, claims.LicenseID, claims.Revision).Scan(&seen)
		if err != nil {
			return err
		}
		if seen || (state.status != Invalid && state.id != "" && state.issuer != claims.LicenseID &&
			claims.IssuedAt <= state.verified.claims.IssuedAt) {
			return ErrConflict
		}
		var envelope artifact
		if err = json.Unmarshal(document, &envelope); err != nil {
			return err
		}
		sig, err := base64.RawURLEncoding.DecodeString(envelope.Signature)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE heemalscan.licenses SET status='invalid' WHERE installation_id=$1 AND status='active'`, s.id); err != nil {
			return err
		}
		var id string
		dates, _ := claims.times()
		var expires *time.Time
		if !dates.expires.IsZero() {
			expires = &dates.expires
		}
		err = tx.QueryRow(ctx, `INSERT INTO heemalscan.licenses(installation_id,issuer_license_id,issuer_revision,plan,status,key_id,
			 signed_payload,signature,max_agents,features,valid_from,expires_at,updates_until)
			VALUES($1,$2,$3,$4,'active',$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id::text`, s.id, claims.LicenseID, claims.Revision, claims.Plan,
			claims.KeyID, []byte(envelope.Payload), sig, claims.MaxAgents, claims.Features, dates.valid, expires, dates.updates).Scan(&id)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE heemalscan.installation_license_state SET license_id=$2,status='active',
			remote_attempt_at=NULL,remote_success_at=NULL,remote_failed=false WHERE installation_id=$1`, s.id, id)
		if err != nil {
			return err
		}
		if err = s.audit(ctx, tx, id, actor.UserID, correlation, "imported"); err != nil {
			return err
		}
		state.id, state.issuer, state.revision, state.status, state.verified = id, claims.LicenseID, claims.Revision, Active, verified
		state.remoteFailed, state.remoteSuccess = false, nil
		out, err = s.summary(ctx, tx, state, actor.UserID)
		return err
	})
	return out, err
}

func licenseAdmin(ctx context.Context, tx pgx.Tx, actor auth.Principal) error {
	if actor.Role != auth.Admin {
		return auth.ErrForbidden
	}
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM heemalscan.users WHERE id=$1 AND role_code='admin' AND disabled_at IS NULL FOR SHARE`, actor.UserID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.ErrForbidden
	}
	return err
}

func (s *Customer) audit(ctx context.Context, tx pgx.Tx, id, actor, correlation, event string) error {
	if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.license_events(license_id,kind) VALUES($1,$2)`, id, event); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO heemalscan.audit_events(correlation_id,actor_id,action,object_type,object_id,outcome)
		VALUES(COALESCE(NULLIF($1,'')::uuid,gen_random_uuid()),NULLIF($2,'')::uuid,$3,'license',$4,'success')`,
		correlation, actor, "license."+event, id)
	return err
}
