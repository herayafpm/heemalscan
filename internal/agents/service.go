package agents

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/licensing"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalid      = errors.New("invalid agent request")
	ErrUnauthorized = errors.New("invalid agent credential")
	ErrForbidden    = errors.New("administrator access required")
	ErrNotFound     = errors.New("agent resource not found")
	ErrConflict     = errors.New("agent state conflict")
)

var identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+\-]{0,63}$`)

const (
	defaultHeartbeatSeconds = 60
	defaultSpoolQuotaMiB    = 512
)

type HeartbeatPolicyFunc func(context.Context, string) (int, error)
type SpoolQuotaPolicyFunc func(context.Context, string) (int, error)
type ScanConcurrencyPolicyFunc func(context.Context, string) (int, int, error)

type Option func(*Service)

func WithHeartbeatPolicy(provider HeartbeatPolicyFunc) Option {
	return func(service *Service) { service.heartbeatPolicy = provider }
}

func WithSpoolQuotaPolicy(provider SpoolQuotaPolicyFunc) Option {
	return func(service *Service) { service.spoolQuotaPolicy = provider }
}

func WithScanConcurrencyPolicy(provider ScanConcurrencyPolicyFunc) Option {
	return func(service *Service) { service.scanConcurrencyPolicy = provider }
}

type Service struct {
	pool                  *pgxpool.Pool
	ca                    *Authority
	installation          string
	license               *licensing.Customer
	heartbeatPolicy       HeartbeatPolicyFunc
	spoolQuotaPolicy      SpoolQuotaPolicyFunc
	scanConcurrencyPolicy ScanConcurrencyPolicyFunc
}

type Token struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

type Principal struct {
	ID          string
	fingerprint []byte
}

func New(ctx context.Context, pool *pgxpool.Pool, ca *Authority, license *licensing.Customer, options ...Option) (*Service, error) {
	if license == nil {
		return nil, licensing.ErrDenied
	}
	s := &Service{pool: pool, ca: ca, license: license}
	for _, option := range options {
		option(s)
	}
	var version int
	if err := pool.QueryRow(ctx, `SELECT version FROM heemalscan.schema_migrations
		WHERE version=4 AND name='0004_agent_identity.sql'`).Scan(&version); err != nil {
		return nil, errors.New("migrasi 0004_agent_identity.sql belum tersedia")
	}
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.installations(public_key,agent_ca_fingerprint)
			VALUES ($1,$2) ON CONFLICT (singleton) DO NOTHING`, []byte(ca.installation), ca.fingerprint()); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `UPDATE heemalscan.installations SET agent_ca_fingerprint=$2
			WHERE singleton AND public_key=$1 AND (agent_ca_fingerprint IS NULL OR agent_ca_fingerprint=$2)
			RETURNING id::text`, []byte(ca.installation), ca.fingerprint()).Scan(&s.installation)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("PKI tidak cocok dengan identitas instalasi pada database")
	}
	if err != nil {
		return nil, errors.New("gagal mengikat PKI agent ke instalasi")
	}
	return s, nil
}

func (s *Service) IssueToken(ctx context.Context, actor auth.Principal, seconds int, correlation string) (Token, error) {
	if actor.Role != auth.Admin {
		return Token{}, ErrForbidden
	}
	if seconds < 60 || seconds > 1800 {
		return Token{}, ErrInvalid
	}
	raw := make([]byte, 32)
	rand.Read(raw)
	value := base64.RawURLEncoding.EncodeToString(raw)
	result := Token{Token: value, ExpiresAt: time.Now().Add(time.Duration(seconds) * time.Second).UTC()}
	hash := sha256.Sum256([]byte(value))
	var denied bool
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := currentAdmin(ctx, tx, actor); err != nil {
			return err
		}
		if _, err := s.license.GuardEnrollment(ctx, tx, s.installation); err != nil {
			if errors.Is(err, licensing.ErrDenied) {
				denied = true
				return nil
			}
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.agent_enrollment_tokens(token_hash,installation_id,created_by,expires_at)
			VALUES ($1,$2,$3,$4)`, hash[:], s.installation, actor.UserID, result.ExpiresAt); err != nil {
			return err
		}
		return record(ctx, tx, correlation, "agent.enrollment_token_issued", actor.UserID, "", "")
	})
	if err == nil && denied {
		err = licensing.ErrDenied
	}
	if err != nil {
		return Token{}, err
	}
	return result, nil
}

func currentAdmin(ctx context.Context, tx pgx.Tx, actor auth.Principal) error {
	if actor.Role != auth.Admin {
		return ErrForbidden
	}
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM heemalscan.users WHERE id=$1
		AND disabled_at IS NULL AND role_code='admin' FOR SHARE`, actor.UserID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrForbidden
	}
	return err
}

func (s *Service) Enroll(ctx context.Context, input agentlink.Enrollment, correlation string) (agentlink.Certificate, error) {
	secret, err := base64.RawURLEncoding.Strict().DecodeString(input.Token)
	if err != nil || len(secret) != 32 || len(input.Token) != 43 {
		return agentlink.Certificate{}, ErrUnauthorized
	}
	input.Name = strings.TrimSpace(input.Name)
	if input.Name == "" || len(input.Name) > 128 || strings.ContainsAny(input.Name, "\n\r\x00") || !identifier.MatchString(input.Version) {
		return agentlink.Certificate{}, ErrInvalid
	}
	public, err := agentlink.ParseCSR(input.CSR)
	if err != nil {
		return agentlink.Certificate{}, ErrInvalid
	}
	hash := sha256.Sum256([]byte(input.Token))
	var result agentlink.Certificate
	var denied bool
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var found bool
		err := tx.QueryRow(ctx, `SELECT true FROM heemalscan.agent_enrollment_tokens e
			WHERE e.token_hash=$1 AND e.installation_id=$2 AND e.consumed_at IS NULL AND e.expires_at>clock_timestamp()
			AND EXISTS (SELECT 1 FROM heemalscan.users u WHERE u.id=e.created_by AND u.role_code='admin' AND u.disabled_at IS NULL)
			FOR UPDATE OF e`, hash[:], s.installation).Scan(&found)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnauthorized
		}
		if err != nil {
			return err
		}
		document, err := s.license.GuardEnrollment(ctx, tx, s.installation)
		if errors.Is(err, licensing.ErrDenied) {
			denied = true
			return nil
		}
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE heemalscan.agent_enrollment_tokens SET consumed_at=clock_timestamp()
			WHERE token_hash=$1 AND expires_at>clock_timestamp()`, hash[:])
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrUnauthorized
		}
		var id string
		if err := tx.QueryRow(ctx, `INSERT INTO heemalscan.agents(installation_id,name,version)
			VALUES($1,$2,$3) RETURNING id::text`, s.installation, input.Name, input.Version).Scan(&id); err != nil {
			return err
		}
		cert, err := s.ca.issue(id, public, time.Now())
		if err != nil {
			return err
		}
		if err := saveCertificate(ctx, tx, id, cert); err != nil {
			return err
		}
		if err := record(ctx, tx, correlation, "agent.enrolled", "", id, id); err != nil {
			return err
		}
		result = s.ca.envelope(id, cert)
		result.Entitlement = s.license.Assignment(id, document)
		return nil
	})
	if err == nil && denied {
		err = licensing.ErrDenied
	}
	if err != nil {
		return agentlink.Certificate{}, err
	}
	return result, nil
}

func saveCertificate(ctx context.Context, tx pgx.Tx, id string, cert *x509.Certificate) error {
	_, err := tx.Exec(ctx, `INSERT INTO heemalscan.agent_certificates(fingerprint,agent_id,valid_from,expires_at,certificate_der)
		VALUES ($1,$2,$3,$4,$5)`, certificateFingerprint(cert), id, cert.NotBefore, cert.NotAfter, cert.Raw)
	return err
}

func (s *Service) Authenticate(ctx context.Context, state *tls.ConnectionState) (Principal, error) {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
		return Principal{}, ErrUnauthorized
	}
	leaf := state.PeerCertificates[0]
	if !agentlink.IDPattern.MatchString(leaf.Subject.CommonName) || leaf.CheckSignatureFrom(s.ca.certificate) != nil ||
		time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return Principal{}, ErrUnauthorized
	}
	principal := Principal{ID: leaf.Subject.CommonName, fingerprint: certificateFingerprint(leaf)}
	var id string
	err := s.pool.QueryRow(ctx, `SELECT a.id::text FROM heemalscan.agents a JOIN heemalscan.agent_certificates c ON c.agent_id=a.id
		WHERE a.id=$1 AND a.installation_id=$2 AND c.fingerprint=$3
		AND a.revoked_at IS NULL AND c.revoked_at IS NULL AND c.valid_from<=clock_timestamp()
		AND c.expires_at>clock_timestamp() AND (c.overlap_until IS NULL OR c.overlap_until>clock_timestamp())`,
		principal.ID, s.installation, principal.fingerprint).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return Principal{}, ErrUnauthorized
	}
	if err != nil {
		return Principal{}, err
	}
	return principal, nil
}

func (s *Service) Renew(ctx context.Context, agent Principal, request agentlink.Renewal, correlation string) (agentlink.Certificate, error) {
	public, err := agentlink.ParseCSR(request.CSR)
	if err != nil {
		return agentlink.Certificate{}, ErrInvalid
	}
	var result agentlink.Certificate
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var locked string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM heemalscan.agents WHERE id=$1 AND installation_id=$2
			AND revoked_at IS NULL FOR UPDATE`, agent.ID, s.installation).Scan(&locked); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrUnauthorized
			}
			return err
		}
		var expiry time.Time
		var previousDER, replacementDER []byte
		err := tx.QueryRow(ctx, `SELECT c.expires_at,c.certificate_der,r.certificate_der FROM heemalscan.agent_certificates c
			LEFT JOIN heemalscan.agent_certificates r ON r.fingerprint=c.superseded_by
			WHERE c.fingerprint=$1 AND c.agent_id=$2 AND c.revoked_at IS NULL
			AND c.expires_at>clock_timestamp() AND (c.overlap_until IS NULL OR c.overlap_until>clock_timestamp())`,
			agent.fingerprint, agent.ID).Scan(&expiry, &previousDER, &replacementDER)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnauthorized
		}
		if err != nil {
			return err
		}
		previous, err := x509.ParseCertificate(previousDER)
		if err != nil {
			return err
		}
		if public.Equal(previous.PublicKey) {
			return ErrInvalid
		}
		if len(replacementDER) > 0 {
			replacement, err := x509.ParseCertificate(replacementDER)
			if err != nil {
				return err
			}
			if !public.Equal(replacement.PublicKey) {
				return ErrConflict
			}
			result = s.ca.envelope(agent.ID, replacement)
			return nil
		}
		now := time.Now()
		if expiry.After(now.Add(agentlink.RenewBefore)) {
			return ErrConflict
		}
		newCert, err := s.ca.issue(agent.ID, public, now)
		if err != nil {
			return err
		}
		if !newCert.NotAfter.After(previous.NotAfter) {
			return ErrConflict
		}
		if err := saveCertificate(ctx, tx, agent.ID, newCert); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE heemalscan.agent_certificates SET superseded_by=$2,
			overlap_until=LEAST(expires_at,clock_timestamp()+interval '24 hours')
			WHERE fingerprint=$1`, agent.fingerprint, certificateFingerprint(newCert)); err != nil {
			return err
		}
		if err := record(ctx, tx, correlation, "agent.certificate_renewed", "", agent.ID, agent.ID); err != nil {
			return err
		}
		result = s.ca.envelope(agent.ID, newCert)
		return nil
	})
	if err != nil {
		return agentlink.Certificate{}, err
	}
	return result, nil
}

func record(ctx context.Context, tx pgx.Tx, correlation, action, actor, agent, object string) error {
	// Secret enrollment tokens and raw certificate requests never enter the audit row.
	_, err := tx.Exec(ctx, `INSERT INTO heemalscan.audit_events
		(correlation_id,actor_id,agent_id,action,object_type,object_id,outcome,redacted_details)
		VALUES ($1,NULLIF($2,'')::uuid,NULLIF($3,'')::uuid,$4,'agent',NULLIF($5,'')::uuid,'success','{}')`,
		correlation, actor, agent, action, object)
	return err
}
