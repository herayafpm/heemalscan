// Package auth implements local account setup, MFA, session management and target access.
package auth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalid      = errors.New("invalid input")
	ErrUnauthorized = errors.New("authentication failed")
	ErrForbidden    = errors.New("access denied")
	ErrNotFound     = errors.New("resource not found")
	ErrConflict     = errors.New("state conflict")
	ErrLimited      = errors.New("rate limit reached")
)

const (
	bootstrapLock   = int64(1766159301)
	setupLifetime   = 15 * time.Minute
	sessionLifetime = 8 * time.Hour
)

var loginPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.@-]{2,63}$`)

type Service struct {
	db        *pgxpool.Pool
	aead      cipher.AEAD
	csrfKey   []byte
	slots     chan struct{}
	dummyHash string
}

type ExpiringToken struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

type Principal struct {
	UserID string `json:"user_id"`
	Role   Role   `json:"role"`
}

type Session struct {
	Principal
	CSRFToken string    `json:"csrf_token"`
	ExpiresAt time.Time `json:"expires_at"`
	Token     string    `json:"-"`
}

func New(db *pgxpool.Pool, key []byte) (*Service, error) {
	if len(key) != 32 {
		return nil, ErrInvalid
	}
	aesKey := hmac.New(sha256.New, key)
	aesKey.Write([]byte("heemalscan/auth/mfa/v1"))
	block, err := aes.NewCipher(aesKey.Sum(nil))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	csrf := hmac.New(sha256.New, key)
	csrf.Write([]byte("heemalscan/auth/csrf/v1"))
	return &Service{db: db, aead: aead, csrfKey: csrf.Sum(nil), slots: make(chan struct{}, 4), dummyHash: passwordHash(token())}, nil
}

func (s *Service) seal(seed []byte, scope string) []byte {
	nonce := randomBytes(s.aead.NonceSize())
	return s.aead.Seal(nonce, nonce, seed, []byte(scope))
}

func (s *Service) open(value []byte, scope string) ([]byte, error) {
	size := s.aead.NonceSize()
	if len(value) < size {
		return nil, ErrUnauthorized
	}
	return s.aead.Open(nil, value[:size], value[size:], []byte(scope))
}

func (s *Service) csrf(sessionToken string) string {
	mac := hmac.New(sha256.New, s.csrfKey)
	mac.Write([]byte(sessionToken))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Service) CheckCSRF(session Session, supplied string) bool {
	return hmac.Equal([]byte(session.CSRFToken), []byte(supplied))
}

func (s *Service) Ping(ctx context.Context) error {
	return s.db.Ping(ctx)
}

func (s *Service) RequireSchema(ctx context.Context) error {
	var version int
	return s.db.QueryRow(ctx, "SELECT version FROM heemalscan.schema_migrations WHERE version=2 AND name='0002_auth.sql'").Scan(&version)
}

// Limit uses the same fixed window across processes and restarts.
func (s *Service) Limit(ctx context.Context, key string, maximum int) error {
	var attempts int
	err := s.db.QueryRow(ctx, `
		INSERT INTO heemalscan.auth_rate_limits AS limits (subject_hash, attempts, expires_at)
		VALUES ($1, 1, now() + interval '5 minutes')
		ON CONFLICT (subject_hash) DO UPDATE SET
			attempts = CASE WHEN limits.expires_at <= now() THEN 1 ELSE limits.attempts + 1 END,
			expires_at = CASE WHEN limits.expires_at <= now() THEN excluded.expires_at ELSE limits.expires_at END
		WHERE limits.expires_at <= now() OR limits.attempts < $2
		RETURNING attempts`, digest(key), maximum).Scan(&attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrLimited
	}
	return err
}

func (s *Service) Prune(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `
		DELETE FROM heemalscan.auth_rate_limits WHERE expires_at <= now();
		DELETE FROM heemalscan.login_challenges WHERE expires_at <= now();
		DELETE FROM heemalscan.sessions WHERE expires_at <= now();
		DELETE FROM heemalscan.account_setup_tokens WHERE expires_at <= now();
	`)
	return err
}

func cleanLogin(login string) (string, bool) {
	login = strings.ToLower(strings.TrimSpace(login))
	return login, loginPattern.MatchString(login)
}

func acceptablePassword(password string) bool {
	return utf8.ValidString(password) && utf8.RuneCountInString(password) >= 12 && len(password) <= 1024
}

func (s *Service) acquirePasswordSlot() bool {
	select {
	case s.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *Service) IssueBootstrap(ctx context.Context) (ExpiringToken, error) {
	result := ExpiringToken{Token: token(), ExpiresAt: time.Now().Add(setupLifetime).UTC()}
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := lockBootstrap(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM heemalscan.account_setup_tokens WHERE issued_by IS NULL`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO heemalscan.account_setup_tokens
			(token_hash, role_code, expires_at) VALUES ($1, 'admin', $2)`, digest(result.Token), result.ExpiresAt)
		return err
	})
	if err != nil {
		return ExpiringToken{}, err
	}
	return result, nil
}

func lockBootstrap(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", bootstrapLock); err != nil {
		return err
	}
	var existing bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM heemalscan.users)").Scan(&existing); err != nil {
		return err
	}
	if existing {
		return ErrConflict
	}
	return nil
}

func (s *Service) Invite(ctx context.Context, actor Principal, login string, role Role) (ExpiringToken, error) {
	if actor.Role != Admin {
		return ExpiringToken{}, ErrForbidden
	}
	login, valid := cleanLogin(login)
	if !valid || (role != Admin && role != Operator && role != Viewer) {
		return ExpiringToken{}, ErrInvalid
	}
	result := ExpiringToken{Token: token(), ExpiresAt: time.Now().Add(setupLifetime).UTC()}
	tag, err := s.db.Exec(ctx, `INSERT INTO heemalscan.account_setup_tokens
		(token_hash, login, role_code, issued_by, expires_at)
		SELECT $1,$2,$3,id,$5 FROM heemalscan.users
		WHERE id=$4 AND role_code='admin' AND disabled_at IS NULL
		AND NOT EXISTS (SELECT 1 FROM heemalscan.users WHERE lower(login)=$2)`,
		digest(result.Token), login, role, actor.UserID, result.ExpiresAt)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrConflict
	}
	if err != nil {
		return ExpiringToken{}, err
	}
	return result, nil
}

func (s *Service) StartSetup(ctx context.Context, setupToken string) (string, error) {
	if !validToken(setupToken) {
		return "", ErrUnauthorized
	}

	newCipher := s.seal(randomBytes(20), "setup:"+setupToken)
	var encrypted []byte
	err := s.db.QueryRow(ctx, `UPDATE heemalscan.account_setup_tokens
		SET mfa_ciphertext=COALESCE(mfa_ciphertext, $2)
		WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at > now()
		RETURNING mfa_ciphertext`, digest(setupToken), newCipher).Scan(&encrypted)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrUnauthorized
	}
	if err != nil {
		return "", err
	}
	seed, err := s.open(encrypted, "setup:"+setupToken)
	if err != nil {
		return "", err
	}
	return totpEncoding.EncodeToString(seed), nil
}

func (s *Service) FinishSetup(ctx context.Context, setupToken, login, password, code string) ([]string, error) {
	if !validToken(setupToken) {
		return nil, ErrUnauthorized
	}
	login, valid := cleanLogin(login)
	if !valid || !acceptablePassword(password) {
		return nil, ErrInvalid
	}

	var codes []string
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var inviteLogin, issuerID *string
		var role Role
		var encrypted []byte
		keyHash := digest(setupToken)

		// Take the same lock before touching bootstrap rows to avoid an issue/consume deadlock.
		var bootstrap bool
		if err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT issued_by IS NULL FROM heemalscan.account_setup_tokens WHERE token_hash=$1), false)`,
			keyHash).Scan(&bootstrap); err != nil {
			return err
		}
		if bootstrap {
			if err := lockBootstrap(ctx, tx); err != nil {
				return err
			}
		}
		err := tx.QueryRow(ctx, `SELECT login, role_code, issued_by::text, mfa_ciphertext
			FROM heemalscan.account_setup_tokens WHERE token_hash=$1
			AND consumed_at IS NULL AND expires_at > now() FOR UPDATE`, keyHash).
			Scan(&inviteLogin, &role, &issuerID, &encrypted)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnauthorized
		}
		if err != nil {
			return err
		}
		if inviteLogin != nil && *inviteLogin != login {
			return ErrUnauthorized
		}
		if issuerID != nil {
			var active bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM heemalscan.users WHERE id=$1 AND role_code='admin' AND disabled_at IS NULL)`, *issuerID).Scan(&active); err != nil {
				return err
			}
			if !active {
				return ErrUnauthorized
			}
		}
		seed, err := s.open(encrypted, "setup:"+setupToken)
		if err != nil {
			return err
		}
		counter, valid := verifyTOTP(seed, code, time.Now(), -1)
		if !valid {
			return ErrUnauthorized
		}
		if !s.acquirePasswordSlot() {
			return ErrLimited
		}
		defer func() { <-s.slots }()
		hash := passwordHash(password)

		tag, err := tx.Exec(ctx, `UPDATE heemalscan.account_setup_tokens
			SET consumed_at=clock_timestamp(), mfa_ciphertext=NULL
			WHERE token_hash=$1 AND expires_at > clock_timestamp()`, keyHash)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrUnauthorized
		}

		var userID string
		err = tx.QueryRow(ctx, `INSERT INTO heemalscan.users
			(login, password_hash, role_code, last_totp_counter) VALUES ($1,$2,$3,$4)
			RETURNING id::text`, login, hash, role, counter).Scan(&userID)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE heemalscan.users SET mfa_ciphertext=$2 WHERE id=$1`,
			userID, s.seal(seed, "user:"+userID)); err != nil {
			return err
		}
		for range 8 {
			recovery := totpEncoding.EncodeToString(randomBytes(16))
			if _, err = tx.Exec(ctx, `INSERT INTO heemalscan.recovery_codes (user_id,code_hash)
				VALUES ($1,$2)`, userID, digest(recovery)); err != nil {
				return err
			}
			codes = append(codes, recovery)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}

func (s *Service) Login(ctx context.Context, login, password string) (ExpiringToken, error) {
	login, valid := cleanLogin(login)
	if !valid || len(password) == 0 || len(password) > 1024 {
		return ExpiringToken{}, ErrUnauthorized
	}
	if err := s.Limit(ctx, "login:account:"+login, 12); err != nil {
		return ExpiringToken{}, err
	}
	var userID, hash string
	err := s.db.QueryRow(ctx, `SELECT id::text, password_hash FROM heemalscan.users
		WHERE lower(login)=$1 AND disabled_at IS NULL AND mfa_ciphertext IS NOT NULL`, login).Scan(&userID, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		hash = s.dummyHash
	} else if err != nil {
		return ExpiringToken{}, err
	}
	if !s.acquirePasswordSlot() {
		return ExpiringToken{}, ErrLimited
	}
	defer func() { <-s.slots }()
	if !passwordMatches(password, hash) || userID == "" {
		return ExpiringToken{}, ErrUnauthorized
	}

	result := ExpiringToken{Token: token(), ExpiresAt: time.Now().Add(5 * time.Minute).UTC()}
	_, err = s.db.Exec(ctx, `INSERT INTO heemalscan.login_challenges (token_hash,user_id,expires_at)
		VALUES ($1,$2,$3)`, digest(result.Token), userID, result.ExpiresAt)
	if err != nil {
		return ExpiringToken{}, err
	}
	return result, nil
}

func (s *Service) VerifyMFA(ctx context.Context, challenge, method, code string) (Session, error) {
	if !validToken(challenge) || (method != "totp" && method != "recovery_code") || len(code) > 128 {
		return Session{}, ErrUnauthorized
	}
	var session Session
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var principal Principal
		var cipher []byte
		var last int64
		key := digest(challenge)
		err := tx.QueryRow(ctx, `SELECT u.id::text, u.role_code, u.mfa_ciphertext, COALESCE(u.last_totp_counter,-1)
			FROM heemalscan.login_challenges c JOIN heemalscan.users u ON u.id=c.user_id
			WHERE c.token_hash=$1 AND c.expires_at > now() AND c.attempts < 6 AND u.disabled_at IS NULL
			FOR UPDATE OF c, u`, key).Scan(&principal.UserID, &principal.Role, &cipher, &last)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnauthorized
		}
		if err != nil {
			return err
		}
		ok, err := s.consumeMFA(ctx, tx, principal.UserID, cipher, last, method, code)
		if err != nil {
			return err
		}
		if !ok {
			_, err = tx.Exec(ctx, "UPDATE heemalscan.login_challenges SET attempts=attempts+1 WHERE token_hash=$1", key)
			return err
		}
		tag, err := tx.Exec(ctx, "DELETE FROM heemalscan.login_challenges WHERE token_hash=$1 AND expires_at > clock_timestamp()", key)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrUnauthorized
		}
		value := token()
		session = Session{Principal: principal, Token: value, CSRFToken: s.csrf(value), ExpiresAt: time.Now().Add(sessionLifetime).UTC()}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.sessions (token_hash,user_id,expires_at)
			VALUES ($1,$2,$3)`, digest(value), principal.UserID, session.ExpiresAt)
		return err
	})
	if err != nil {
		return Session{}, err
	}
	if session.Token == "" {
		return Session{}, ErrUnauthorized
	}
	return session, nil
}

func (s *Service) consumeMFA(ctx context.Context, tx pgx.Tx, userID string, encrypted []byte, last int64, method, code string) (bool, error) {
	if method == "recovery_code" {
		tag, err := tx.Exec(ctx, "DELETE FROM heemalscan.recovery_codes WHERE user_id=$1 AND code_hash=$2",
			userID, digest(strings.ToUpper(strings.TrimSpace(code))))
		return tag.RowsAffected() == 1, err
	}
	seed, err := s.open(encrypted, "user:"+userID)
	if err != nil {
		return false, err
	}
	counter, valid := verifyTOTP(seed, code, time.Now(), last)
	if !valid {
		return false, nil
	}
	_, err = tx.Exec(ctx, "UPDATE heemalscan.users SET last_totp_counter=$2 WHERE id=$1", userID, counter)
	return err == nil, err
}

func (s *Service) Session(ctx context.Context, value string) (Session, error) {
	if !validToken(value) {
		return Session{}, ErrUnauthorized
	}
	var session Session
	err := s.db.QueryRow(ctx, `SELECT u.id::text, u.role_code, s.expires_at
		FROM heemalscan.sessions s JOIN heemalscan.users u ON u.id=s.user_id
		WHERE s.token_hash=$1 AND s.expires_at > now() AND u.disabled_at IS NULL`, digest(value)).
		Scan(&session.UserID, &session.Role, &session.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, ErrUnauthorized
	}
	if err != nil {
		return Session{}, err
	}
	session.Token = value
	session.CSRFToken = s.csrf(value)
	return session, nil
}

func (s *Service) Revoke(ctx context.Context, value string) error {
	_, err := s.db.Exec(ctx, "DELETE FROM heemalscan.sessions WHERE token_hash=$1", digest(value))
	return err
}
