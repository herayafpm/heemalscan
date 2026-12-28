package advisories

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"net/http"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const attemptTimeout = 4 * time.Minute

type Settings struct {
	Interval   time.Duration
	StaleAfter time.Duration
}

type Service struct {
	db        *pgxpool.Pool
	policy    func(context.Context) (Settings, error)
	client    *http.Client
	key       ed25519.PublicKey
	online    bool
	importing chan struct{}
}

func New(db *pgxpool.Pool, policy func(context.Context) (Settings, error), online bool, key ed25519.PublicKey) *Service {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DisableCompression = true
	transport.ResponseHeaderTimeout = 20 * time.Second
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	client := &http.Client{Transport: transport, Timeout: 2 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return &Service{db: db, policy: policy, client: client, key: key, online: online, importing: make(chan struct{}, 1)}
}

func (s *Service) RequireSchema(ctx context.Context) error {
	var version int
	return s.db.QueryRow(ctx, `SELECT version FROM heemalscan.schema_migrations
		WHERE version=17 AND name='0017_ubuntu_image_advisories.sql'`).Scan(&version)
}

type lease struct {
	id         string
	token      string
	checkpoint string
	failures   int
}

func (s *Service) claim(ctx context.Context, name string, online bool) (*lease, error) {
	var job lease
	// A crashed process loses the lease before a new attempt. Promotion uses its exact token.
	err := s.db.QueryRow(ctx, `UPDATE heemalscan.advisory_sources SET lease_id=$2,lease_until=clock_timestamp()+interval '6 minutes',
		last_attempt_at=clock_timestamp()
		WHERE name=$1 AND (lease_until IS NULL OR lease_until<=clock_timestamp()) AND
		(NOT $3 OR (NOT paused AND (next_check_at IS NULL OR next_check_at<=clock_timestamp())))
		RETURNING id::text,lease_id::text,COALESCE(checkpoint,''),failure_count`, name, agentlink.NewID(), online).
		Scan(&job.id, &job.token, &job.checkpoint, &job.failures)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &job, err
}

func requireAdmin(ctx context.Context, tx pgx.Tx, actor auth.Principal) error {
	if actor.Role != auth.Admin {
		return ErrForbidden
	}
	var valid bool
	err := tx.QueryRow(ctx, `SELECT true FROM heemalscan.users WHERE id=$1 AND role_code='admin' AND disabled_at IS NULL FOR SHARE`, actor.UserID).
		Scan(&valid)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrForbidden
	}
	return err
}

func audit(ctx context.Context, tx pgx.Tx, actor, action, object, correlation, dataset string) error {
	_, err := tx.Exec(ctx, `INSERT INTO heemalscan.audit_events(correlation_id,actor_id,action,object_type,object_id,outcome,redacted_details)
		VALUES($1,NULLIF($2,'')::uuid,$3,'advisory_source',$4,'success',jsonb_strip_nulls(jsonb_build_object('dataset_id',NULLIF($5,''))))`,
		correlation, actor, action, object, dataset)
	return err
}
