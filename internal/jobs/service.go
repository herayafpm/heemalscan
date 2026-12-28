// Package jobs implements the central durable queue for authorized agent scan tasks.
package jobs

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalid  = errors.New("invalid job request")
	ErrNotFound = errors.New("job resource not found")
	ErrConflict = errors.New("job state conflict")
	ErrStale    = errors.New("job lease is stale")
)

var keyPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{16,128}$`)

type Service struct {
	db              *pgxpool.Pool
	retryPolicy     RetryPolicyFunc
	scanConcurrency ScanConcurrencyFunc
}

func New(db *pgxpool.Pool, options ...Option) *Service {
	service := &Service{db: db}
	for _, option := range options {
		option(service)
	}
	return service
}

func (s *Service) Ping(ctx context.Context) error {
	var ready bool
	return s.db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM heemalscan.jobs)").Scan(&ready)
}

func (s *Service) RequireSchema(ctx context.Context) error {
	var version int
	return s.db.QueryRow(ctx, `SELECT version FROM heemalscan.schema_migrations
		WHERE version=5 AND name='0005_job_queue.sql'`).Scan(&version)
}

const access = ` EXISTS (SELECT 1 FROM heemalscan.users u WHERE u.id=$1 AND u.disabled_at IS NULL
	AND (u.role_code='admin' OR
		((u.role_code='operator' OR ($2='read' AND u.role_code='viewer')) AND
		EXISTS (SELECT 1 FROM heemalscan.target_grants g WHERE g.user_id=u.id AND g.target_id=t.id AND g.capability=$2))))`

const jobColumns = `j.id::text,j.target_id::text,j.status,j.profile,j.trigger,COALESCE(j.error_code,''),j.cancel_requested_at IS NOT NULL,j.created_at`
const currentFileCount = `COALESCE((SELECT a.files_processed FROM heemalscan.job_attempts a
	WHERE a.job_id=j.id ORDER BY a.attempt DESC LIMIT 1),0)`

type scanner interface{ Scan(...any) error }

func readJob(row scanner) (agentlink.Job, error) {
	var j agentlink.Job
	err := row.Scan(&j.ID, &j.TargetID, &j.Status, &j.Profile, &j.Origin, &j.ErrorCode, &j.CancelRequested, &j.CreatedAt, &j.FilesProcessed)
	if errors.Is(err, pgx.ErrNoRows) {
		return agentlink.Job{}, ErrNotFound
	}
	return j, err
}

func (s *Service) List(ctx context.Context, actor auth.Principal, cursor string, limit int) (agentlink.JobPage, error) {
	if limit < 1 || limit > 100 || len(cursor) > 140 {
		return agentlink.JobPage{}, ErrInvalid
	}
	var before, beforeID any
	if cursor != "" {
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
		if err != nil {
			return agentlink.JobPage{}, ErrInvalid
		}
		stamp, id, ok := strings.Cut(string(decoded), "|")
		when, err := time.Parse(time.RFC3339Nano, stamp)
		if !ok || err != nil || !agentlink.IDPattern.MatchString(id) {
			return agentlink.JobPage{}, ErrInvalid
		}
		before, beforeID = when, id
	}
	rows, err := s.db.Query(ctx, `SELECT `+jobColumns+`,j.files_processed FROM (
		SELECT q.id,q.target_id,q.status,q.profile,q.trigger,q.error_code,q.cancel_requested_at,q.created_at,
		COALESCE((SELECT a.files_processed FROM heemalscan.job_attempts a
			WHERE a.job_id=q.id ORDER BY a.attempt DESC LIMIT 1),0) AS files_processed FROM heemalscan.jobs q
		UNION ALL
		SELECT id,target_id,status,profile,'offline_schedule',error_code,NULL,scheduled_at,files_processed FROM heemalscan.agent_scheduled_results
	) j JOIN heemalscan.targets t ON t.id=j.target_id
		WHERE `+access+` AND ($3::timestamptz IS NULL OR (j.created_at,j.id)<($3,$4::uuid))
		ORDER BY j.created_at DESC,j.id DESC LIMIT $5`, actor.UserID, "read", before, beforeID, limit+1)
	if err != nil {
		return agentlink.JobPage{}, err
	}
	defer rows.Close()
	page := agentlink.JobPage{Items: make([]agentlink.Job, 0, limit)}
	for rows.Next() {
		item, err := readJob(rows)
		if err != nil {
			return agentlink.JobPage{}, err
		}
		if len(page.Items) == limit {
			last := page.Items[len(page.Items)-1]
			page.NextCursor = base64.RawURLEncoding.EncodeToString([]byte(last.CreatedAt.UTC().Format(time.RFC3339Nano) + "|" + last.ID))
			break
		}
		page.Items = append(page.Items, item)
	}
	return page, rows.Err()
}

func (s *Service) Create(ctx context.Context, actor auth.Principal, target, profile, key string) (agentlink.Job, error) {
	if !agentlink.IDPattern.MatchString(target) || !agentlink.ValidProfile(profile) || !keyPattern.MatchString(key) {
		return agentlink.Job{}, ErrInvalid
	}
	var agentID string
	err := s.db.QueryRow(ctx, `SELECT t.agent_id::text FROM heemalscan.targets t JOIN heemalscan.agents a ON a.id=t.agent_id
		WHERE t.id=$3 AND a.revoked_at IS NULL AND `+access, actor.UserID, "scan", target).Scan(&agentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return agentlink.Job{}, ErrNotFound
	}
	if err != nil {
		return agentlink.Job{}, err
	}
	retry := s.policy(ctx, agentID)
	var result agentlink.Job
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var state string
		err := tx.QueryRow(ctx, `SELECT t.status FROM heemalscan.targets t JOIN heemalscan.agents a ON a.id=t.agent_id
			WHERE t.id=$3 AND a.revoked_at IS NULL AND `+access+` FOR SHARE OF t`, actor.UserID, "scan", target).Scan(&state)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}

		result, err = mutate(ctx, tx, actor.UserID, "scan.create", key, target+"|"+profile, func() (agentlink.Job, error) {
			if state != "active" {
				return agentlink.Job{}, ErrConflict
			}
			return readJob(tx.QueryRow(ctx, `INSERT INTO heemalscan.jobs AS j(target_id,trigger,profile,requested_by,max_attempts)
				VALUES($1,'manual',$2,$3,$4) RETURNING `+jobColumns+`,0::bigint`, target, profile, actor.UserID, retry.MaxAttempts))
		})
		return err
	})
	if err != nil {
		return agentlink.Job{}, err
	}
	return result, nil
}

func (s *Service) Cancel(ctx context.Context, actor auth.Principal, jobID, key string) (agentlink.Job, error) {
	if !agentlink.IDPattern.MatchString(jobID) || !keyPattern.MatchString(key) {
		return agentlink.Job{}, ErrInvalid
	}
	var result agentlink.Job
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		current, err := readJob(tx.QueryRow(ctx, `SELECT `+jobColumns+`,`+currentFileCount+` FROM heemalscan.jobs j JOIN heemalscan.targets t ON t.id=j.target_id
			WHERE j.id=$3 AND `+access+` FOR UPDATE OF j`, actor.UserID, "scan", jobID))
		if err != nil {
			return err
		}
		result, err = mutate(ctx, tx, actor.UserID, "scan.cancel", key, jobID, func() (agentlink.Job, error) {
			if agentlink.Terminal(current.Status) {
				return current, nil
			}
			return readJob(tx.QueryRow(ctx, `UPDATE heemalscan.jobs j SET cancel_requested_at=COALESCE(cancel_requested_at,clock_timestamp())
				WHERE id=$1 RETURNING `+jobColumns+`,`+currentFileCount, jobID))
		})
		return err
	})
	if err != nil {
		return agentlink.Job{}, err
	}
	return result, nil
}

func mutate(ctx context.Context, tx pgx.Tx, actor, operation, key, input string, apply func() (agentlink.Job, error)) (agentlink.Job, error) {
	requestHash := sha256.Sum256([]byte(input))
	keyHash := sha256.Sum256([]byte(key))
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 7884003))`, actor+"|"+operation+"|"+key); err != nil {
		return agentlink.Job{}, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM heemalscan.idempotency_records WHERE actor_scope=$1 AND operation=$2
		AND key_hash=$3 AND expires_at<=clock_timestamp()`, actor, operation, keyHash[:]); err != nil {
		return agentlink.Job{}, err
	}
	var storedHash []byte
	var old agentlink.Job
	err := tx.QueryRow(ctx, `SELECT request_hash,response_body FROM heemalscan.idempotency_records
		WHERE actor_scope=$1 AND operation=$2 AND key_hash=$3`, actor, operation, keyHash[:]).Scan(&storedHash, &old)
	if err == nil {
		if !equalHash(storedHash, requestHash) {
			return agentlink.Job{}, ErrConflict
		}
		return old, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return agentlink.Job{}, err
	}
	job, err := apply()
	if err != nil {
		return agentlink.Job{}, err
	}
	body, err := json.Marshal(job)
	if err != nil {
		return agentlink.Job{}, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO heemalscan.idempotency_records(actor_scope,operation,key_hash,request_hash,response_status,response_body,expires_at)
		VALUES ($1,$2,$3,$4,202,$5,clock_timestamp()+interval '24 hours')`, actor, operation, keyHash[:], requestHash[:], body)
	return job, err
}

func equalHash(stored []byte, hash [32]byte) bool {
	return len(stored) == len(hash) && [32]byte(stored) == hash
}
