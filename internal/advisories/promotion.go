package advisories

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
)

type promotion struct {
	archive      *stagedArchive
	source       Source
	dataAt       time.Time
	checkpoint   string
	nextCheck    time.Time
	manifest     *Manifest
	manifestHash []byte
	actor        auth.Principal
	correlation  string
	signedUpdate json.RawMessage
	entitlement  func(context.Context, pgx.Tx) error
}

func (s *Service) promote(ctx context.Context, job lease, in promotion) error {
	origin := "online"
	if in.manifest != nil {
		origin = "offline"
	}
	digest, err := hex.DecodeString(in.archive.digest)
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if in.manifest != nil {
			if err := requireAdmin(ctx, tx, in.actor); err != nil {
				return err
			}
		}
		var serial int64
		var oldHash []byte
		err := tx.QueryRow(ctx, `SELECT COALESCE(offline_serial,0),offline_manifest_hash FROM heemalscan.advisory_sources
			WHERE id=$1 AND lease_id=$2 AND lease_until>clock_timestamp() FOR UPDATE`, job.id, job.token).Scan(&serial, &oldHash)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		if in.manifest != nil && in.manifest.Serial <= serial {
			if in.manifest.Serial != serial || !bytes.Equal(in.manifestHash, oldHash) {
				return ErrConflict
			}
			// An exact replay must not re-activate a dataset after an operator rollback.
			_, err := tx.Exec(ctx, `UPDATE heemalscan.advisory_sources SET lease_id=NULL,lease_until=NULL WHERE id=$1`, job.id)
			return err
		}
		var dataset string
		var created bool
		err = tx.QueryRow(ctx, `SELECT id::text FROM heemalscan.advisory_datasets WHERE source_id=$1 AND sha256=$2`, job.id, digest).Scan(&dataset)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			a, err := readDataset(ctx, in.archive, in.source)
			if err != nil {
				return err
			}
			if err := stageRevisions(ctx, tx, a); err != nil {
				return err
			}
			dataset, err = storeDataset(ctx, tx, job.id, digest, origin, in.dataAt, a.count)
			if err != nil {
				return err
			}
			created = true
		case err != nil:
			return err
		}
		if in.entitlement != nil {
			if err = in.entitlement(ctx, tx); err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `UPDATE heemalscan.advisory_datasets SET signed_update_manifest=$2 WHERE id=$1`, dataset, in.signedUpdate); err != nil {
				return err
			}
		}
		var serialArg *int64
		if in.manifest != nil {
			serialArg = &in.manifest.Serial
		}
		var next *time.Time
		if !in.nextCheck.IsZero() {
			next = &in.nextCheck
		}
		if _, err := tx.Exec(ctx, `UPDATE heemalscan.advisory_sources SET active_dataset_id=$2,checkpoint=NULLIF($3,''),
			last_success_at=clock_timestamp(),last_error=NULL,failure_count=0,next_check_at=$4,lease_id=NULL,lease_until=NULL,
			offline_serial=COALESCE($5,offline_serial),offline_manifest_hash=COALESCE($6,offline_manifest_hash)
			WHERE id=$1`, job.id, dataset, in.checkpoint, next, serialArg, in.manifestHash); err != nil {
			return err
		}
		if created || in.manifest != nil {
			action := "advisory.promoted"
			if in.manifest != nil {
				action = "advisory.imported"
			}
			if err := audit(ctx, tx, in.actor.UserID, action, job.id, in.correlation, dataset); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `DELETE FROM heemalscan.advisory_datasets WHERE source_id=$1 AND id<>$2 AND id NOT IN
			(SELECT id FROM heemalscan.advisory_datasets WHERE source_id=$1 ORDER BY imported_at DESC,id DESC LIMIT 5)`, job.id, dataset)
		return err
	})
}

func stageRevisions(ctx context.Context, tx pgx.Tx, a datasetInput) error {
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE staged_advisory(external_id text PRIMARY KEY, source_revision text, digest bytea,
		aliases text[], affected jsonb, withdrawn_at timestamptz, modified_at timestamptz, published_at timestamptz,
		summary text, severity jsonb) ON COMMIT DROP`); err != nil {
		return err
	}
	var validationErr error
	_, err := tx.CopyFrom(ctx, pgx.Identifier{"staged_advisory"},
		[]string{"external_id", "source_revision", "digest", "aliases", "affected", "withdrawn_at", "modified_at", "published_at", "summary", "severity"},
		pgx.CopyFromSlice(a.count, func(i int) ([]any, error) {
			r, err := a.read(i)
			if err != nil {
				validationErr = err
				return nil, err
			}
			payload, err := json.Marshal(r)
			if err != nil {
				validationErr = ErrInvalid
				return nil, ErrInvalid
			}
			hash := sha256.Sum256(payload)
			return []any{r.ID, hex.EncodeToString(hash[:]), hash[:], r.Aliases, r.Affected, r.Withdrawn, r.Modified, r.Published, r.Summary, r.Severity}, nil
		}))
	if validationErr != nil {
		return validationErr
	}
	return err
}

func storeDataset(ctx context.Context, tx pgx.Tx, source string, digest []byte, origin string, dataAt time.Time, count int) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `INSERT INTO heemalscan.advisory_datasets(source_id,sha256,origin,data_at,record_count)
		VALUES($1,$2,$3,$4,$5) RETURNING id::text`, source, digest, origin, dataAt, count).Scan(&id)
	if err != nil {
		return "", err
	}
	_, err = tx.Exec(ctx, `INSERT INTO heemalscan.advisory_revisions
		(source_id,external_id,source_revision,digest,aliases,affected,withdrawn_at,modified_at,published_at,summary,severity)
		SELECT $1,external_id,source_revision,digest,aliases,affected,withdrawn_at,modified_at,published_at,summary,severity
		FROM staged_advisory ON CONFLICT(source_id,external_id,source_revision) DO NOTHING`, source)
	if err != nil {
		return "", err
	}
	_, err = tx.Exec(ctx, `INSERT INTO heemalscan.advisory_dataset_revisions(dataset_id,source_id,revision_id)
		SELECT $2,$1,r.id FROM staged_advisory st JOIN heemalscan.advisory_revisions r
			ON r.source_id=$1 AND r.external_id=st.external_id AND r.source_revision=st.source_revision`, source, id)
	return id, err
}
