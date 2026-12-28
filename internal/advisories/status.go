package advisories

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
)

type Dataset struct {
	ID             string           `json:"id"`
	SHA256         string           `json:"sha256"`
	Origin         string           `json:"origin"`
	DataAt         time.Time        `json:"data_at"`
	ImportedAt     time.Time        `json:"imported_at"`
	RecordCount    int              `json:"record_count"`
	UpdateManifest *json.RawMessage `json:"signed_update_manifest,omitempty"`
}

type SourceStatus struct {
	Name        string     `json:"name"`
	Ecosystem   string     `json:"ecosystem"`
	ActiveID    string     `json:"active_dataset_id,omitempty"`
	LastAttempt *time.Time `json:"last_attempt_at,omitempty"`
	LastSuccess *time.Time `json:"last_success_at,omitempty"`
	NextCheck   *time.Time `json:"next_check_at,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	Paused      bool       `json:"paused"`
	Stale       bool       `json:"stale"`
	Datasets    []Dataset  `json:"datasets"`
}

type Status struct {
	Online        bool           `json:"online"`
	OfflineImport bool           `json:"offline_import"`
	Sources       []SourceStatus `json:"sources"`
}

func (s *Service) Status(ctx context.Context) (Status, error) {
	out := Status{Online: s.online, OfflineImport: len(s.key) != 0, Sources: []SourceStatus{}}
	settings, err := s.policy(ctx)
	if err != nil {
		return out, err
	}
	rows, err := s.db.Query(ctx, `SELECT s.name,COALESCE(s.active_dataset_id::text,''),s.last_attempt_at,s.last_success_at,
		s.next_check_at,COALESCE(s.last_error,''),s.paused,
		COALESCE(s.last_success_at<statement_timestamp()-make_interval(secs=>$1),true) OR
			COALESCE((d.origin='offline' OR s.paused OR NOT $3) AND d.data_at<statement_timestamp()-make_interval(secs=>$1),false),
		(SELECT COALESCE(jsonb_agg(jsonb_build_object('id',x.id,'sha256',encode(x.sha256,'hex'),'origin',x.origin,
			'data_at',x.data_at,'imported_at',x.imported_at,'record_count',x.record_count,
			'signed_update_manifest',to_jsonb(x)->'signed_update_manifest') ORDER BY x.imported_at DESC,x.id DESC),'[]'::jsonb)
			FROM heemalscan.advisory_datasets x WHERE x.source_id=s.id)
		FROM heemalscan.advisory_sources s LEFT JOIN heemalscan.advisory_datasets d
			ON d.id=s.active_dataset_id AND d.source_id=s.id
		WHERE s.name=ANY($2) ORDER BY s.name`, settings.StaleAfter.Seconds(), SourceNames(true), s.online)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var item SourceStatus
		if err := rows.Scan(&item.Name, &item.ActiveID, &item.LastAttempt, &item.LastSuccess, &item.NextCheck, &item.LastError,
			&item.Paused, &item.Stale, &item.Datasets); err != nil {
			return out, err
		}
		feed, _ := Lookup(item.Name)
		item.Ecosystem = feed.Ecosystem
		out.Sources = append(out.Sources, item)
	}
	return out, rows.Err()
}

type RollbackInput struct {
	DatasetID        string `json:"dataset_id"`
	ExpectedActiveID string `json:"expected_active_id"`
}

func (s *Service) Rollback(ctx context.Context, actor auth.Principal, source, correlation string, in RollbackInput) error {
	if _, ok := Lookup(source); !ok || !agentlink.IDPattern.MatchString(in.DatasetID) ||
		!agentlink.IDPattern.MatchString(in.ExpectedActiveID) || in.DatasetID == in.ExpectedActiveID {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := requireAdmin(ctx, tx, actor); err != nil {
			return err
		}
		var id string
		err := tx.QueryRow(ctx, `UPDATE heemalscan.advisory_sources s SET active_dataset_id=$2,paused=true,checkpoint=NULL,
			lease_id=NULL,lease_until=NULL,next_check_at=NULL
			WHERE s.name=$1 AND s.active_dataset_id=$3 AND (s.lease_until IS NULL OR s.lease_until<=clock_timestamp())
				AND EXISTS (SELECT 1 FROM heemalscan.advisory_datasets d WHERE d.id=$2 AND d.source_id=s.id)
			RETURNING s.id::text`, source, in.DatasetID, in.ExpectedActiveID).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		return audit(ctx, tx, actor.UserID, "advisory.rolled_back", id, correlation, in.DatasetID)
	})
}

func (s *Service) Resume(ctx context.Context, actor auth.Principal, source, correlation string) error {
	if _, ok := Lookup(source); !ok {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := requireAdmin(ctx, tx, actor); err != nil {
			return err
		}
		var id string
		err := tx.QueryRow(ctx, `UPDATE heemalscan.advisory_sources SET paused=false,next_check_at=NULL
			WHERE name=$1 AND paused RETURNING id::text`, source).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return audit(ctx, tx, actor.UserID, "advisory.resumed", id, correlation, "")
	})
}
