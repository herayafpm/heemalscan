package agentclient

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	_ "modernc.org/sqlite"
)

const spoolFile = "queue.sqlite"
const SpoolSchema = 10
const defaultSpoolQuotaMiB = 512
const minSpoolQuotaMiB = 16
const maxSpoolQuotaMiB = 65536

type Spool struct {
	db         *sql.DB
	root       *os.Root
	pageSize   int64
	signatures signatureCache
}

func (s *Store) OpenSpool(ctx context.Context, agentID string) (*Spool, error) {
	return s.OpenSpoolWithQuota(ctx, agentID, defaultSpoolQuotaMiB)
}

func (s *Store) OpenSpoolWithQuota(ctx context.Context, agentID string, quotaMiB int) (*Spool, error) {
	if !agentlink.IDPattern.MatchString(agentID) {
		return nil, errors.New("identitas antrean tidak valid")
	}
	if quotaMiB == 0 {
		quotaMiB = defaultSpoolQuotaMiB
	}
	if quotaMiB < minSpoolQuotaMiB || quotaMiB > maxSpoolQuotaMiB {
		return nil, errors.New("kuota antrean SQLite di luar batas")
	}
	if info, err := s.root.Lstat(spoolFile); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("file antrean harus privat")
		}
	} else if errors.Is(err, os.ErrNotExist) {
		file, err := s.root.OpenFile(spoolFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return nil, err
		}
		if err := file.Close(); err != nil {
			return nil, err
		}
	} else {
		return nil, err
	}
	path, err := filepath.Abs(filepath.Join(s.root.Name(), spoolFile))
	if err != nil {
		return nil, err
	}
	location := url.URL{Scheme: "file", Path: path}
	options := url.Values{"_pragma": {"journal_mode(DELETE)", "synchronous(FULL)", "busy_timeout(5000)"}}
	location.RawQuery = options.Encode()
	db, err := sql.Open("sqlite", location.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	var pageSize int64
	if err := db.QueryRowContext(ctx, "PRAGMA page_size").Scan(&pageSize); err != nil || pageSize <= 0 {
		db.Close()
		return nil, errors.New("SQLite tidak dapat membuka antrean")
	}
	var capPages int64
	pages := int64(quotaMiB) * 1024 * 1024 / pageSize
	if err := db.QueryRowContext(ctx, fmt.Sprintf("PRAGMA max_page_count=%d", pages)).Scan(&capPages); err != nil || capPages <= 0 {
		db.Close()
		return nil, errors.New("antrean SQLite melebihi kuota")
	}
	spool := &Spool{db: db, root: s.root, pageSize: pageSize}
	if err := spool.init(ctx, agentID); err != nil {
		db.Close()
		return nil, err
	}
	return spool, nil
}

// SetQuotaMiB applies a new SQLite page cap. Existing data above a lowered cap
// stays intact and only future growth is limited until space is released.
func (s *Spool) SetQuotaMiB(ctx context.Context, quotaMiB int) error {
	if quotaMiB < minSpoolQuotaMiB || quotaMiB > maxSpoolQuotaMiB || s.pageSize <= 0 {
		return errors.New("kuota antrean SQLite di luar batas")
	}
	var capPages int64
	pages := int64(quotaMiB) * 1024 * 1024 / s.pageSize
	if err := s.db.QueryRowContext(ctx, fmt.Sprintf("PRAGMA max_page_count=%d", pages)).Scan(&capPages); err != nil || capPages <= 0 {
		return errors.New("kuota antrean SQLite tidak dapat diterapkan")
	}
	return nil
}

func (s *Spool) init(ctx context.Context, agentID string) error {
	return s.transact(ctx, func(tx *sql.Tx) error {
		var version int
		if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
			return err
		}
		if version == 0 {
			if _, err := tx.ExecContext(ctx, `
				CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK (id=1), agent_id TEXT NOT NULL);
				CREATE TABLE lease (id INTEGER PRIMARY KEY CHECK (id=1), payload BLOB NOT NULL, event_id TEXT);
				CREATE TABLE outbox (seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE, payload BLOB NOT NULL);
				CREATE TABLE schedules (id TEXT PRIMARY KEY, target_id TEXT NOT NULL, profile TEXT NOT NULL,
					period_seconds INTEGER NOT NULL, next_at INTEGER NOT NULL, UNIQUE(target_id,profile));
				PRAGMA user_version=1;
			`); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO meta(id,agent_id) VALUES (1,?)", agentID); err != nil {
				return err
			}
			version = 1
		}
		var stored string
		if version < 1 || version > SpoolSchema {
			return errors.New("versi antrean SQLite tidak didukung")
		}
		if err := tx.QueryRowContext(ctx, "SELECT agent_id FROM meta WHERE id=1").Scan(&stored); err != nil {
			return err
		}
		if stored != agentID {
			return errors.New("antrean SQLite milik identitas agent lain")
		}
		if version == 1 {
			if _, err := tx.ExecContext(ctx, `CREATE TABLE approved_targets (target_id TEXT PRIMARY KEY,payload BLOB NOT NULL);
				PRAGMA user_version=2;`); err != nil {
				return err
			}
			version = 2
		}
		if version == 2 {
			if _, err := tx.ExecContext(ctx, `
				CREATE TABLE file_observations (
					id INTEGER PRIMARY KEY, target_id TEXT NOT NULL, path TEXT NOT NULL,
					stamp BLOB NOT NULL, policy TEXT NOT NULL, observed_at TIMESTAMP NOT NULL,
					payload BLOB NOT NULL, UNIQUE(target_id,path)
				);
				PRAGMA user_version=3;`); err != nil {
				return err
			}
			version = 3
		}
		if version == 3 {
			if _, err := tx.ExecContext(ctx, `CREATE TABLE quarantine_actions (
				id TEXT PRIMARY KEY,target_id TEXT NOT NULL,path TEXT NOT NULL,sha256 TEXT NOT NULL,
				status TEXT NOT NULL,reason TEXT NOT NULL,updated_at INTEGER NOT NULL);
				CREATE INDEX quarantine_target_order ON quarantine_actions(target_id,updated_at DESC,id);
				PRAGMA user_version=4;`); err != nil {
				return err
			}
			version = 4
		}
		if version == 4 {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE quarantine_actions ADD COLUMN registered INTEGER NOT NULL DEFAULT 0;
				ALTER TABLE quarantine_actions ADD COLUMN last_report_attempt INTEGER NOT NULL DEFAULT 0;
				PRAGMA user_version=5;`); err != nil {
				return err
			}
			version = 5
		}
		if version == 5 {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE file_observations ADD COLUMN reported INTEGER NOT NULL DEFAULT 0;
				ALTER TABLE file_observations ADD COLUMN report_priority INTEGER NOT NULL DEFAULT 1;
				CREATE INDEX file_observations_pending ON file_observations(target_id,id) WHERE reported=0;
				PRAGMA user_version=6;`); err != nil {
				return err
			}
			version = 6
		}
		if version == 6 {
			_, err := tx.ExecContext(ctx, `CREATE TABLE inventory_reports (
				target_id TEXT PRIMARY KEY, id TEXT NOT NULL, observed_at TIMESTAMP NOT NULL, payload BLOB NOT NULL
			);
			CREATE INDEX inventory_reports_order ON inventory_reports(observed_at,target_id);
			PRAGMA user_version=7;`)
			if err != nil {
				return err
			}
			version = 7
		}
		if version == 7 {
			_, err := tx.ExecContext(ctx, `CREATE TABLE installed_rules (
				serial INTEGER PRIMARY KEY, envelope BLOB NOT NULL,
				active INTEGER NOT NULL CHECK(active IN (0,1)) DEFAULT 0
			);
			CREATE UNIQUE INDEX installed_rules_active ON installed_rules(active) WHERE active=1;
			PRAGMA user_version=8;`)
			if err != nil {
				return err
			}
			version = 8
		}
		if version == 8 {
			_, err := tx.ExecContext(ctx, `CREATE TABLE leases (
				id INTEGER PRIMARY KEY AUTOINCREMENT, payload BLOB NOT NULL, event_id TEXT
			);
			INSERT INTO leases(payload,event_id) SELECT payload,event_id FROM lease;
			DROP TABLE lease;
			PRAGMA user_version=9;`)
			if err != nil {
				return err
			}
			version = 9
		}
		if version == 9 {
			_, err := tx.ExecContext(ctx, `CREATE TABLE git_blob_cache (
				cache_key TEXT PRIMARY KEY,
				sha256 TEXT NOT NULL CHECK(length(sha256)=64),
				findings BLOB NOT NULL,
				updated_at INTEGER NOT NULL
			);
			CREATE INDEX git_blob_cache_used ON git_blob_cache(updated_at DESC);
			PRAGMA user_version=10;`)
			return err
		}
		return nil
	})
}

func (s *Spool) Close() error { return s.db.Close() }

func (s *Spool) transact(ctx context.Context, work func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := work(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Spool) SaveLease(ctx context.Context, lease agentlink.Lease) error {
	if !agentlink.IDPattern.MatchString(lease.JobID) || !agentlink.IDPattern.MatchString(lease.TargetID) ||
		lease.Attempt <= 0 || len(lease.Token) != 43 || lease.ExpiresAt.IsZero() || lease.Deadline.Before(lease.ExpiresAt) ||
		!agentlink.ValidProfile(lease.Profile) {
		return errors.New("lease dari pusat tidak valid")
	}
	data, err := json.Marshal(lease)
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "INSERT INTO leases(payload) VALUES(?)", data); err != nil {
		return err
	}
	return nil
}

// Leases returns all uncompleted local leases in acquisition order.
func (s *Spool) Leases(ctx context.Context) ([]agentlink.Lease, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT payload FROM leases WHERE event_id IS NULL ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var leases []agentlink.Lease
	for rows.Next() {
		var data []byte
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		var lease agentlink.Lease
		if err := json.Unmarshal(data, &lease); err != nil {
			return nil, err
		}
		leases = append(leases, lease)
	}
	return leases, rows.Err()
}

func (s *Spool) Lease(ctx context.Context) (*agentlink.Lease, error) {
	leases, err := s.Leases(ctx)
	if err != nil || len(leases) == 0 {
		return nil, err
	}
	return &leases[0], nil
}

// CompleteLease commits the unacknowledged event and the local job transition together.
func (s *Spool) CompleteLease(ctx context.Context, lease agentlink.Lease, status, code string, now time.Time) error {
	return s.completeLease(ctx, lease, ScanOutcome{Status: status, Code: code}, now)
}

func (s *Spool) completeLease(ctx context.Context, lease agentlink.Lease, result ScanOutcome, now time.Time) error {
	event := agentlink.Event{
		ID: agentlink.NewID(), Kind: "job_result", OccurredAt: now.UTC(), TargetID: lease.TargetID,
		Payload: agentlink.Outcome{JobID: lease.JobID, Attempt: lease.Attempt, Token: lease.Token,
			Status: result.Status, ErrorCode: result.Code, FilesProcessed: result.Files},
	}
	return s.transact(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT id,payload FROM leases WHERE event_id IS NULL")
		if err != nil {
			return err
		}
		var matched int64
		for rows.Next() {
			var id int64
			var current []byte
			if err := rows.Scan(&id, &current); err != nil {
				rows.Close()
				return err
			}
			var recorded agentlink.Lease
			if err := json.Unmarshal(current, &recorded); err != nil {
				rows.Close()
				return err
			}
			if recorded.JobID == lease.JobID && recorded.Attempt == lease.Attempt && recorded.Token == lease.Token {
				matched = id
				break
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if matched == 0 {
			return errors.New("lease lokal berubah")
		}
		if err := push(ctx, tx, event); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE leases SET event_id=? WHERE id=?", event.ID, matched)
		return err
	})
}

func push(ctx context.Context, tx *sql.Tx, event agentlink.Event) error {
	// Sequence is assigned by SQLite in the same transaction and restored by Batch.
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO outbox(event_id,payload) VALUES(?,?)", event.ID, data)
	return err
}

func (s *Spool) Batch(ctx context.Context) (agentlink.EventBatch, error) {
	batch := agentlink.EventBatch{SchemaVersion: 1}
	rows, err := s.db.QueryContext(ctx, "SELECT seq,payload FROM outbox ORDER BY seq LIMIT 100")
	if err != nil {
		return batch, err
	}
	defer rows.Close()
	for rows.Next() {
		var seq int64
		var data []byte
		if err := rows.Scan(&seq, &data); err != nil {
			return batch, err
		}
		var event agentlink.Event
		if err := json.Unmarshal(data, &event); err != nil {
			return batch, err
		}
		event.Sequence = seq
		batch.Events = append(batch.Events, event)
	}
	return batch, rows.Err()
}

func (s *Spool) Ack(ctx context.Context, batch agentlink.EventBatch, ack agentlink.EventAck) error {
	inFlight := make(map[string]int64, len(batch.Events))
	for _, event := range batch.Events {
		inFlight[event.ID] = event.Sequence
	}
	seen := make(map[string]bool, len(ack.EventIDs))
	for _, id := range ack.EventIDs {
		if _, ok := inFlight[id]; !ok || seen[id] {
			return errors.New("acknowledgement pusat tidak cocok dengan batch")
		}
		seen[id] = true
	}
	if len(ack.EventIDs) == 0 {
		return errors.New("pusat tidak mengonfirmasi hasil")
	}
	stale := make(map[string]bool, len(ack.StaleEventIDs))
	for _, id := range ack.StaleEventIDs {
		if !seen[id] || stale[id] {
			return errors.New("status stale tidak cocok dengan acknowledgement")
		}
		stale[id] = true
	}
	return s.transact(ctx, func(tx *sql.Tx) error {
		for _, id := range ack.EventIDs {
			if _, err := tx.ExecContext(ctx, "DELETE FROM leases WHERE event_id=?", id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM outbox WHERE event_id=? AND seq=?", id, inFlight[id]); err != nil {
				return err
			}
		}
		return nil
	})
}
