package vulnerabilities

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/herayafpm/heemalscan/internal/advisories"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const candidateLimit = 2500
const checkBatch = 8

var ErrInvalid = errors.New("invalid vulnerability query")
var ErrConflict = errors.New("vulnerability results changed")

type Service struct {
	db         *pgxpool.Pool
	staleAfter func(context.Context) (time.Duration, error)
}

func New(db *pgxpool.Pool, staleAfter func(context.Context) (time.Duration, error)) *Service {
	return &Service{db: db, staleAfter: staleAfter}
}

func (s *Service) RequireSchema(ctx context.Context) error {
	var version int
	return s.db.QueryRow(ctx, `SELECT version FROM heemalscan.schema_migrations
		WHERE version=13 AND name='0013_remediation_tracking.sql'`).Scan(&version)
}

type Catalog struct {
	Ecosystem string `json:"ecosystem"`
	Status    string `json:"status"`
}

func catalogState(ctx context.Context, tx pgx.Tx, staleAfter time.Duration, includeImageOnly bool) ([]Catalog, string, error) {
	rows, err := tx.Query(ctx, `SELECT s.name,COALESCE(s.active_dataset_id::text,''), CASE
		WHEN s.active_dataset_id IS NULL THEN 'unavailable'
		WHEN s.last_success_at IS NULL OR s.last_success_at<statement_timestamp()-make_interval(secs=>$1)
		  OR ((d.origin='offline' OR s.paused) AND d.data_at<statement_timestamp()-make_interval(secs=>$1)) THEN 'stale'
		ELSE 'available' END
		FROM heemalscan.advisory_sources s LEFT JOIN heemalscan.advisory_datasets d ON d.id=s.active_dataset_id
		WHERE s.name=ANY($2) ORDER BY s.name`, staleAfter.Seconds(), advisories.SourceNames(includeImageOnly))
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	out := []Catalog{}
	generation := strings.Builder{}
	generation.WriteString("v2")
	for rows.Next() {
		var name, id, status string
		if err := rows.Scan(&name, &id, &status); err != nil {
			return nil, "", err
		}
		source, _ := advisories.Lookup(name)
		out = append(out, Catalog{source.Ecosystem, status})
		generation.WriteString("|" + name + "=" + id + ":" + status)
	}
	return out, generation.String(), rows.Err()
}

type snapshot struct {
	id, target, coverage string
	observed             time.Time
	stale                bool
}

const latestSnapshot = ` FROM heemalscan.targets t JOIN heemalscan.agents a ON a.id=t.agent_id
	JOIN LATERAL (SELECT id,observed_at,coverage,target_version FROM heemalscan.component_snapshots
		WHERE target_id=t.id ORDER BY target_version DESC NULLS LAST,observed_at DESC,id DESC LIMIT 1) s ON true `
const staleSnapshot = `(s.observed_at<statement_timestamp()-interval '48 hours' OR s.target_version IS DISTINCT FROM t.version
	OR t.status<>'active' OR a.revoked_at IS NOT NULL)`

func (s *Service) Run(ctx context.Context, report func(error)) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		work, cancel := context.WithTimeout(ctx, 10*time.Second)
		if err := s.RefreshPlanNotifications(work); err != nil && ctx.Err() == nil {
			report(err)
		}
		cancel()
		for range checkBatch {
			work, cancel := context.WithTimeout(ctx, 45*time.Second)
			progress, err := s.CheckNext(work)
			cancel()
			if err != nil && ctx.Err() == nil {
				report(err)
			}
			if !progress || err != nil {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// CheckNext evaluates one target whose inventory, freshness or advisory generation changed.
func (s *Service) CheckNext(ctx context.Context) (bool, error) {
	staleAfter, err := s.staleAfter(ctx)
	if err != nil {
		return false, err
	}
	var processed bool
	err = pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		var lock bool
		if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(891226741011)").Scan(&lock); err != nil || !lock {
			return err
		}
		catalog, generation, err := catalogState(ctx, tx, staleAfter, false)
		if err != nil {
			return err
		}
		var snap snapshot
		err = tx.QueryRow(ctx, `SELECT s.id::text,t.id::text,s.coverage,s.observed_at,`+staleSnapshot+latestSnapshot+`
			LEFT JOIN heemalscan.vulnerability_checks v ON v.target_id=t.id
			WHERE v.snapshot_id IS DISTINCT FROM s.id OR v.generation IS DISTINCT FROM $1 OR v.stale IS DISTINCT FROM `+staleSnapshot+`
			ORDER BY v.checked_at ASC NULLS FIRST,t.id LIMIT 1`, generation).
			Scan(&snap.id, &snap.target, &snap.coverage, &snap.observed, &snap.stale)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		result, err := loadEvaluation(ctx, tx, snap, catalog)
		if err != nil {
			return err
		}
		if err = publish(ctx, tx, snap, generation, result); err != nil {
			return err
		}
		processed = true
		return nil
	})
	return processed && err == nil, err
}

func loadEvaluation(ctx context.Context, tx pgx.Tx, snap snapshot, catalog []Catalog) (evaluation, error) {
	var out evaluation
	rows, err := tx.Query(ctx, `SELECT c.id::text,c.ecosystem,heemalscan.inventory_package_key(c.ecosystem,c.package_name),
		c.package_name,c.version,c.evidence_source,c.evidence_location,c.dependency_kind
		FROM heemalscan.components c WHERE c.snapshot_id=$1 ORDER BY c.ecosystem,c.package_name,c.version,c.evidence_location,c.id`, snap.id)
	if err != nil {
		return out, err
	}
	packages := map[packageKey][]numberedComponent{}
	for rows.Next() {
		var item numberedComponent
		var key packageKey
		if err := rows.Scan(&item.id, &item.Ecosystem, &key.name, &item.Name, &item.Version, &item.Source, &item.Location, &item.Kind); err != nil {
			rows.Close()
			return out, err
		}
		key.ecosystem = item.Ecosystem
		packages[key] = append(packages[key], item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return out, err
	}
	candidates, limited, err := loadCandidates(ctx, tx, `
		SELECT DISTINCT ecosystem,heemalscan.inventory_package_key(ecosystem,package_name) AS key
		FROM heemalscan.components WHERE snapshot_id=$1 AND dependency_kind<>'runtime'`, snap.id)
	if err != nil {
		return out, err
	}
	covered := map[string]bool{}
	fresh := map[string]bool{}
	for _, source := range catalog {
		covered[source.Ecosystem] = source.Status != "unavailable"
		fresh[source.Ecosystem] = source.Status == "available"
	}
	out = evaluateInventory(packages, candidates, covered, snap.stale, limited)
	out.packages, out.rules, out.fresh = packages, candidates, fresh
	return out, nil
}

func loadCandidates(ctx context.Context, tx pgx.Tx, packageQuery string, input any) (map[packageKey][]candidate, bool, error) {
	rules, err := tx.Query(ctx, `WITH packages AS (`+packageQuery+`), selected AS (
		SELECT k.ecosystem,k.package_key,k.revision_id,k.affected_position,r.external_id
		FROM packages p JOIN heemalscan.advisory_package_keys k ON k.ecosystem=p.ecosystem AND k.package_key=p.key
		JOIN heemalscan.active_advisory_revisions r ON r.id=k.revision_id AND r.withdrawn_at IS NULL
		ORDER BY k.ecosystem,k.package_key,r.external_id,k.revision_id,k.affected_position LIMIT $2
	)
	SELECT c.ecosystem,c.package_key,r.id::text,c.external_id,r.aliases,r.summary,r.severity,r.affected->c.affected_position
	FROM selected c JOIN heemalscan.advisory_revisions r ON r.id=c.revision_id
	ORDER BY c.ecosystem,c.package_key,c.external_id,c.revision_id,c.affected_position`, input, candidateLimit+1)
	if err != nil {
		return nil, false, err
	}
	defer rules.Close()
	candidates := map[packageKey][]candidate{}
	limit, n := false, 0
	for rules.Next() {
		if n == candidateLimit {
			limit = true
			break
		}
		var key packageKey
		var a candidate
		if err := rules.Scan(&key.ecosystem, &key.name, &a.revision, &a.external, &a.aliases, &a.summary, &a.rootSeverity, &a.rule); err != nil {
			return nil, false, err
		}
		candidates[key] = append(candidates[key], a)
		n++
	}
	return candidates, limit, rules.Err()
}
