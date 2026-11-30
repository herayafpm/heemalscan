package vulnerabilities

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func publish(ctx context.Context, tx pgx.Tx, snap snapshot, generation string, out evaluation) error {
	if err := assignFindings(ctx, tx, snap.target, out.groups); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM heemalscan.vulnerability_matches WHERE target_id=$1`, snap.target); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM heemalscan.vulnerability_groups WHERE target_id=$1`, snap.target); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO heemalscan.vulnerability_checks
		(target_id,snapshot_id,generation,stale,uncovered,limited,runtimes) VALUES ($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT(target_id) DO UPDATE SET id=gen_random_uuid(),snapshot_id=excluded.snapshot_id,generation=excluded.generation,
			stale=excluded.stale,checked_at=clock_timestamp(),uncovered=excluded.uncovered,limited=excluded.limited,runtimes=excluded.runtimes`,
		snap.target, snap.id, generation, snap.stale, out.uncovered, out.limited, out.runtimes)
	if err != nil {
		return err
	}
	if len(out.groups) == 0 {
		return refreshVerification(ctx, tx, snap, out)
	}

	var tid pgtype.UUID
	if err := tid.Scan(snap.target); err != nil {
		return err
	}
	groups := make([][]any, 0, len(out.groups))
	var matches [][]any
	for _, g := range out.groups {
		var id pgtype.UUID
		if err := id.Scan(g.ID); err != nil {
			return err
		}
		groups = append(groups, []any{id, tid, g.anchor, g.Status, g.Group})
		for _, m := range g.matches {
			var cid, rid pgtype.UUID
			if err := errors.Join(cid.Scan(m.component), rid.Scan(m.revision)); err != nil {
				return err
			}
			matches = append(matches, []any{tid, cid, rid, id, m.evidence.Status, m.evidence})
		}
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"heemalscan", "vulnerability_groups"},
		[]string{"finding_id", "target_id", "anchor_id", "applicability", "result"}, pgx.CopyFromRows(groups)); err != nil {
		return err
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"heemalscan", "vulnerability_matches"},
		[]string{"target_id", "component_id", "advisory_revision_id", "finding_id", "applicability", "redacted_evidence"}, pgx.CopyFromRows(matches)); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO heemalscan.finding_occurrences(finding_id,target_id,redacted_evidence)
		SELECT g.finding_id,g.target_id,jsonb_build_object('snapshot_id',$2::text,'advisory_id',g.result->>'advisory_id',
			'package_name',g.result->>'package_name','applicability',g.applicability)
		FROM heemalscan.vulnerability_groups g WHERE target_id=$1 AND NOT EXISTS
			(SELECT 1 FROM heemalscan.finding_occurrences o WHERE o.finding_id=g.finding_id)`, snap.target, snap.id)
	if err != nil {
		return err
	}
	return refreshVerification(ctx, tx, snap, out)
}

func assignFindings(ctx context.Context, tx pgx.Tx, target string, groups []evaluatedGroup) error {
	if len(groups) == 0 {
		return nil
	}
	type identity struct{ ecosystem, pkg, alias string }
	existing := map[identity]string{}
	rows, err := tx.Query(ctx, `SELECT result,anchor_id FROM heemalscan.vulnerability_groups WHERE target_id=$1`, target)
	if err != nil {
		return err
	}
	for rows.Next() {
		var prior Group
		var anchor string
		if err := rows.Scan(&prior, &anchor); err != nil {
			rows.Close()
			return err
		}
		existing[identity{prior.Ecosystem, prior.Package, anchor}] = prior.ID
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	batch := pgx.Batch{}
	for i := range groups {
		g := &groups[i]
		id := ""
		g.anchor = preferredAlias(g.Group)
		for _, alias := range g.Aliases {
			if prior := existing[identity{g.Ecosystem, g.Package, alias}]; prior != "" && (id == "" || prior < id) {
				id, g.anchor = prior, alias
			}
		}
		if id != "" {
			batch.Queue(`UPDATE heemalscan.findings SET severity=$3,confidence=$4,
				version=version+CASE WHEN severity<>$3 OR confidence<>$4 THEN 1 ELSE 0 END
				WHERE id=$1 AND target_id=$2 RETURNING id::text`, id, target, g.Severity, g.Confidence)
		} else {
			batch.Queue(`INSERT INTO heemalscan.findings AS f(target_id,fingerprint,category,severity,confidence)
				VALUES ($1,$2,'vulnerability',$3,$4) ON CONFLICT(target_id,fingerprint) DO UPDATE SET
				severity=excluded.severity,confidence=excluded.confidence,
				version=f.version+CASE WHEN f.severity<>excluded.severity OR f.confidence<>excluded.confidence THEN 1 ELSE 0 END
				RETURNING id::text`, target, groupDigest(g.Group), g.Severity, g.Confidence)
		}
	}
	results := tx.SendBatch(ctx, &batch)
	for i := range groups {
		if err := results.QueryRow().Scan(&groups[i].ID); err != nil {
			return errors.Join(err, results.Close())
		}
	}
	return results.Close()
}
