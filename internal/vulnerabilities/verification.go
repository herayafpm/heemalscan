package vulnerabilities

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
)

func refreshVerification(ctx context.Context, tx pgx.Tx, snap snapshot, out evaluation) error {
	rows, err := tx.Query(ctx, `SELECT `+planColumns+`,p.evidence_ids,p.evidence_versions
		FROM heemalscan.remediation_plans p JOIN heemalscan.findings f ON f.id=p.finding_id
		WHERE f.target_id=$1 AND (p.status='awaiting_verification' OR
		(p.status='verified_fixed' AND EXISTS(SELECT 1 FROM heemalscan.vulnerability_groups g
		  WHERE g.finding_id=f.id AND g.applicability='affected'))) FOR UPDATE OF p`, snap.target)
	if err != nil {
		return err
	}
	type waiting struct {
		Plan
		advisories []string
		versions   []string
	}
	plans := []waiting{}
	for rows.Next() {
		var item waiting
		if err := item.scan(rows, &item.advisories, &item.versions); err != nil {
			rows.Close()
			return err
		}
		plans = append(plans, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil || len(plans) == 0 {
		return err
	}

	var online bool
	if snap.coverage == "complete" && !snap.stale && !out.limited {
		err = tx.QueryRow(ctx, `SELECT COALESCE(a.last_heartbeat_at>=statement_timestamp()-make_interval(secs=>COALESCE(
			(SELECT (settings->>'agent.stale_after_seconds')::integer FROM heemalscan.configuration_revisions
			 WHERE agent_id=a.id ORDER BY revision DESC LIMIT 1),
			(SELECT (settings->>'agent.stale_after_seconds')::integer FROM heemalscan.configuration_revisions
			 WHERE installation_id=a.installation_id AND agent_id IS NULL AND target_id IS NULL ORDER BY revision DESC LIMIT 1),
			300)),false)
			FROM heemalscan.targets t JOIN heemalscan.agents a ON a.id=t.agent_id WHERE t.id=$1`, snap.target).Scan(&online)
		if err != nil {
			return err
		}
	}
	budget := 10000
	for _, item := range plans {
		plan := item.Plan
		var event string
		switch {
		case plan.Status == "verified_fixed":
			plan.Status, event = "needs_review", "reopened"
		case online && snap.coverage == "complete" && !snap.stale && !out.limited &&
			plan.RequestedAt != nil && snap.observed.After(*plan.RequestedAt) &&
			verifiedPackage(out, packageKey{plan.Ecosystem, plan.Package}, item.advisories, item.versions, &budget):
			plan.Status, event = "verified_fixed", "verified"
		default:
			continue
		}
		_, err := tx.Exec(ctx, `UPDATE heemalscan.remediation_plans SET status=$2,version=version+1,updated_at=clock_timestamp(),
			verified_at=CASE WHEN $2='verified_fixed' THEN clock_timestamp() END,
			verified_snapshot_id=CASE WHEN $2='verified_fixed' THEN $3::uuid END,
			verification_requested_at=CASE WHEN $2='verified_fixed' THEN verification_requested_at END
			WHERE id=$1`, plan.ID, plan.Status, snap.id)
		if err != nil {
			return err
		}
		plan.Version++
		if err = auditPlan(ctx, tx, plan.ID, "", "", "remediation."+event, plan.Status); err != nil {
			return err
		}
		if err = notifyPlan(ctx, tx, snap.target, plan, event, ""); err != nil {
			return err
		}
	}
	return nil
}

func verifiedPackage(out evaluation, key packageKey, ids, versions []string, budget *int) bool {
	compare := comparator(key.ecosystem)
	if !out.fresh[key.ecosystem] || len(ids) == 0 || len(versions) == 0 || compare == nil {
		return false
	}
	var relevant []candidate
	for _, cluster := range clusterAdvisories(out.rules[key]) {
		if slices.ContainsFunc(cluster, func(r candidate) bool { return slices.Contains(ids, r.external) }) {
			relevant = append(relevant, cluster...)
		}
	}
	installed := false
	for _, item := range out.packages[key] {
		proof := map[string]bool{}
		for _, rule := range relevant {
			if *budget == 0 {
				return false
			}
			*budget--
			if assess(key.ecosystem, item.Version, rule.rule).status != notAffected {
				return false
			}
			if item.Source == "installed" && slices.Contains(ids, rule.external) &&
				atOrAfterFix(key.ecosystem, item.Version, rule.rule) {
				proof[rule.external] = true
			}
		}
		if item.Source == "installed" {
			for _, previous := range versions {
				order, ok := compare(item.Version, previous)
				if !ok || order <= 0 {
					return false
				}
			}
			for _, id := range ids {
				if !proof[id] {
					return false
				}
			}
			installed = true
		}
	}
	return installed
}
