package notify

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Setiap kueri menemukan peristiwa dari tabel sumber yang terjadi setelah saluran dibuat dan dalam
// 24 jam terakhir, lalu mengantrekannya per saluran. Kunci dedup membuat penemuan ulang aman.
// Payload hanya memuat ringkasan; jalur berkas disertakan bila saluran mengizinkannya.
const severityRank = `ARRAY['medium','high','critical']`

var collectors = []string{
	// Temuan agent: satu peristiwa per berkas per isi temuan. Pemindaian ulang dengan temuan yang
	// sama menghasilkan kunci yang sama sehingga tidak dikirim ulang.
	`INSERT INTO heemalscan.notification_deliveries(channel_id,event_key,event,severity,payload)
	SELECT c.id,'finding|'||o.target_id||'|'||md5(o.relative_path||'|'||o.findings::text),'finding.detected',sev.level,
		jsonb_build_object('title','Temuan '||sev.level||' pada target '||t.name,'occurred_at',o.findings_at,
			'target',jsonb_build_object('id',t.id,'name',t.name),'link_path','/temuan',
			'details',jsonb_build_object('rules',sev.rules,'count',sev.total)
				|| CASE WHEN c.include_paths THEN jsonb_build_object('path',o.relative_path) ELSE '{}'::jsonb END)
	FROM heemalscan.agent_scan_observations o
	JOIN heemalscan.targets t ON t.id=o.target_id
	CROSS JOIN LATERAL (
		SELECT (` + severityRank + `)[max(array_position(` + severityRank + `,f->>'severity'))] AS level,
			count(*) AS total, jsonb_agg(DISTINCT f->>'rule_id') AS rules
		FROM jsonb_array_elements(o.findings) f WHERE f->>'severity' IN ('medium','high','critical')
	) sev
	JOIN heemalscan.notification_channels c ON c.enabled AND 'finding'=ANY(c.events) AND o.findings_at>c.created_at
		AND array_position(` + severityRank + `,sev.level)>=array_position(` + severityRank + `,c.min_severity)
	WHERE o.findings_at>statement_timestamp()-interval '24 hours' AND sev.level IS NOT NULL
	ON CONFLICT (channel_id,event_key) DO NOTHING`,

	// Temuan repositori Git stabil: satu notifikasi per finding unik per repositori.
	`INSERT INTO heemalscan.notification_deliveries(channel_id,event_key,event,severity,payload)
	SELECT c.id,'gitfinding|'||f.id,'finding.detected',f.severity,
		jsonb_build_object('title','Temuan Git '||f.severity||' pada repositori '||r.name,
			'occurred_at',f.last_seen_at,'repository',jsonb_build_object('id',r.id::text,'name',r.name),
			'link_path','/temuan','details',jsonb_build_object('rule_id',f.rule_id,'category',f.category,
				'commit_sha',f.last_commit_sha)
				|| CASE WHEN c.include_paths THEN jsonb_build_object('path',f.path) ELSE '{}'::jsonb END)
	FROM heemalscan.git_repository_findings f
	JOIN heemalscan.git_repositories r ON r.id=f.repository_id
	JOIN heemalscan.notification_channels c ON c.enabled AND 'finding'=ANY(c.events)
		AND f.last_seen_at>c.created_at
		AND array_position(` + severityRank + `,f.severity)>=array_position(` + severityRank + `,c.min_severity)
	WHERE f.last_seen_at>statement_timestamp()-interval '24 hours'
		AND f.severity IN ('medium','high','critical')
	ON CONFLICT (channel_id,event_key) DO NOTHING`,

	// Berkas yang berhasil dikarantina agent.
	`INSERT INTO heemalscan.notification_deliveries(channel_id,event_key,event,severity,payload)
	SELECT c.id,'quarantine|'||q.id,'quarantine.contained','high',
		jsonb_build_object('title','Berkas dikarantina pada target '||t.name,'occurred_at',q.created_at,
			'target',jsonb_build_object('id',t.id,'name',t.name),'link_path','/karantina',
			'details',jsonb_build_object('sha256',encode(q.sha256,'hex'),'size_bytes',q.size_bytes)
				|| CASE WHEN c.include_paths THEN jsonb_build_object('path',q.original_relative_path) ELSE '{}'::jsonb END)
	FROM heemalscan.quarantine_items q
	JOIN heemalscan.targets t ON t.id=q.target_id
	JOIN heemalscan.notification_channels c ON c.enabled AND 'quarantine'=ANY(c.events) AND q.created_at>c.created_at
	WHERE q.status='quarantined' AND q.created_at>statement_timestamp()-interval '24 hours'
	ON CONFLICT (channel_id,event_key) DO NOTHING`,

	// Scan repositori Git yang gagal atau parsial, satu peristiwa per scan.
	`INSERT INTO heemalscan.notification_deliveries(channel_id,event_key,event,severity,payload)
	SELECT c.id,'git|'||s.id,'git.scan_failed','high',
		jsonb_build_object('title','Scan Git '||s.status||' untuk repositori '||r.name,'occurred_at',s.finished_at,
			'link_path','/git','details',jsonb_build_object('repository_id',r.id::text,'repository',r.name,
				'status',s.status,'error_code',COALESCE(s.error_code,''),'ref',s.ref))
	FROM heemalscan.git_repository_scans s
	JOIN heemalscan.git_repositories r ON r.id=s.repository_id
	JOIN heemalscan.notification_channels c ON c.enabled AND 'git'=ANY(c.events) AND s.finished_at>c.created_at
	WHERE s.status IN ('failed','partial') AND s.finished_at IS NOT NULL
		AND s.finished_at>statement_timestamp()-interval '24 hours'
	ON CONFLICT (channel_id,event_key) DO NOTHING`,

	// Laporan PR yang gagal permanen setelah seluruh percobaan.
	`INSERT INTO heemalscan.notification_deliveries(channel_id,event_key,event,severity,payload)
	SELECT c.id,'git_pr|'||p.scan_id,'git.pr_report_failed','high',
		jsonb_build_object('title','Laporan PR Git gagal untuk repositori '||r.name,'occurred_at',p.updated_at,
			'link_path','/git','details',jsonb_build_object('repository_id',r.id::text,'repository',r.name,
				'scan_id',p.scan_id::text,'pull_request',p.pull_request_number,'attempts',p.attempts,
				'last_error',p.last_error))
	FROM heemalscan.git_pr_reports p
	JOIN heemalscan.git_repositories r ON r.id=p.repository_id
	JOIN heemalscan.notification_channels c ON c.enabled AND 'git'=ANY(c.events) AND p.updated_at>c.created_at
	WHERE p.status='failed' AND p.attempts>=5
		AND p.updated_at>statement_timestamp()-interval '24 hours'
	ON CONFLICT (channel_id,event_key) DO NOTHING`,

	// Agent yang melewati batas heartbeat, memakai ambang yang sama dengan halaman Server & agent.
	`INSERT INTO heemalscan.notification_deliveries(channel_id,event_key,event,severity,payload)
	SELECT c.id,'agent|'||a.id||'|'||a.last_heartbeat_at,'agent.late','high',
		jsonb_build_object('title','Agent '||a.name||' tidak mengirim heartbeat','occurred_at',a.last_heartbeat_at,
			'agent',jsonb_build_object('id',a.id,'name',a.name),'link_path','/agent',
			'details',jsonb_build_object('last_heartbeat_at',a.last_heartbeat_at))
	FROM heemalscan.agents a
	JOIN heemalscan.notification_channels c ON c.enabled AND 'agent'=ANY(c.events)
	WHERE a.revoked_at IS NULL AND a.last_heartbeat_at IS NOT NULL
		AND a.last_heartbeat_at>statement_timestamp()-interval '24 hours'
		AND a.last_heartbeat_at<statement_timestamp()-make_interval(secs=>COALESCE(
			(SELECT (settings->>'agent.stale_after_seconds')::integer FROM heemalscan.configuration_revisions
				WHERE agent_id=a.id ORDER BY revision DESC LIMIT 1),
			(SELECT (settings->>'agent.stale_after_seconds')::integer FROM heemalscan.configuration_revisions
				WHERE agent_id IS NULL AND target_id IS NULL ORDER BY revision DESC LIMIT 1),300))
		AND statement_timestamp()>c.created_at
	ON CONFLICT (channel_id,event_key) DO NOTHING`,

	// Kerentanan baru dirangkum per target per jam agar pencocokan massal tidak membanjiri saluran.
	`INSERT INTO heemalscan.notification_deliveries(channel_id,event_key,event,severity,payload)
	SELECT c.id,'vulnerability|'||v.target_id||'|'||v.hour,'vulnerability.detected',v.level,
		jsonb_build_object('title','Kerentanan '||v.level||' baru pada target '||t.name,'occurred_at',v.hour,
			'target',jsonb_build_object('id',t.id,'name',t.name),'link_path','/kerentanan',
			'details',jsonb_build_object('count',v.total))
	FROM (
		SELECT f.target_id,date_trunc('hour',f.created_at) AS hour,min(f.created_at) AS first_at,count(*) AS total,
			(` + severityRank + `)[max(array_position(` + severityRank + `,f.severity))] AS level
		FROM heemalscan.findings f
		WHERE f.category='vulnerability' AND f.severity IN ('medium','high','critical')
			AND f.created_at>statement_timestamp()-interval '24 hours'
		GROUP BY f.target_id,date_trunc('hour',f.created_at)
	) v
	JOIN heemalscan.targets t ON t.id=v.target_id
	JOIN heemalscan.notification_channels c ON c.enabled AND 'vulnerability'=ANY(c.events) AND v.first_at>c.created_at
		AND array_position(` + severityRank + `,v.level)>=array_position(` + severityRank + `,c.min_severity)
	ON CONFLICT (channel_id,event_key) DO NOTHING`,

	// Pemberitahuan dashboard yang sudah ada (rencana perbaikan dan lisensi), satu kali per kejadian.
	`INSERT INTO heemalscan.notification_deliveries(channel_id,event_key,event,severity,payload)
	SELECT c.id,'dashboard|'||n.dedup_key,n.kind,
		CASE WHEN n.kind IN ('license.expiry.1','license.expiry.7') THEN 'critical'
			WHEN n.kind LIKE 'license.%' OR n.kind='remediation.risk_expired' OR n.kind='remediation.deadline_reached' THEN 'high'
			ELSE 'medium' END,
		jsonb_build_object('title',CASE n.kind
				WHEN 'remediation.risk_expired' THEN 'Penerimaan risiko berakhir'
				WHEN 'remediation.deadline_reached' THEN 'Tenggat perbaikan terlewati'
				WHEN 'remediation.deadline_changed' THEN 'Tenggat perbaikan diubah'
				WHEN 'remediation.risk_changed' THEN 'Penerimaan risiko diubah'
				WHEN 'remediation.verified' THEN 'Perbaikan terverifikasi'
				WHEN 'remediation.reopened' THEN 'Temuan muncul kembali'
				WHEN 'license.expiry.30' THEN 'Lisensi berakhir dalam 30 hari'
				WHEN 'license.expiry.7' THEN 'Lisensi berakhir dalam 7 hari'
				WHEN 'license.expiry.1' THEN 'Lisensi berakhir dalam 1 hari'
				ELSE 'Pemberitahuan '||n.kind END,
			'occurred_at',n.created_at,
			'link_path',CASE WHEN n.kind LIKE 'license.%' THEN '/lisensi' ELSE '/perbaikan' END,
			'details','{}'::jsonb)
	FROM (
		SELECT DISTINCT ON (dedup_key) dedup_key,kind,created_at FROM heemalscan.notifications
		WHERE created_at>statement_timestamp()-interval '24 hours' AND (kind LIKE 'remediation.%' OR kind LIKE 'license.%')
		ORDER BY dedup_key,created_at
	) n
	JOIN heemalscan.notification_channels c ON c.enabled AND n.created_at>c.created_at
		AND ((n.kind LIKE 'remediation.%' AND 'remediation'=ANY(c.events)) OR (n.kind LIKE 'license.%' AND 'license'=ANY(c.events)))
	ON CONFLICT (channel_id,event_key) DO NOTHING`,
}

// Collect mengantrekan peristiwa baru untuk seluruh saluran aktif.
func (s *Service) Collect(ctx context.Context) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		// Satu pengumpul berjalan pada satu waktu meski beberapa proses pusat aktif.
		var locked bool
		if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('notify.collect',0))`).Scan(&locked); err != nil || !locked {
			return err
		}
		for _, statement := range collectors {
			if _, err := tx.Exec(ctx, statement); err != nil {
				return err
			}
		}
		return nil
	})
}
