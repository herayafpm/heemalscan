ALTER TABLE git_repositories
    ADD COLUMN webhook_enabled boolean NOT NULL DEFAULT false,
    ADD COLUMN webhook_secret_ciphertext bytea
        CHECK (webhook_secret_ciphertext IS NULL OR octet_length(webhook_secret_ciphertext) BETWEEN 28 AND 200);

ALTER TABLE git_scan_findings
    ADD COLUMN ordinal integer NOT NULL DEFAULT 0 CHECK (ordinal >= 0);

CREATE INDEX git_scan_findings_scan_order ON git_scan_findings (scan_id, ordinal);

CREATE INDEX git_scans_finished ON git_repository_scans (finished_at)
    WHERE status IN ('completed', 'partial', 'failed', 'canceled');

DO $$
DECLARE constraint_name text;
BEGIN
    FOR constraint_name IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'heemalscan.notification_channels'::regclass
          AND contype = 'c'
          AND pg_get_constraintdef(oid) LIKE '%events%'
    LOOP
        EXECUTE format('ALTER TABLE heemalscan.notification_channels DROP CONSTRAINT %I', constraint_name);
    END LOOP;
END $$;

ALTER TABLE notification_channels
    ADD CONSTRAINT notification_channels_events_check
    CHECK (cardinality(events) BETWEEN 1 AND 7
        AND events <@ ARRAY['finding','quarantine','agent','vulnerability','remediation','license','git']::text[]);
