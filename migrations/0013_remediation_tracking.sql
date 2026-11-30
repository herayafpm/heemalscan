ALTER TABLE remediation_plans
    ADD COLUMN ecosystem text,
    ADD COLUMN package_name text,
    ADD COLUMN advisory_id text,
    ADD COLUMN evidence_ids text[] NOT NULL DEFAULT '{}',
    ADD COLUMN evidence_versions text[] NOT NULL DEFAULT '{}',
    ADD COLUMN verification_requested_at timestamptz,
    ADD COLUMN verified_snapshot_id uuid,
    ADD COLUMN updated_at timestamptz NOT NULL DEFAULT clock_timestamp();

CREATE INDEX remediation_plans_risk_expiry ON remediation_plans(risk_expires_at)
    WHERE status='risk_accepted';
CREATE INDEX remediation_plans_deadline ON remediation_plans(due_at)
    WHERE status<>'verified_fixed' AND due_at IS NOT NULL;
CREATE INDEX notifications_user_recency ON notifications(user_id,created_at DESC,id DESC);
