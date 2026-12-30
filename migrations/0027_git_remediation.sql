CREATE TABLE git_remediation_plans (
    finding_id uuid PRIMARY KEY REFERENCES git_repository_findings ON DELETE CASCADE,
    owner_id uuid REFERENCES users,
    status text NOT NULL CHECK (status IN ('needs_review', 'planned', 'mitigated', 'risk_accepted', 'awaiting_verification', 'verified_fixed')),
    reason text,
    due_at timestamptz,
    risk_expires_at timestamptz,
    verified_at timestamptz,
    version integer NOT NULL DEFAULT 1 CHECK (version > 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (status <> 'risk_accepted' OR (risk_expires_at IS NOT NULL AND reason IS NOT NULL AND btrim(reason) <> '')),
    CHECK (status <> 'verified_fixed' OR verified_at IS NOT NULL)
);
