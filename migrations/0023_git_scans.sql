CREATE TABLE git_repository_scans (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    repository_id uuid NOT NULL REFERENCES git_repositories ON DELETE CASCADE,
    requested_by uuid REFERENCES users,
    ref text NOT NULL DEFAULT '' CHECK (length(ref) <= 255),
    include_history boolean NOT NULL DEFAULT false,
    status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed', 'canceled')),
    attempt integer NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    lease_token_hash bytea CHECK (lease_token_hash IS NULL OR octet_length(lease_token_hash) = 32),
    lease_expires_at timestamptz,
    deadline_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '10 minutes',
    error_code text CHECK (error_code IS NULL OR length(error_code) <= 64),
    resolved_commit text NOT NULL DEFAULT '' CHECK (resolved_commit = '' OR resolved_commit ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    coverage text NOT NULL DEFAULT '' CHECK (coverage IN ('', 'complete', 'partial', 'failed')),
    files_processed bigint NOT NULL DEFAULT 0 CHECK (files_processed >= 0),
    findings_count integer NOT NULL DEFAULT 0 CHECK (findings_count >= 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    finished_at timestamptz,
    CHECK ((status IN ('completed', 'partial', 'failed', 'canceled')) = (finished_at IS NOT NULL))
);
CREATE INDEX git_scans_claim ON git_repository_scans (repository_id, status, created_at) WHERE status = 'queued';
CREATE INDEX git_scans_repository ON git_repository_scans (repository_id, created_at DESC);

CREATE TABLE git_scan_findings (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id uuid NOT NULL REFERENCES git_repository_scans ON DELETE CASCADE,
    repository_id uuid NOT NULL REFERENCES git_repositories ON DELETE CASCADE,
    commit_sha text NOT NULL DEFAULT '' CHECK (commit_sha = '' OR commit_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    path text NOT NULL CHECK (path <> '' AND left(path, 1) <> '/'),
    blob_sha256 text NOT NULL CHECK (blob_sha256 ~ '^[0-9a-f]{64}$'),
    rule_id text NOT NULL CHECK (length(rule_id) BETWEEN 1 AND 128),
    rule_version text NOT NULL DEFAULT '' CHECK (length(rule_version) <= 64),
    category text NOT NULL CHECK (length(category) BETWEEN 1 AND 64),
    severity text NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    confidence text NOT NULL CHECK (confidence IN ('low', 'medium', 'high')),
    line integer NOT NULL DEFAULT 0 CHECK (line >= 0),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX git_scan_findings_scan ON git_scan_findings (scan_id, path, rule_id, line);
