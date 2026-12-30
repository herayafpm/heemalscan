ALTER TABLE git_repository_scans
    ADD COLUMN base_ref text NOT NULL DEFAULT '' CHECK (length(base_ref) <= 255),
    ADD COLUMN base_sha text NOT NULL DEFAULT '' CHECK (base_sha = '' OR base_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    ADD COLUMN head_sha text NOT NULL DEFAULT '' CHECK (head_sha = '' OR head_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    ADD COLUMN pull_request_number integer CHECK (pull_request_number IS NULL OR pull_request_number > 0);

ALTER TABLE git_repository_findings
    ADD COLUMN details jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(details) = 'object');

CREATE TABLE git_scan_components (
    scan_id uuid NOT NULL REFERENCES git_repository_scans ON DELETE CASCADE,
    repository_id uuid NOT NULL REFERENCES git_repositories ON DELETE CASCADE,
    ecosystem text NOT NULL CHECK (length(ecosystem) BETWEEN 1 AND 64),
    package_name text NOT NULL CHECK (length(package_name) BETWEEN 1 AND 214),
    version text NOT NULL CHECK (length(version) BETWEEN 1 AND 128),
    location text NOT NULL CHECK (length(location) BETWEEN 1 AND 512),
    dependency_kind text NOT NULL CHECK (dependency_kind IN ('direct', 'transitive', 'unknown', 'runtime')),
    evidence_source text NOT NULL CHECK (evidence_source IN ('declared', 'installed')),
    PRIMARY KEY (scan_id, ecosystem, package_name, version, location)
);
CREATE INDEX git_scan_components_repository ON git_scan_components (repository_id, scan_id);

CREATE TABLE git_scan_vulnerabilities (
    scan_id uuid NOT NULL REFERENCES git_repository_scans ON DELETE CASCADE,
    repository_id uuid NOT NULL REFERENCES git_repositories ON DELETE CASCADE,
    ecosystem text NOT NULL,
    package_name text NOT NULL,
    package_version text NOT NULL,
    location text NOT NULL,
    dependency_kind text NOT NULL,
    advisory_id text NOT NULL,
    aliases text[] NOT NULL DEFAULT '{}',
    summary text NOT NULL DEFAULT '',
    severity text NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    applicability text NOT NULL CHECK (applicability IN ('affected', 'unknown')),
    confidence text NOT NULL CHECK (confidence IN ('low', 'medium', 'high')),
    fixed_version text NOT NULL DEFAULT '',
    PRIMARY KEY (scan_id, ecosystem, package_name, package_version, location, advisory_id)
);
CREATE INDEX git_scan_vulnerabilities_repository ON git_scan_vulnerabilities (repository_id, scan_id);

CREATE TABLE git_pr_reports (
    scan_id uuid PRIMARY KEY REFERENCES git_repository_scans ON DELETE CASCADE,
    repository_id uuid NOT NULL REFERENCES git_repositories ON DELETE CASCADE,
    pull_request_number integer NOT NULL CHECK (pull_request_number > 0),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'processing', 'sent', 'failed')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error text NOT NULL DEFAULT '' CHECK (length(last_error) <= 256),
    comment_id bigint,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX git_pr_reports_pending ON git_pr_reports (status, updated_at)
    WHERE status IN ('pending', 'processing', 'failed');

CREATE TABLE git_blob_cache (
    cache_key text PRIMARY KEY CHECK (length(cache_key) BETWEEN 1 AND 512),
    sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    findings jsonb NOT NULL CHECK (jsonb_typeof(findings) = 'array'),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX git_blob_cache_used ON git_blob_cache (updated_at DESC);
