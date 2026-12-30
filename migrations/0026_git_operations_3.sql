ALTER TABLE git_repositories
    ADD COLUMN scan_interval_minutes integer NOT NULL DEFAULT 0
        CHECK (scan_interval_minutes = 0 OR scan_interval_minutes BETWEEN 5 AND 10080),
    ADD COLUMN history_commit_limit integer NOT NULL DEFAULT 100
        CHECK (history_commit_limit BETWEEN 1 AND 100),
    ADD COLUMN scan_retention_days integer NOT NULL DEFAULT 0
        CHECK (scan_retention_days BETWEEN 0 AND 3650);

ALTER TABLE git_webhook_deliveries
    ADD COLUMN event text NOT NULL DEFAULT '' CHECK (length(event) <= 64),
    ADD COLUMN ref text NOT NULL DEFAULT '' CHECK (length(ref) <= 255),
    ADD COLUMN outcome text NOT NULL DEFAULT '' CHECK (length(outcome) <= 64),
    ADD COLUMN scan_id uuid REFERENCES git_repository_scans ON DELETE SET NULL;
CREATE INDEX git_webhook_deliveries_repository ON git_webhook_deliveries (repository_id, received_at DESC);

CREATE TABLE git_repository_findings (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    repository_id uuid NOT NULL REFERENCES git_repositories ON DELETE CASCADE,
    fingerprint bytea NOT NULL CHECK (octet_length(fingerprint) = 32),
    path text NOT NULL CHECK (path <> '' AND left(path, 1) <> '/'),
    rule_id text NOT NULL CHECK (length(rule_id) BETWEEN 1 AND 128),
    rule_version text NOT NULL DEFAULT '' CHECK (length(rule_version) <= 64),
    category text NOT NULL CHECK (length(category) BETWEEN 1 AND 64),
    severity text NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    confidence text NOT NULL CHECK (confidence IN ('low', 'medium', 'high')),
    first_commit_sha text NOT NULL DEFAULT '' CHECK (first_commit_sha = '' OR first_commit_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    last_commit_sha text NOT NULL DEFAULT '' CHECK (last_commit_sha = '' OR last_commit_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    first_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    status text NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'reviewed', 'ignored')),
    version integer NOT NULL DEFAULT 1 CHECK (version > 0),
    UNIQUE (repository_id, fingerprint),
    UNIQUE (id, repository_id)
);

CREATE TABLE git_finding_occurrences (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id uuid NOT NULL,
    repository_id uuid NOT NULL,
    scan_id uuid NOT NULL REFERENCES git_repository_scans ON DELETE CASCADE,
    commit_sha text NOT NULL DEFAULT '',
    path text NOT NULL CHECK (path <> '' AND left(path, 1) <> '/'),
    line integer NOT NULL DEFAULT 0 CHECK (line >= 0),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (finding_id, repository_id) REFERENCES git_repository_findings (id, repository_id) ON DELETE CASCADE,
    UNIQUE (scan_id, finding_id, commit_sha, path)
);
CREATE INDEX git_finding_occurrences_finding ON git_finding_occurrences (finding_id, occurred_at DESC);
CREATE INDEX git_repository_findings_repo ON git_repository_findings (repository_id, last_seen_at DESC);
