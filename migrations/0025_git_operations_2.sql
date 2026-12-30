CREATE TABLE git_agent_known_hosts (
    agent_id uuid PRIMARY KEY REFERENCES agents ON DELETE CASCADE,
    known_hosts text NOT NULL CHECK (length(known_hosts) <= 65536),
    updated_by uuid REFERENCES users,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE git_webhook_deliveries (
    repository_id uuid NOT NULL REFERENCES git_repositories ON DELETE CASCADE,
    delivery_id text NOT NULL CHECK (length(delivery_id) BETWEEN 1 AND 128),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (repository_id, delivery_id)
);
CREATE INDEX git_webhook_deliveries_received ON git_webhook_deliveries (received_at);

CREATE INDEX git_scan_findings_filter ON git_scan_findings (scan_id, severity, category);
