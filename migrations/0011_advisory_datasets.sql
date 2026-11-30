ALTER TABLE advisory_revisions
    ADD COLUMN modified_at timestamptz,
    ADD COLUMN published_at timestamptz,
    ADD COLUMN summary text NOT NULL DEFAULT '',
    ADD COLUMN severity jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(severity) = 'array'),
    ADD UNIQUE (id, source_id);

CREATE TABLE advisory_datasets (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    source_id uuid NOT NULL REFERENCES advisory_sources,
    sha256 bytea NOT NULL CHECK (octet_length(sha256)=32),
    origin text NOT NULL CHECK (origin IN ('online','offline')),
    data_at timestamptz NOT NULL,
    imported_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    record_count integer NOT NULL CHECK (record_count > 0),
    UNIQUE (source_id, sha256),
    UNIQUE (id, source_id)
);
CREATE INDEX advisory_datasets_history ON advisory_datasets(source_id, imported_at DESC, id DESC);

CREATE TABLE advisory_dataset_revisions (
    dataset_id uuid NOT NULL,
    source_id uuid NOT NULL,
    revision_id uuid NOT NULL,
    FOREIGN KEY (dataset_id, source_id) REFERENCES advisory_datasets(id, source_id) ON DELETE CASCADE,
    FOREIGN KEY (revision_id, source_id) REFERENCES advisory_revisions(id, source_id),
    PRIMARY KEY (dataset_id, revision_id)
);

ALTER TABLE advisory_sources
    ADD COLUMN active_dataset_id uuid,
    ADD COLUMN last_attempt_at timestamptz,
    ADD COLUMN last_error text,
    ADD COLUMN failure_count integer NOT NULL DEFAULT 0 CHECK (failure_count >= 0),
    ADD COLUMN next_check_at timestamptz,
    ADD COLUMN paused boolean NOT NULL DEFAULT false,
    ADD COLUMN lease_id uuid,
    ADD COLUMN lease_until timestamptz,
    ADD COLUMN offline_serial bigint CHECK (offline_serial > 0),
    ADD COLUMN offline_manifest_hash bytea CHECK (offline_manifest_hash IS NULL OR octet_length(offline_manifest_hash)=32),
    ADD FOREIGN KEY (active_dataset_id, id) REFERENCES advisory_datasets(id, source_id);

INSERT INTO advisory_sources(name) VALUES ('osv-packagist'),('osv-pypi') ON CONFLICT (name) DO NOTHING;

CREATE VIEW active_advisory_revisions AS
    SELECT r.*, d.id AS dataset_id
    FROM advisory_sources s
    JOIN advisory_datasets d ON d.id=s.active_dataset_id AND d.source_id=s.id
    JOIN advisory_dataset_revisions m ON m.dataset_id=d.id AND m.source_id=s.id
    JOIN advisory_revisions r ON r.id=m.revision_id AND r.source_id=s.id;
