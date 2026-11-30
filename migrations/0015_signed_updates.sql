CREATE TABLE installed_update_packages (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind text NOT NULL CHECK (kind IN ('rules','software')),
    channel text NOT NULL,
    version text NOT NULL,
    serial bigint NOT NULL CHECK (serial > 0),
    manifest jsonb NOT NULL CHECK (jsonb_typeof(manifest)='object'),
    envelope bytea NOT NULL CHECK (octet_length(envelope) BETWEEN 1 AND 67113036),
    active boolean NOT NULL DEFAULT false,
    imported_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (kind,channel,serial),
    UNIQUE (kind,channel,version)
);
CREATE UNIQUE INDEX installed_update_active ON installed_update_packages(kind,channel) WHERE active;
ALTER TABLE advisory_datasets ADD COLUMN signed_update_manifest jsonb CHECK (jsonb_typeof(signed_update_manifest)='object');
