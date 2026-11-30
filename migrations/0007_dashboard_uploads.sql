CREATE TABLE dashboard_upload_targets (
    owner_id uuid PRIMARY KEY REFERENCES users,
    target_id uuid NOT NULL UNIQUE REFERENCES targets,
    UNIQUE (owner_id, target_id)
);

CREATE TABLE dashboard_uploads (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id uuid NOT NULL,
    target_id uuid NOT NULL,
    job_id uuid UNIQUE,
    filename text NOT NULL CHECK (octet_length(filename) BETWEEN 1 AND 180),
    bytes_reserved bigint NOT NULL CHECK (bytes_reserved BETWEEN 0 AND 2147483648),
    size_bytes bigint CHECK (size_bytes BETWEEN 0 AND bytes_reserved),
    sha256 bytea CHECK (octet_length(sha256) = 32),
    result jsonb CHECK (jsonb_typeof(result) = 'object'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT (clock_timestamp() + interval '24 hours'),
    FOREIGN KEY (owner_id, target_id) REFERENCES dashboard_upload_targets(owner_id, target_id),
    FOREIGN KEY (job_id, target_id) REFERENCES jobs(id, target_id),
    CHECK (job_id IS NULL OR job_id = id),
    CHECK ((job_id IS NULL AND size_bytes IS NULL AND sha256 IS NULL AND result IS NULL AND bytes_reserved > 0)
        OR (job_id IS NOT NULL AND size_bytes IS NOT NULL AND sha256 IS NOT NULL AND size_bytes = bytes_reserved))
);

CREATE INDEX dashboard_upload_owner_history ON dashboard_uploads(owner_id,created_at DESC,id DESC) WHERE job_id IS NOT NULL;
CREATE INDEX dashboard_upload_expiry ON dashboard_uploads(expires_at) WHERE job_id IS NOT NULL;
CREATE INDEX dashboard_upload_unfinished ON dashboard_uploads(created_at) WHERE job_id IS NULL;
