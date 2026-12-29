CREATE TABLE git_credentials (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK (btrim(name) <> '' AND length(name) <= 128),
    kind text NOT NULL CHECK (kind IN ('token', 'ssh_key')),
    username text NOT NULL DEFAULT '' CHECK (length(username) <= 128),
    secret_ciphertext bytea NOT NULL CHECK (octet_length(secret_ciphertext) BETWEEN 28 AND 70000),
    last4 text NOT NULL DEFAULT '' CHECK (length(last4) <= 4),
    fingerprint text NOT NULL CHECK (fingerprint ~ '^[a-f0-9]{64}$'),
    created_by uuid REFERENCES users,
    created_at timestamptz NOT NULL DEFAULT now(),
    rotated_at timestamptz,
    revoked_at timestamptz,
    CHECK (kind <> 'token' OR length(last4) = 4)
);
CREATE UNIQUE INDEX git_credentials_active_name ON git_credentials (lower(name)) WHERE revoked_at IS NULL;
CREATE INDEX git_credentials_created ON git_credentials (created_at DESC);

CREATE TABLE git_repositories (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_id uuid NOT NULL REFERENCES agents ON DELETE RESTRICT,
    name text NOT NULL CHECK (btrim(name) <> '' AND length(name) <= 128),
    url text NOT NULL CHECK (length(url) <= 2048),
    normalized_url text NOT NULL CHECK (length(normalized_url) <= 2048),
    credential_id uuid REFERENCES git_credentials ON DELETE RESTRICT,
    default_branch text NOT NULL DEFAULT '' CHECK (length(default_branch) <= 255),
    created_by uuid REFERENCES users,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    disabled_at timestamptz,
    CHECK (updated_at >= created_at)
);
CREATE UNIQUE INDEX git_repositories_active_agent_name ON git_repositories (agent_id, lower(name)) WHERE disabled_at IS NULL;
CREATE UNIQUE INDEX git_repositories_active_agent_url ON git_repositories (agent_id, normalized_url) WHERE disabled_at IS NULL;
CREATE INDEX git_repositories_agent ON git_repositories (agent_id) WHERE disabled_at IS NULL;

CREATE TABLE git_agent_allowed_hosts (
    agent_id uuid NOT NULL REFERENCES agents ON DELETE CASCADE,
    host text NOT NULL CHECK (host = lower(host) AND length(host) BETWEEN 1 AND 253),
    created_by uuid REFERENCES users,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, host)
);
