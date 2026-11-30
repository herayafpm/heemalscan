ALTER TABLE users ADD COLUMN last_totp_counter bigint CHECK (last_totp_counter >= 0);

CREATE TABLE account_setup_tokens (
    token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    login text,
    role_code text NOT NULL REFERENCES roles,
    issued_by uuid REFERENCES users,
    mfa_ciphertext bytea,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
    consumed_at timestamptz,
    CHECK ((issued_by IS NULL AND login IS NULL AND role_code = 'admin')
        OR (issued_by IS NOT NULL AND login IS NOT NULL)),
    CHECK (consumed_at IS NULL OR mfa_ciphertext IS NULL)
);
CREATE INDEX account_setup_expiry ON account_setup_tokens (expires_at);

CREATE TABLE login_challenges (
    token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    attempts smallint NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 6),
    expires_at timestamptz NOT NULL
);
CREATE INDEX login_challenge_expiry ON login_challenges (expires_at);

CREATE TABLE recovery_codes (
    user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    code_hash bytea NOT NULL CHECK (octet_length(code_hash) = 32),
    PRIMARY KEY (user_id, code_hash)
);

CREATE TABLE sessions (
    token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    expires_at timestamptz NOT NULL
);
CREATE INDEX sessions_user ON sessions (user_id);
CREATE INDEX sessions_expiry ON sessions (expires_at);

CREATE TABLE auth_rate_limits (
    subject_hash bytea PRIMARY KEY CHECK (octet_length(subject_hash) = 32),
    attempts integer NOT NULL CHECK (attempts > 0),
    expires_at timestamptz NOT NULL
);
CREATE INDEX auth_rate_limit_expiry ON auth_rate_limits (expires_at);
