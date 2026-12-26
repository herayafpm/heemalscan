CREATE TABLE backup_verifications (
    destination text PRIMARY KEY CHECK (char_length(destination) BETWEEN 1 AND 512),
    verified_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    receipt jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(receipt) = 'object')
);
