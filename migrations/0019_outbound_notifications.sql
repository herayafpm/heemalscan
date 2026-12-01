CREATE TABLE notification_channels (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind text NOT NULL CHECK (kind IN ('webhook','email')),
    name text NOT NULL CHECK (btrim(name) <> '' AND char_length(name) <= 80),
    enabled boolean NOT NULL DEFAULT true,
    events text[] NOT NULL CHECK (cardinality(events) BETWEEN 1 AND 6
        AND events <@ ARRAY['finding','quarantine','agent','vulnerability','remediation','license']::text[]),
    min_severity text NOT NULL DEFAULT 'high' CHECK (min_severity IN ('medium','high','critical')),
    include_paths boolean NOT NULL DEFAULT false,
    settings jsonb NOT NULL CHECK (jsonb_typeof(settings) = 'object'),
    secret bytea NOT NULL CHECK (octet_length(secret) BETWEEN 1 AND 1024),
    version integer NOT NULL DEFAULT 1 CHECK (version > 0),
    created_by uuid NOT NULL REFERENCES users,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE notification_deliveries (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    channel_id uuid NOT NULL REFERENCES notification_channels ON DELETE CASCADE,
    event_key text NOT NULL CHECK (char_length(event_key) BETWEEN 1 AND 300),
    event text NOT NULL CHECK (char_length(event) BETWEEN 1 AND 64),
    severity text NOT NULL CHECK (severity IN ('medium','high','critical')),
    payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','sent','failed')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_error text NOT NULL DEFAULT '' CHECK (char_length(last_error) <= 64),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    sent_at timestamptz,
    UNIQUE (channel_id, event_key)
);
CREATE INDEX notification_deliveries_due ON notification_deliveries(next_attempt_at) WHERE status = 'pending';
CREATE INDEX notification_deliveries_recent ON notification_deliveries(created_at DESC, id DESC);

CREATE INDEX agent_scan_observations_findings_at ON agent_scan_observations(findings_at) WHERE findings_at IS NOT NULL;
CREATE INDEX findings_created ON findings(created_at);
CREATE INDEX quarantine_items_created ON quarantine_items(created_at);
CREATE INDEX notifications_created ON notifications(created_at);
