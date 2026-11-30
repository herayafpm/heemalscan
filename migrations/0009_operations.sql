ALTER TABLE agents ADD COLUMN heartbeat_metrics jsonb
    CHECK (heartbeat_metrics IS NULL OR jsonb_typeof(heartbeat_metrics) = 'object');

CREATE TABLE agent_scan_observations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id uuid NOT NULL REFERENCES targets,
    relative_path text NOT NULL,
    observed_at timestamptz NOT NULL,
    coverage text NOT NULL CHECK (coverage IN ('complete','partial','skipped','failed','missing')),
    reason text NOT NULL DEFAULT '',
    findings jsonb NOT NULL CHECK (jsonb_typeof(findings) = 'array'),
    findings_at timestamptz,
    UNIQUE (target_id, relative_path)
);
CREATE INDEX agent_scan_observation_history ON agent_scan_observations(observed_at DESC,id DESC)
    WHERE coverage NOT IN ('complete','missing') OR jsonb_array_length(findings)>0;
