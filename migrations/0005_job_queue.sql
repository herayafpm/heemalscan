ALTER TABLE jobs
    ADD COLUMN deadline_at timestamptz NOT NULL DEFAULT (now() + interval '24 hours'),
    ADD COLUMN max_attempts smallint NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 20),
    ADD COLUMN error_code text;

ALTER TABLE job_attempts
    ADD COLUMN files_processed bigint NOT NULL DEFAULT 0 CHECK (files_processed >= 0),
    ADD COLUMN reported_status text CHECK (reported_status IN ('completed','partial','failed','canceled'));

ALTER TABLE agent_event_receipts
    ADD COLUMN disposition text NOT NULL DEFAULT 'applied' CHECK (disposition IN ('applied','stale')),
    ADD UNIQUE (agent_id, sequence);

CREATE TABLE agent_scheduled_results (
    id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    agent_id uuid NOT NULL REFERENCES agents,
    event_id uuid NOT NULL,
    target_id uuid NOT NULL REFERENCES targets,
    schedule_id uuid NOT NULL,
    scheduled_at timestamptz NOT NULL,
    profile text NOT NULL CHECK (profile IN ('quick','full')),
    status text NOT NULL CHECK (status IN ('completed','partial','failed','canceled')),
    files_processed bigint NOT NULL CHECK (files_processed >= 0),
    error_code text,
    PRIMARY KEY (agent_id, schedule_id, scheduled_at),
    FOREIGN KEY (agent_id, event_id) REFERENCES agent_event_receipts(agent_id,event_id)
);

CREATE INDEX jobs_history_order ON jobs(created_at DESC,id DESC);
CREATE INDEX scheduled_history_order ON agent_scheduled_results(scheduled_at DESC,id DESC);
CREATE INDEX job_attempt_expiry ON job_attempts(lease_expires_at) WHERE finished_at IS NULL;
CREATE INDEX jobs_pending_deadline ON jobs(deadline_at) WHERE status IN ('queued','running');
