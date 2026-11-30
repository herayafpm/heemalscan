ALTER TABLE targets
    ADD COLUMN validated_at timestamptz,
    ADD COLUMN validation_reason text CHECK (validation_reason IN
        ('path_unavailable','access_denied','sandbox_unavailable','disk_limit','worker_limit'));

CREATE INDEX targets_agent_state ON targets (agent_id,status);

DROP INDEX targets_agent_root;
CREATE UNIQUE INDEX targets_agent_root ON targets (agent_id,root_path)
    WHERE agent_id IS NOT NULL AND status <> 'disabled';
