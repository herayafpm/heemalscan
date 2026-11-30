-- A standalone installation can be configured before its enrollment identity exists.
ALTER TABLE configuration_revisions ALTER COLUMN installation_id DROP NOT NULL;
DROP INDEX config_global_revision;
CREATE UNIQUE INDEX config_global_revision ON configuration_revisions (revision)
    WHERE agent_id IS NULL AND target_id IS NULL;

CREATE INDEX audit_event_page ON audit_events (created_at DESC, id DESC);
