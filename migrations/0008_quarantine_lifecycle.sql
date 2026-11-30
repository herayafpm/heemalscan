ALTER TABLE quarantine_actions
    ADD COLUMN lease_id uuid,
    ADD COLUMN lease_expires_at timestamptz,
    ADD COLUMN whitelist_expires_at timestamptz,
    ADD COLUMN completed_at timestamptz,
    ADD COLUMN result_reason text;

CREATE UNIQUE INDEX quarantine_one_live_action ON quarantine_actions(item_id)
    WHERE status IN ('pending','running');
CREATE INDEX quarantine_command_queue ON quarantine_actions(created_at,id)
    WHERE status IN ('pending','running');
CREATE INDEX quarantine_item_history ON quarantine_items(created_at DESC,id DESC);
CREATE INDEX quarantine_action_history ON quarantine_actions(item_id,created_at DESC,id DESC);
CREATE INDEX whitelist_history ON whitelist_entries(created_at DESC,id DESC);
