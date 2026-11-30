ALTER TABLE installations ADD COLUMN agent_ca_fingerprint bytea
    CHECK (octet_length(agent_ca_fingerprint) = 32);

ALTER TABLE agents
    ADD COLUMN heartbeat_sequence bigint NOT NULL DEFAULT -1 CHECK (heartbeat_sequence >= -1),
    ADD COLUMN heartbeat_health text CHECK (heartbeat_health IN ('online', 'degraded'));

ALTER TABLE agent_certificates
    ADD COLUMN certificate_der bytea,
    ADD COLUMN superseded_by bytea REFERENCES agent_certificates(fingerprint),
    ADD COLUMN overlap_until timestamptz,
    ADD CONSTRAINT agent_certificate_overlap CHECK (num_nonnulls(superseded_by, overlap_until) IN (0,2));
