ALTER TABLE licenses ADD COLUMN issuer_revision bigint CHECK (issuer_revision > 0);
CREATE UNIQUE INDEX licenses_issuer_revision ON licenses(installation_id,issuer_license_id,issuer_revision);
ALTER TABLE licenses ADD UNIQUE (id,installation_id);

CREATE TABLE installation_license_state (
    installation_id uuid PRIMARY KEY REFERENCES installations,
    license_id uuid,
    max_clock timestamptz NOT NULL,
    clock_anomaly boolean NOT NULL DEFAULT false,
    status text NOT NULL DEFAULT 'unlicensed' CHECK (status IN ('unlicensed','active','expired','revoked','invalid')),
    remote_attempt_at timestamptz,
    remote_success_at timestamptz,
    remote_failed boolean NOT NULL DEFAULT false,
    FOREIGN KEY (license_id,installation_id) REFERENCES licenses(id,installation_id)
);

CREATE TABLE installation_license_revocations (
    installation_id uuid NOT NULL REFERENCES installations,
    issuer_license_id uuid NOT NULL,
    through_revision bigint NOT NULL CHECK (through_revision > 0),
    envelope bytea NOT NULL CHECK (octet_length(envelope) BETWEEN 1 AND 16384),
    PRIMARY KEY (installation_id,issuer_license_id,through_revision)
);

ALTER TABLE notifications ADD COLUMN installation_id uuid REFERENCES installations;
