CREATE TABLE installations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    singleton boolean NOT NULL UNIQUE DEFAULT true CHECK (singleton),
    public_key bytea NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE roles (
    code text PRIMARY KEY CHECK (code IN ('admin', 'operator', 'viewer'))
);
INSERT INTO roles (code) VALUES ('admin'), ('operator'), ('viewer');

CREATE TABLE users (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    login text NOT NULL CHECK (btrim(login) <> ''),
    password_hash text NOT NULL CHECK (password_hash <> ''),
    role_code text NOT NULL REFERENCES roles,
    mfa_ciphertext bytea,
    disabled_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_login_lower ON users (lower(login));

CREATE TABLE agents (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    installation_id uuid NOT NULL REFERENCES installations,
    name text NOT NULL CHECK (btrim(name) <> ''),
    version text NOT NULL,
    capabilities text[] NOT NULL DEFAULT '{}',
    last_heartbeat_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE agent_certificates (
    fingerprint bytea PRIMARY KEY CHECK (octet_length(fingerprint) = 32),
    agent_id uuid NOT NULL REFERENCES agents,
    valid_from timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > valid_from),
    revoked_at timestamptz
);
CREATE INDEX agent_certificates_agent ON agent_certificates (agent_id);

CREATE TABLE agent_enrollment_tokens (
    token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    installation_id uuid NOT NULL REFERENCES installations,
    created_by uuid NOT NULL REFERENCES users,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
    consumed_at timestamptz
);

CREATE TABLE agent_event_receipts (
    agent_id uuid NOT NULL REFERENCES agents,
    event_id uuid NOT NULL,
    sequence bigint NOT NULL CHECK (sequence >= 0),
    payload_hash bytea NOT NULL CHECK (octet_length(payload_hash) = 32),
    acknowledged_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, event_id)
);

CREATE TABLE targets (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_id uuid REFERENCES agents,
    name text NOT NULL CHECK (btrim(name) <> ''),
    kind text NOT NULL CHECK (kind IN ('directory', 'project', 'dashboard_upload')),
    root_path text,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'disabled')),
    version integer NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (
        (kind = 'dashboard_upload' AND agent_id IS NULL AND root_path IS NULL)
        OR (kind IN ('directory', 'project') AND agent_id IS NOT NULL AND root_path IS NOT NULL AND left(root_path, 1) = '/')
    )
);
CREATE UNIQUE INDEX targets_agent_root ON targets (agent_id, root_path) WHERE agent_id IS NOT NULL;

CREATE TABLE target_grants (
    user_id uuid NOT NULL REFERENCES users,
    target_id uuid NOT NULL REFERENCES targets,
    capability text NOT NULL CHECK (capability IN ('read', 'scan', 'triage', 'restore', 'whitelist', 'delete_quarantine', 'download_quarantine')),
    PRIMARY KEY (user_id, target_id, capability)
);

CREATE TABLE configuration_revisions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    installation_id uuid NOT NULL REFERENCES installations,
    agent_id uuid REFERENCES agents,
    target_id uuid REFERENCES targets,
    revision integer NOT NULL CHECK (revision > 0),
    settings jsonb NOT NULL CHECK (jsonb_typeof(settings) = 'object'),
    created_by uuid REFERENCES users,
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (num_nonnulls(agent_id, target_id) <= 1),
    UNIQUE (id, target_id)
);
CREATE UNIQUE INDEX config_global_revision ON configuration_revisions (installation_id, revision) WHERE agent_id IS NULL AND target_id IS NULL;
CREATE UNIQUE INDEX config_agent_revision ON configuration_revisions (agent_id, revision) WHERE agent_id IS NOT NULL;
CREATE UNIQUE INDEX config_target_revision ON configuration_revisions (target_id, revision) WHERE target_id IS NOT NULL;

CREATE TABLE policies (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id uuid NOT NULL REFERENCES targets,
    revision integer NOT NULL CHECK (revision > 0),
    mode text NOT NULL DEFAULT 'observe' CHECK (mode IN ('observe', 'protect')),
    actions jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(actions) = 'object'),
    created_by uuid REFERENCES users,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (target_id, revision),
    UNIQUE (id, target_id)
);
CREATE TABLE exclusions (
    policy_id uuid NOT NULL REFERENCES policies,
    relative_path text NOT NULL CHECK (relative_path <> '' AND left(relative_path, 1) <> '/'),
    reason text NOT NULL CHECK (btrim(reason) <> ''),
    PRIMARY KEY (policy_id, relative_path)
);

CREATE TABLE jobs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id uuid NOT NULL REFERENCES targets,
    policy_id uuid,
    trigger text NOT NULL CHECK (trigger IN ('manual', 'scheduled', 'filesystem', 'reconciliation', 'upload', 'verification')),
    profile text NOT NULL CHECK (profile IN ('quick', 'full')),
    status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed', 'canceled')),
    priority smallint NOT NULL DEFAULT 0,
    coverage jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(coverage) = 'object'),
    requested_by uuid REFERENCES users,
    cancel_requested_at timestamptz,
    available_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    FOREIGN KEY (policy_id, target_id) REFERENCES policies (id, target_id),
    CHECK ((status IN ('completed', 'partial', 'failed', 'canceled')) = (finished_at IS NOT NULL)),
    UNIQUE (id, target_id)
);
CREATE INDEX jobs_claim ON jobs (target_id, priority DESC, available_at) WHERE status = 'queued';

CREATE TABLE job_attempts (
    job_id uuid NOT NULL REFERENCES jobs ON DELETE CASCADE,
    attempt integer NOT NULL CHECK (attempt > 0),
    lease_token_hash bytea NOT NULL UNIQUE CHECK (octet_length(lease_token_hash) = 32),
    lease_expires_at timestamptz NOT NULL,
    error_code text,
    started_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    CHECK (lease_expires_at > started_at),
    PRIMARY KEY (job_id, attempt)
);
CREATE UNIQUE INDEX job_attempt_active ON job_attempts (job_id) WHERE finished_at IS NULL;

CREATE TABLE idempotency_records (
    actor_scope text NOT NULL CHECK (actor_scope <> ''),
    operation text NOT NULL CHECK (operation <> ''),
    key_hash bytea NOT NULL CHECK (octet_length(key_hash) = 32),
    request_hash bytea NOT NULL CHECK (octet_length(request_hash) = 32),
    response_status smallint NOT NULL CHECK (response_status BETWEEN 200 AND 299),
    response_body jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
    PRIMARY KEY (actor_scope, operation, key_hash)
);
CREATE INDEX idempotency_expiry ON idempotency_records (expires_at);

CREATE TABLE rule_sets (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL UNIQUE CHECK (btrim(name) <> '')
);
CREATE TABLE rule_versions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_set_id uuid NOT NULL REFERENCES rule_sets,
    version text NOT NULL,
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    key_id text NOT NULL,
    signature bytea NOT NULL,
    provenance text NOT NULL,
    status text NOT NULL CHECK (status IN ('staged', 'active', 'retired', 'rejected')),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (rule_set_id, version)
);
CREATE UNIQUE INDEX rule_version_active ON rule_versions (rule_set_id) WHERE status = 'active';

CREATE TABLE file_observations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id uuid NOT NULL REFERENCES jobs ON DELETE CASCADE,
    relative_path text NOT NULL CHECK (relative_path <> '' AND left(relative_path, 1) <> '/'),
    sha256 bytea CHECK (octet_length(sha256) = 32),
    size_bytes bigint CHECK (size_bytes >= 0),
    detector_id text NOT NULL,
    rule_version_id uuid REFERENCES rule_versions,
    status text NOT NULL CHECK (status IN ('checked', 'skipped', 'unsupported', 'error', 'changed_during_scan', 'missing')),
    observed_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (job_id, relative_path, detector_id)
);

CREATE TABLE findings (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id uuid NOT NULL REFERENCES targets,
    fingerprint bytea NOT NULL CHECK (octet_length(fingerprint) = 32),
    category text NOT NULL CHECK (category IN ('malware', 'backdoor', 'secret', 'vulnerability', 'configuration', 'suspicious')),
    severity text NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    confidence text NOT NULL CHECK (confidence IN ('low', 'medium', 'high')),
    status text NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'reviewed', 'ignored', 'contained', 'not_observed')),
    version integer NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (target_id, fingerprint),
    UNIQUE (id, target_id)
);

CREATE TABLE finding_occurrences (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id uuid NOT NULL,
    target_id uuid NOT NULL,
    job_id uuid,
    rule_version_id uuid REFERENCES rule_versions,
    redacted_evidence jsonb NOT NULL CHECK (jsonb_typeof(redacted_evidence) = 'object'),
    occurred_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (finding_id, target_id) REFERENCES findings (id, target_id),
    FOREIGN KEY (job_id, target_id) REFERENCES jobs (id, target_id) ON DELETE SET NULL (job_id)
);
CREATE INDEX occurrences_finding ON finding_occurrences (finding_id, occurred_at DESC);

CREATE TABLE quarantine_items (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id uuid NOT NULL REFERENCES targets,
    finding_id uuid,
    object_id uuid NOT NULL UNIQUE,
    original_relative_path text NOT NULL CHECK (original_relative_path <> '' AND left(original_relative_path, 1) <> '/'),
    sha256 bytea NOT NULL CHECK (octet_length(sha256) = 32),
    size_bytes bigint NOT NULL CHECK (size_bytes >= 0),
    metadata jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(metadata) = 'object'),
    status text NOT NULL CHECK (status IN ('pending', 'quarantined', 'partial', 'failed', 'restored', 'deleted')),
    version integer NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (finding_id, target_id) REFERENCES findings (id, target_id)
);
CREATE INDEX quarantine_target ON quarantine_items (target_id, status);

CREATE TABLE quarantine_actions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    item_id uuid NOT NULL REFERENCES quarantine_items,
    actor_id uuid REFERENCES users,
    action text NOT NULL CHECK (action IN ('quarantine', 'restore', 'restore_with_whitelist', 'delete')),
    reason text NOT NULL CHECK (btrim(reason) <> ''),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'succeeded', 'partial', 'failed')),
    expected_item_version integer NOT NULL CHECK (expected_item_version > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (action = 'quarantine' OR actor_id IS NOT NULL)
);

CREATE TABLE whitelist_entries (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id uuid NOT NULL REFERENCES targets,
    sha256 bytea NOT NULL CHECK (octet_length(sha256) = 32),
    created_by uuid NOT NULL REFERENCES users,
    reason text NOT NULL CHECK (btrim(reason) <> ''),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz CHECK (expires_at > created_at),
    revoked_at timestamptz
);
CREATE INDEX whitelist_target_digest ON whitelist_entries (target_id, sha256) WHERE revoked_at IS NULL;

CREATE TABLE component_snapshots (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id uuid NOT NULL REFERENCES targets,
    coverage text NOT NULL CHECK (coverage IN ('complete', 'partial', 'failed')),
    observed_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (id, target_id)
);
CREATE INDEX component_snapshots_target ON component_snapshots (target_id, observed_at DESC);

CREATE TABLE components (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    snapshot_id uuid NOT NULL,
    target_id uuid NOT NULL,
    ecosystem text NOT NULL CHECK (ecosystem <> ''),
    package_name text NOT NULL CHECK (package_name <> ''),
    version text NOT NULL CHECK (version <> ''),
    evidence_source text NOT NULL CHECK (evidence_source IN ('declared', 'installed', 'running')),
    evidence_location text NOT NULL,
    dependency_kind text NOT NULL CHECK (dependency_kind IN ('direct', 'transitive', 'unknown', 'runtime')),
    FOREIGN KEY (snapshot_id, target_id) REFERENCES component_snapshots (id, target_id),
    UNIQUE (snapshot_id, ecosystem, package_name, version, evidence_source, evidence_location),
    UNIQUE (id, target_id)
);
CREATE INDEX components_package_version ON components (ecosystem, package_name, version);

CREATE TABLE advisory_sources (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL UNIQUE CHECK (name <> ''),
    checkpoint text,
    last_success_at timestamptz
);
CREATE TABLE advisory_revisions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    source_id uuid NOT NULL REFERENCES advisory_sources,
    external_id text NOT NULL CHECK (external_id <> ''),
    source_revision text NOT NULL CHECK (source_revision <> ''),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    aliases text[] NOT NULL DEFAULT '{}',
    affected jsonb NOT NULL CHECK (jsonb_typeof(affected) = 'array'),
    withdrawn_at timestamptz,
    imported_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (source_id, external_id, source_revision)
);
CREATE TABLE vulnerability_matches (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id uuid NOT NULL,
    component_id uuid NOT NULL,
    advisory_revision_id uuid NOT NULL REFERENCES advisory_revisions,
    finding_id uuid NOT NULL,
    applicability text NOT NULL CHECK (applicability IN ('affected', 'unknown', 'not_affected')),
    redacted_evidence jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(redacted_evidence) = 'object'),
    FOREIGN KEY (component_id, target_id) REFERENCES components (id, target_id),
    FOREIGN KEY (finding_id, target_id) REFERENCES findings (id, target_id),
    UNIQUE (component_id, advisory_revision_id)
);

CREATE TABLE remediation_plans (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id uuid NOT NULL UNIQUE REFERENCES findings,
    owner_id uuid REFERENCES users,
    status text NOT NULL CHECK (status IN ('needs_review', 'planned', 'mitigated', 'risk_accepted', 'awaiting_verification', 'verified_fixed')),
    reason text,
    due_at timestamptz,
    risk_expires_at timestamptz,
    verified_at timestamptz,
    version integer NOT NULL DEFAULT 1 CHECK (version > 0),
    CHECK (status <> 'risk_accepted' OR (risk_expires_at IS NOT NULL AND reason IS NOT NULL AND btrim(reason) <> '')),
    CHECK (status <> 'verified_fixed' OR verified_at IS NOT NULL)
);

CREATE TABLE licenses (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    installation_id uuid NOT NULL REFERENCES installations,
    issuer_license_id uuid NOT NULL,
    plan text NOT NULL CHECK (plan IN ('trial', 'subscription', 'perpetual')),
    status text NOT NULL CHECK (status IN ('active', 'expired', 'revoked', 'invalid')),
    key_id text NOT NULL CHECK (key_id <> ''),
    signed_payload bytea NOT NULL,
    signature bytea NOT NULL CHECK (octet_length(signature) = 64),
    max_agents integer NOT NULL CHECK (max_agents >= 0),
    features text[] NOT NULL DEFAULT '{}',
    valid_from timestamptz NOT NULL,
    expires_at timestamptz CHECK (expires_at > valid_from),
    updates_until timestamptz,
    imported_at timestamptz NOT NULL DEFAULT now(),
    CHECK (plan = 'perpetual' OR expires_at IS NOT NULL),
    UNIQUE (installation_id, issuer_license_id, signature)
);
CREATE UNIQUE INDEX licenses_active ON licenses (installation_id) WHERE status = 'active';
CREATE TABLE license_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    license_id uuid NOT NULL REFERENCES licenses,
    kind text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE audit_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    correlation_id uuid NOT NULL,
    actor_id uuid REFERENCES users,
    agent_id uuid REFERENCES agents,
    action text NOT NULL,
    object_type text NOT NULL,
    object_id uuid,
    outcome text NOT NULL,
    redacted_details jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(redacted_details) = 'object'),
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (num_nonnulls(actor_id, agent_id) <= 1)
);
CREATE INDEX audit_events_created ON audit_events (created_at DESC);

CREATE TABLE notifications (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES users,
    dedup_key text NOT NULL,
    kind text NOT NULL,
    finding_id uuid REFERENCES findings,
    created_at timestamptz NOT NULL DEFAULT now(),
    read_at timestamptz,
    UNIQUE (user_id, dedup_key)
);
