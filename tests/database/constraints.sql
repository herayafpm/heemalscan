\set ON_ERROR_STOP on
BEGIN;
SET LOCAL search_path TO heemalscan, pg_catalog;

DO $$
DECLARE
    installation uuid;
    agent uuid;
    first_target uuid;
    second_target uuid;
    first_policy uuid;
    first_job uuid;
    finding uuid;
    retained_occurrence uuid;
    event uuid := gen_random_uuid();
    digest bytea := decode(repeat('aa', 32), 'hex');
BEGIN
    IF (SELECT count(*) FROM roles WHERE code IN ('admin', 'operator', 'viewer')) <> 3 THEN
        RAISE EXCEPTION 'Built-in roles missing';
    END IF;

    INSERT INTO installations (public_key) VALUES (digest) RETURNING id INTO installation;
    BEGIN
        INSERT INTO installations (public_key) VALUES (decode(repeat('bb', 32), 'hex'));
        RAISE EXCEPTION 'Second installation was allowed';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;

    INSERT INTO agents (installation_id, name, version) VALUES (installation, 'Agent test', 'test')
        RETURNING id INTO agent;
    INSERT INTO targets (agent_id, name, kind, root_path) VALUES (agent, 'First', 'directory', '/srv/first')
        RETURNING id INTO first_target;
    INSERT INTO targets (agent_id, name, kind, root_path) VALUES (agent, 'Second', 'project', '/srv/second')
        RETURNING id INTO second_target;
    INSERT INTO policies (target_id, revision) VALUES (first_target, 1) RETURNING id INTO first_policy;

    INSERT INTO jobs (target_id, policy_id, trigger, profile) VALUES (first_target, first_policy, 'manual', 'quick')
        RETURNING id INTO first_job;
    BEGIN
        INSERT INTO jobs (target_id, policy_id, trigger, profile) VALUES (second_target, first_policy, 'manual', 'quick');
        RAISE EXCEPTION 'Cross-target policy was allowed';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    BEGIN
        UPDATE jobs SET status = 'completed' WHERE id = first_job;
        RAISE EXCEPTION 'Completed job without finish time was allowed';
    EXCEPTION WHEN check_violation THEN NULL;
    END;

    INSERT INTO findings (target_id, fingerprint, category, severity, confidence)
        VALUES (first_target, digest, 'malware', 'high', 'high') RETURNING id INTO finding;
    BEGIN
        INSERT INTO quarantine_items (target_id, finding_id, object_id, original_relative_path, sha256, size_bytes, status)
            VALUES (second_target, finding, gen_random_uuid(), 'sample.txt', digest, 1, 'pending');
        RAISE EXCEPTION 'Cross-target quarantine was allowed';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;

    INSERT INTO job_attempts (job_id, attempt, lease_token_hash, lease_expires_at)
        VALUES (first_job, 1, digest, now() + interval '1 minute');
    INSERT INTO finding_occurrences (finding_id, target_id, job_id, redacted_evidence)
        VALUES (finding, first_target, first_job, '{"rule":"test"}') RETURNING id INTO retained_occurrence;
    DELETE FROM jobs WHERE id = first_job;
    IF NOT EXISTS (
        SELECT 1 FROM finding_occurrences
        WHERE id = retained_occurrence AND job_id IS NULL AND target_id = first_target
            AND redacted_evidence = '{"rule":"test"}'
    ) OR EXISTS (SELECT 1 FROM job_attempts WHERE job_id = first_job) THEN
        RAISE EXCEPTION 'Removing old job history affected finding retention';
    END IF;

    INSERT INTO agent_event_receipts (agent_id, event_id, sequence, payload_hash)
        VALUES (agent, event, 4, digest);
    BEGIN
        INSERT INTO agent_event_receipts (agent_id, event_id, sequence, payload_hash)
            VALUES (agent, event, 5, digest);
        RAISE EXCEPTION 'Duplicate agent event was allowed';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;

    INSERT INTO idempotency_records (actor_scope, operation, key_hash, request_hash, response_status, response_body, expires_at)
        VALUES ('user:test', 'scan', digest, digest, 202, '{}', now() + interval '1 day');
    BEGIN
        INSERT INTO idempotency_records (actor_scope, operation, key_hash, request_hash, response_status, response_body, expires_at)
            VALUES ('user:test', 'scan', digest, digest, 202, '{}', now() + interval '1 day');
        RAISE EXCEPTION 'Duplicate idempotency key was allowed';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
END $$;

ROLLBACK;
