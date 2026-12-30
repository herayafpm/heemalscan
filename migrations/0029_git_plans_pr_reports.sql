ALTER TABLE notifications
    ADD COLUMN git_finding_id uuid REFERENCES git_repository_findings ON DELETE CASCADE;
CREATE INDEX notifications_git_finding ON notifications (git_finding_id, created_at DESC)
    WHERE git_finding_id IS NOT NULL;

ALTER TABLE git_remediation_plans
    ADD COLUMN verification_requested_at timestamptz;

CREATE TABLE git_pr_comments (
    scan_id uuid NOT NULL REFERENCES git_pr_reports (scan_id) ON DELETE CASCADE,
    ordinal integer NOT NULL CHECK (ordinal >= 0),
    comment_id bigint NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (scan_id, ordinal)
);
