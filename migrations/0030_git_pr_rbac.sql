ALTER TABLE git_repositories
    ADD COLUMN pr_provider text NOT NULL DEFAULT 'auto'
        CHECK (pr_provider IN ('auto', 'github', 'gitlab', 'bitbucket_cloud', 'bitbucket_server'));

CREATE TABLE git_repository_grants (
    repository_id uuid NOT NULL REFERENCES git_repositories ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    capability text NOT NULL CHECK (capability IN ('read', 'triage')),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (repository_id, user_id)
);
CREATE INDEX git_repository_grants_user ON git_repository_grants (user_id, capability);

DROP TABLE git_pr_comments;

CREATE TABLE git_pr_inline_comments (
    repository_id uuid NOT NULL REFERENCES git_repositories ON DELETE CASCADE,
    finding_key text NOT NULL CHECK (length(finding_key) BETWEEN 1 AND 128),
    comment_id bigint NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (repository_id, finding_key)
);
