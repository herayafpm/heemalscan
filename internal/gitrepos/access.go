package gitrepos

import (
	"context"
	"errors"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
)

type gitRowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func authorizeGitRepo(ctx context.Context, q gitRowQuerier, actor auth.Principal, repoID string, triage bool) error {
	if !agentlink.IDPattern.MatchString(repoID) {
		return ErrInvalid
	}
	var allowed bool
	var err error
	switch actor.Role {
	case auth.Admin:
		err = q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.users
			WHERE id=$1 AND role_code='admin' AND disabled_at IS NULL)`, actor.UserID).Scan(&allowed)
	case auth.Operator:
		if triage {
			err = q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.users u
				JOIN heemalscan.git_repository_grants g ON g.user_id=u.id
				WHERE u.id=$1 AND u.role_code='operator' AND u.disabled_at IS NULL
				  AND g.repository_id=$2 AND g.capability='triage')`, actor.UserID, repoID).Scan(&allowed)
		} else {
			err = q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.users u
				JOIN heemalscan.git_repository_grants g ON g.user_id=u.id
				WHERE u.id=$1 AND u.role_code='operator' AND u.disabled_at IS NULL
				  AND g.repository_id=$2 AND g.capability IN ('read','triage'))`, actor.UserID, repoID).Scan(&allowed)
		}
	default:
		return ErrForbidden
	}
	if err != nil {
		return err
	}
	if !allowed {
		return ErrForbidden
	}
	return nil
}

func gitFindingRepository(ctx context.Context, q gitRowQuerier, findingID string) (string, error) {
	var repoID string
	err := q.QueryRow(ctx, `SELECT repository_id::text FROM heemalscan.git_repository_findings WHERE id=$1`, findingID).Scan(&repoID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return repoID, err
}

func gitOperatorActive(ctx context.Context, q gitRowQuerier, userID string) error {
	var active bool
	if err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.users
		WHERE id=$1 AND disabled_at IS NULL AND role_code IN ('admin','operator'))`, userID).Scan(&active); err != nil {
		return err
	}
	if !active {
		return ErrForbidden
	}
	return nil
}

func (s *Service) ListGitGrants(ctx context.Context, actor auth.Principal, repositoryID string) (GitGrantList, error) {
	if err := requireAdmin(actor); err != nil {
		return GitGrantList{}, err
	}
	if !agentlink.IDPattern.MatchString(repositoryID) {
		return GitGrantList{}, ErrInvalid
	}
	var exists bool
	if err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.git_repositories WHERE id=$1)`, repositoryID).Scan(&exists); err != nil {
		return GitGrantList{}, err
	}
	if !exists {
		return GitGrantList{}, ErrNotFound
	}
	rows, err := s.db.Query(ctx, `SELECT u.id::text,u.login,u.role_code,COALESCE(g.capability,'')
		FROM heemalscan.users u
		LEFT JOIN heemalscan.git_repository_grants g ON g.user_id=u.id AND g.repository_id=$1
		WHERE u.disabled_at IS NULL AND u.role_code='operator'
		ORDER BY u.login,u.id`, repositoryID)
	if err != nil {
		return GitGrantList{}, err
	}
	defer rows.Close()
	out := GitGrantList{Items: []GitGrant{}}
	for rows.Next() {
		var item GitGrant
		if err := rows.Scan(&item.UserID, &item.Login, &item.Role, &item.Capability); err != nil {
			return GitGrantList{}, err
		}
		out.Items = append(out.Items, item)
	}
	return out, rows.Err()
}

func (s *Service) SetGitGrants(ctx context.Context, actor auth.Principal, repositoryID string, request UpdateGitGrantsRequest, correlation string) (GitGrantList, error) {
	if err := requireAdmin(actor); err != nil {
		return GitGrantList{}, err
	}
	if !agentlink.IDPattern.MatchString(repositoryID) || len(request.Items) > 100 {
		return GitGrantList{}, ErrInvalid
	}
	seen := map[string]bool{}
	for _, item := range request.Items {
		if !agentlink.IDPattern.MatchString(item.UserID) || seen[item.UserID] ||
			(item.Capability != "" && item.Capability != "read" && item.Capability != "triage") {
			return GitGrantList{}, ErrInvalid
		}
		seen[item.UserID] = true
	}
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := activeAdmin(ctx, tx, actor); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.git_repositories
			WHERE id=$1 AND disabled_at IS NULL)`, repositoryID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		if _, err := tx.Exec(ctx, `DELETE FROM heemalscan.git_repository_grants WHERE repository_id=$1`, repositoryID); err != nil {
			return err
		}
		for _, item := range request.Items {
			if item.Capability == "" {
				continue
			}
			var valid bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.users
				WHERE id=$1 AND role_code='operator' AND disabled_at IS NULL)`, item.UserID).Scan(&valid); err != nil {
				return err
			}
			if !valid {
				return ErrInvalid
			}
			if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.git_repository_grants
				(repository_id,user_id,capability) VALUES($1,$2,$3)`, repositoryID, item.UserID, item.Capability); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO heemalscan.audit_events
			(correlation_id,actor_id,action,object_type,object_id,outcome)
			VALUES($1,$2,'git.grants.updated','git_repository',$3,'success')`,
			correlation, actor.UserID, repositoryID)
		return err
	})
	if err != nil {
		return GitGrantList{}, err
	}
	return s.ListGitGrants(ctx, actor, repositoryID)
}

type GitFindingOccurrence struct {
	ID         string    `json:"id"`
	ScanID     string    `json:"scan_id"`
	ScanRef    string    `json:"scan_ref"`
	ScanStatus string    `json:"scan_status"`
	CommitSHA  string    `json:"commit_sha,omitempty"`
	Path       string    `json:"path"`
	Line       int       `json:"line"`
	OccurredAt time.Time `json:"occurred_at"`
}

type GitFindingOccurrenceList struct {
	Items  []GitFindingOccurrence `json:"items"`
	Total  int                    `json:"total"`
	Limit  int                    `json:"limit"`
	Offset int                    `json:"offset"`
}

func (s *Service) ListGitFindingOccurrences(ctx context.Context, actor auth.Principal, findingID string, limit, offset int) (GitFindingOccurrenceList, error) {
	out := GitFindingOccurrenceList{Items: []GitFindingOccurrence{}, Limit: limit, Offset: offset}
	if limit == 0 {
		limit = 20
	}
	if limit < 1 || limit > 100 || offset < 0 || !agentlink.IDPattern.MatchString(findingID) {
		return out, ErrInvalid
	}
	repoID, err := gitFindingRepository(ctx, s.db, findingID)
	if err != nil {
		return out, err
	}
	if err := authorizeGitRepo(ctx, s.db, actor, repoID, false); err != nil {
		return out, err
	}
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM heemalscan.git_finding_occurrences WHERE finding_id=$1`, findingID).Scan(&out.Total); err != nil {
		return out, err
	}
	rows, err := s.db.Query(ctx, `SELECT o.id::text,o.scan_id::text,COALESCE(NULLIF(s.ref,''),''),s.status,
		o.commit_sha,o.path,o.line,o.occurred_at
		FROM heemalscan.git_finding_occurrences o JOIN heemalscan.git_repository_scans s ON s.id=o.scan_id
		WHERE o.finding_id=$1 ORDER BY o.occurred_at DESC,o.id DESC LIMIT $2 OFFSET $3`,
		findingID, limit, offset)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var item GitFindingOccurrence
		if err := rows.Scan(&item.ID, &item.ScanID, &item.ScanRef, &item.ScanStatus,
			&item.CommitSHA, &item.Path, &item.Line, &item.OccurredAt); err != nil {
			return out, err
		}
		out.Items = append(out.Items, item)
	}
	return out, rows.Err()
}

func (s *Service) gitFindingAccessFilter(ctx context.Context, actor auth.Principal, alias string, args *[]any) (string, error) {
	switch actor.Role {
	case auth.Admin:
		return "true", nil
	case auth.Operator:
		if err := gitOperatorActive(ctx, s.db, actor.UserID); err != nil {
			return "", err
		}
		*args = append(*args, actor.UserID)
		placeholder := "$" + itoaArg(len(*args))
		return alias + ".repository_id IN (SELECT g.repository_id FROM heemalscan.git_repository_grants g WHERE g.user_id=" + placeholder + ")", nil
	default:
		return "", ErrForbidden
	}
}
