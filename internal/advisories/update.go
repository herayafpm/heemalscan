package advisories

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
)

var entityTag = regexp.MustCompile(`^(?:W/)?"[!#-~]{1,256}"$`)

type fetchError struct {
	code  string
	delay time.Duration
}

func (e *fetchError) Error() string { return e.code }

func retryAfter(value string, now time.Time) time.Duration {
	if seconds, err := strconv.ParseUint(value, 10, 32); err == nil {
		return time.Duration(seconds) * time.Second
	}
	if date, err := http.ParseTime(value); err == nil && date.After(now) {
		return date.Sub(now)
	}
	return 0
}

func (s *Service) fetch(ctx context.Context, source Source, checkpoint string) (*stagedArchive, string, time.Time, error) {
	var zero time.Time
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source.URL, nil)
	if err != nil {
		return nil, "", zero, err
	}
	if checkpoint != "" {
		req.Header.Set("If-None-Match", checkpoint)
	}
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "HeemalScan advisory updater")
	res, err := s.client.Do(req)
	if err != nil {
		return nil, "", zero, &fetchError{code: "network_unavailable"}
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusNotModified:
		if checkpoint == "" {
			return nil, "", zero, &fetchError{code: "invalid_checkpoint"}
		}
		return nil, checkpoint, zero, nil
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return nil, "", zero, &fetchError{code: "upstream_limited", delay: retryAfter(res.Header.Get("Retry-After"), time.Now())}
	case http.StatusPartialContent:
		return nil, "", zero, &fetchError{code: "upstream_partial"}
	case http.StatusOK:
	default:
		return nil, "", zero, &fetchError{code: "upstream_response"}
	}
	if res.ContentLength > source.ArchiveLimit() {
		return nil, "", zero, ErrTooLarge
	}
	if res.Header.Get("Content-Range") != "" {
		return nil, "", zero, &fetchError{code: "upstream_partial"}
	}
	tag := res.Header.Get("ETag")
	if !entityTag.MatchString(tag) {
		tag = ""
	}
	now := time.Now().UTC()
	dataAt, err := http.ParseTime(res.Header.Get("Last-Modified"))
	if err != nil || dataAt.After(now) {
		dataAt = now
	}
	a, err := stageArchive(ctx, res.Body, source.ArchiveLimit())
	if err != nil {
		return nil, "", zero, err
	}
	if res.ContentLength >= 0 && a.size != res.ContentLength {
		a.close()
		return nil, "", zero, &fetchError{code: "upstream_partial"}
	}
	return a, tag, dataAt, nil
}

func nextCheck(interval time.Duration) time.Time {
	jitter := interval / 10
	if jitter > 0 {
		interval += time.Duration(rand.Int64N(int64(jitter)))
	}
	return time.Now().Add(interval)
}

func (s *Service) Run(ctx context.Context, report func(error)) {
	if !s.online {
		return
	}
	timer := time.NewTicker(30 * time.Second)
	defer timer.Stop()
	defer s.client.CloseIdleConnections()
	for ctx.Err() == nil {
		settings, err := s.policy(ctx)
		if err != nil {
			report(err)
		} else {
			for _, feed := range sources {
				if err := s.refresh(ctx, feed, settings); err != nil && ctx.Err() == nil {
					report(fmt.Errorf("%s: %w", feed.Name, err))
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}

func (s *Service) refresh(ctx context.Context, source Source, settings Settings) error {
	job, err := s.claim(ctx, source.Name, true)
	if err != nil || job == nil {
		return err
	}
	work, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	a, checkpoint, dataAt, err := s.fetch(work, source, job.checkpoint)
	next := nextCheck(settings.Interval)
	if err == nil && a == nil {
		tag, updateErr := s.db.Exec(work, `UPDATE heemalscan.advisory_sources SET last_success_at=clock_timestamp(),
			last_error=NULL,failure_count=0,next_check_at=$3,lease_id=NULL,lease_until=NULL
			WHERE id=$1 AND lease_id=$2 AND active_dataset_id IS NOT NULL AND lease_until>clock_timestamp()`, job.id, job.token, next)
		err = updateErr
		if err == nil && tag.RowsAffected() != 1 {
			err = &fetchError{code: "invalid_checkpoint"}
		}
	} else if err == nil {
		defer a.close()
		err = s.promote(work, *job, promotion{archive: a, source: source, dataAt: dataAt, checkpoint: checkpoint, nextCheck: next, correlation: agentlink.NewID()})
	}
	if err == nil {
		return nil
	}
	code, after := failure(err)
	retry := nextCheck(5 * time.Minute * time.Duration(1<<min(job.failures, 6)))
	if minimum := time.Now().Add(after); minimum.After(retry) {
		retry = minimum
	}
	save, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer done()
	_, saveErr := s.db.Exec(save, `UPDATE heemalscan.advisory_sources SET last_error=$3,failure_count=LEAST(failure_count+1,1000),
		next_check_at=$4,lease_id=NULL,lease_until=NULL WHERE id=$1 AND lease_id=$2`, job.id, job.token, code, retry)
	return errors.Join(err, saveErr)
}

func failure(err error) (string, time.Duration) {
	var fetched *fetchError
	switch {
	case errors.As(err, &fetched):
		return fetched.code, fetched.delay
	case errors.Is(err, ErrInvalid):
		return "invalid_archive", 0
	case errors.Is(err, ErrTooLarge):
		return "archive_too_large", 0
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "update_interrupted", 0
	default:
		return "update_failed", 0
	}
}

func (s *Service) Import(ctx context.Context, actor auth.Principal, correlation string, packageReader io.Reader) error {
	if actor.Role != auth.Admin {
		return ErrForbidden
	}
	select {
	case s.importing <- struct{}{}:
		defer func() { <-s.importing }()
	default:
		return ErrConflict
	}
	work, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	reader := contextReader{ctx: work, reader: packageReader}
	manifest, hash, err := readManifest(reader, s.key)
	if err != nil {
		return err
	}
	return s.importArchive(work, actor, correlation, reader, manifest, hash, nil, nil)
}

// ImportSignedUpdate uses the authenticated outer manifest and the existing OSV promotion.
func (s *Service) ImportSignedUpdate(ctx context.Context, actor auth.Principal, correlation string, archive io.Reader,
	manifest Manifest, hash []byte, raw []byte, entitlement func(context.Context, pgx.Tx) error) error {
	if actor.Role != auth.Admin {
		return ErrForbidden
	}
	if !manifest.valid() || len(hash) != 32 || len(raw) == 0 || entitlement == nil {
		return ErrInvalid
	}
	select {
	case s.importing <- struct{}{}:
		defer func() { <-s.importing }()
	default:
		return ErrConflict
	}
	work, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	return s.importArchive(work, actor, correlation, archive, manifest, hash, raw, entitlement)
}

func (s *Service) importArchive(work context.Context, actor auth.Principal, correlation string, reader io.Reader, manifest Manifest,
	hash, raw []byte, entitlement func(context.Context, pgx.Tx) error) error {
	feed, _ := Lookup(manifest.Source)
	a, err := stageArchive(work, reader, manifest.ArchiveBytes)
	if errors.Is(err, ErrTooLarge) {
		return ErrSignature
	}
	if err != nil {
		return err
	}
	defer a.close()
	if a.size != manifest.ArchiveBytes || a.digest != manifest.SHA256 {
		return ErrSignature
	}
	settings, err := s.policy(work)
	if err != nil {
		return err
	}
	job, err := s.claim(work, feed.Name, false)
	if err != nil {
		return err
	}
	if job == nil {
		return ErrConflict
	}
	err = s.promote(work, *job, promotion{archive: a, source: feed, dataAt: manifest.DataAt, nextCheck: nextCheck(settings.Interval),
		manifest: &manifest, manifestHash: hash, actor: actor, correlation: correlation, signedUpdate: raw, entitlement: entitlement})
	if err != nil {
		release, done := context.WithTimeout(context.WithoutCancel(work), 5*time.Second)
		defer done()
		_, releaseErr := s.db.Exec(release, `UPDATE heemalscan.advisory_sources SET lease_id=NULL,lease_until=NULL
			WHERE id=$1 AND lease_id=$2`, job.id, job.token)
		return errors.Join(err, releaseErr)
	}
	return nil
}
