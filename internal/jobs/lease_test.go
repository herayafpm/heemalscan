package jobs

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
)

func actorForTest() auth.Principal {
	return auth.Principal{UserID: testAgentID, Role: auth.Admin}
}

const (
	testEventID  = "00000000-0000-4000-8000-000000000001"
	testTargetID = "00000000-0000-4000-8000-000000000002"
	testJobID    = "00000000-0000-4000-8000-000000000003"
	testSchedule = "00000000-0000-4000-8000-000000000004"
	testAgentID  = "00000000-0000-4000-8000-000000000005"
	testEventID2 = "00000000-0000-4000-8000-000000000006"
)

func leaseToken() string {
	return base64.RawURLEncoding.EncodeToString(make([]byte, 32))
}

func testOccurredAt() time.Time {
	return time.Date(2026, 12, 26, 10, 0, 0, 0, time.FixedZone("WIB", 7*3600))
}

func validJobEvent() agentlink.Event {
	return agentlink.Event{
		ID:         testEventID,
		Sequence:   1,
		Kind:       "job_result",
		OccurredAt: testOccurredAt(),
		TargetID:   testTargetID,
		Payload: agentlink.Outcome{
			JobID:          testJobID,
			Attempt:        1,
			Token:          leaseToken(),
			Status:         "completed",
			FilesProcessed: 3,
		},
	}
}

func validScheduledEvent() agentlink.Event {
	scheduled := testOccurredAt().Add(-time.Minute)
	return agentlink.Event{
		ID:         testEventID2,
		Sequence:   2,
		Kind:       "scheduled_result",
		OccurredAt: testOccurredAt(),
		TargetID:   testTargetID,
		Payload: agentlink.Outcome{
			ScheduleID:     testSchedule,
			ScheduledAt:    &scheduled,
			Profile:        "quick",
			Status:         "failed",
			ErrorCode:      "disk_limit",
			FilesProcessed: 2,
		},
	}
}

func TestNormalizeEvent(t *testing.T) {
	event := validJobEvent()
	normalized, err := normalizeEvent(event)
	if err != nil {
		t.Fatalf("normalizeEvent(job_result) error = %v", err)
	}
	if normalized.OccurredAt.Location() != time.UTC || !normalized.OccurredAt.Equal(event.OccurredAt) {
		t.Fatalf("OccurredAt = %v, want UTC equivalent", normalized.OccurredAt)
	}

	scheduled := validScheduledEvent()
	normalized, err = normalizeEvent(scheduled)
	if err != nil {
		t.Fatalf("normalizeEvent(scheduled_result) error = %v", err)
	}
	if normalized.Payload.ScheduledAt == nil || normalized.Payload.ScheduledAt.Location() != time.UTC {
		t.Fatalf("ScheduledAt = %v, want UTC", normalized.Payload.ScheduledAt)
	}

	invalid := []struct {
		name   string
		mutate func(*agentlink.Event)
	}{
		{"bad id", func(e *agentlink.Event) { e.ID = "bad" }},
		{"bad target", func(e *agentlink.Event) { e.TargetID = "bad" }},
		{"zero sequence", func(e *agentlink.Event) { e.Sequence = 0 }},
		{"sequence too large", func(e *agentlink.Event) { e.Sequence = agentlink.SequenceMax + 1 }},
		{"zero occurred at", func(e *agentlink.Event) { e.OccurredAt = time.Time{} }},
		{"non terminal status", func(e *agentlink.Event) { e.Payload.Status = "running" }},
		{"unknown kind", func(e *agentlink.Event) { e.Kind = "other" }},
		{"job missing id", func(e *agentlink.Event) { e.Payload.JobID = "" }},
		{"job with schedule", func(e *agentlink.Event) { e.Payload.ScheduleID = testSchedule }},
		{"job with scheduled at", func(e *agentlink.Event) { now := testOccurredAt(); e.Payload.ScheduledAt = &now }},
		{"job with profile", func(e *agentlink.Event) { e.Payload.Profile = "quick" }},
		{"job zero attempt", func(e *agentlink.Event) { e.Payload.Attempt = 0 }},
		{"job bad token", func(e *agentlink.Event) { e.Payload.Token = "short" }},
		{"job failed without code", func(e *agentlink.Event) { e.Payload.Status = "failed" }},
		{"job negative files", func(e *agentlink.Event) { e.Payload.FilesProcessed = -1 }},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			event := validJobEvent()
			tc.mutate(&event)
			if _, err := normalizeEvent(event); !errors.Is(err, ErrInvalid) {
				t.Fatalf("normalizeEvent() error = %v, want ErrInvalid", err)
			}
		})
	}

	scheduledInvalid := []struct {
		name   string
		mutate func(*agentlink.Event)
	}{
		{"scheduled with job", func(e *agentlink.Event) { e.Payload.JobID = testJobID }},
		{"scheduled with attempt", func(e *agentlink.Event) { e.Payload.Attempt = 1 }},
		{"scheduled with token", func(e *agentlink.Event) { e.Payload.Token = leaseToken() }},
		{"scheduled missing schedule", func(e *agentlink.Event) { e.Payload.ScheduleID = "" }},
		{"scheduled missing time", func(e *agentlink.Event) { e.Payload.ScheduledAt = nil }},
		{"scheduled zero time", func(e *agentlink.Event) { zero := time.Time{}; e.Payload.ScheduledAt = &zero }},
		{"scheduled after occurred", func(e *agentlink.Event) { future := e.OccurredAt.Add(time.Second); e.Payload.ScheduledAt = &future }},
		{"scheduled bad profile", func(e *agentlink.Event) { e.Payload.Profile = "fast" }},
		{"scheduled running status", func(e *agentlink.Event) { e.Payload.Status = "running"; e.Payload.ErrorCode = "" }},
		{"scheduled bad code", func(e *agentlink.Event) { e.Payload.ErrorCode = "unknown" }},
	}
	for _, tc := range scheduledInvalid {
		t.Run(tc.name, func(t *testing.T) {
			event := validScheduledEvent()
			tc.mutate(&event)
			if _, err := normalizeEvent(event); !errors.Is(err, ErrInvalid) {
				t.Fatalf("normalizeEvent() error = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestRetryPolicyConfiguration(t *testing.T) {
	policy := RetryPolicy{Initial: 2 * time.Second, Max: 10 * time.Second, MaxAttempts: 3}
	for _, tc := range []struct {
		attempt int
		want    time.Duration
	}{
		{0, 2 * time.Second},
		{1, 2 * time.Second},
		{2, 4 * time.Second},
		{3, 8 * time.Second},
		{4, 10 * time.Second},
		{100, 10 * time.Second},
	} {
		if got := backoff(policy, tc.attempt); got != tc.want {
			t.Errorf("backoff(custom, %d) = %v, want %v", tc.attempt, got, tc.want)
		}
	}
	providerErr := errors.New("configuration unavailable")
	service := &Service{retryPolicy: func(context.Context, string) (RetryPolicy, error) { return policy, nil }}
	if got := service.policy(context.Background(), testAgentID); got != policy {
		t.Fatalf("policy() = %+v, want %+v", got, policy)
	}
	service.retryPolicy = func(context.Context, string) (RetryPolicy, error) { return RetryPolicy{}, providerErr }
	if got := service.policy(context.Background(), testAgentID); got != defaultRetryPolicy {
		t.Fatalf("policy() fallback = %+v, want %+v", got, defaultRetryPolicy)
	}
	normalized := normalizeRetryPolicy(RetryPolicy{Initial: 30 * time.Second, Max: 10 * time.Second, MaxAttempts: 99})
	if normalized.Max != 30*time.Second || normalized.MaxAttempts != 5 {
		t.Fatalf("normalizeRetryPolicy() = %+v", normalized)
	}
}

func TestValidProgressAndResult(t *testing.T) {
	valid := agentlink.Progress{Attempt: 1, Token: leaseToken(), Status: "running", FilesProcessed: 0}
	if !validProgress(valid) {
		t.Fatal("validProgress rejected valid running progress")
	}
	for _, status := range []string{"completed", "canceled"} {
		progress := valid
		progress.Status = status
		if !validProgress(progress) {
			t.Errorf("validProgress rejected %s without error code", status)
		}
	}
	for _, code := range []string{
		"scanner_unavailable", "temporary_unavailable", "scan_incomplete", "target_not_approved",
		"target_scope_invalid", "access_denied", "sandbox_unavailable", "disk_limit", "worker_limit",
	} {
		progress := valid
		progress.Status = "failed"
		progress.ErrorCode = code
		if !validProgress(progress) {
			t.Errorf("validProgress rejected failed code %q", code)
		}
		progress.Status = "partial"
		if !validProgress(progress) {
			t.Errorf("validProgress rejected partial code %q", code)
		}
	}
	invalid := []agentlink.Progress{
		{Attempt: 0, Token: leaseToken(), Status: "running"},
		{Attempt: 1, Token: "short", Status: "running"},
		{Attempt: 1, Token: leaseToken()[:42] + "=", Status: "running"},
		{Attempt: 1, Token: leaseToken(), Status: "running", ErrorCode: "disk_limit"},
		{Attempt: 1, Token: leaseToken(), Status: "completed", ErrorCode: "disk_limit"},
		{Attempt: 1, Token: leaseToken(), Status: "failed", ErrorCode: ""},
		{Attempt: 1, Token: leaseToken(), Status: "failed", ErrorCode: "unknown"},
		{Attempt: 1, Token: leaseToken(), Status: "queued"},
		{Attempt: 1, Token: leaseToken(), Status: "running", FilesProcessed: -1},
		{Attempt: 1, Token: leaseToken(), Status: "running", FilesProcessed: agentlink.SequenceMax + 1},
	}
	for _, progress := range invalid {
		if validProgress(progress) {
			t.Errorf("validProgress accepted %#v", progress)
		}
	}
	if validResult("running", "", 0, false) {
		t.Fatal("validResult accepted running when not allowed")
	}
	if !validResult("running", "", agentlink.SequenceMax, true) {
		t.Fatal("validResult rejected running at maximum count")
	}
	if validResult("completed", "", -1, true) || validResult("completed", "", agentlink.SequenceMax+1, true) {
		t.Fatal("validResult accepted out-of-range count")
	}
}

func TestBackoffEarliestAndEqualHash(t *testing.T) {
	cases := []struct {
		attempt int
		want    time.Duration
	}{
		{0, 5 * time.Second},
		{1, 5 * time.Second},
		{2, 10 * time.Second},
		{3, 20 * time.Second},
		{4, 40 * time.Second},
		{5, 80 * time.Second},
		{6, 160 * time.Second},
		{7, 5 * time.Minute},
		{100, 5 * time.Minute},
	}
	for _, tc := range cases {
		if got := backoff(defaultRetryPolicy, tc.attempt); got != tc.want {
			t.Errorf("backoff(%d) = %v, want %v", tc.attempt, got, tc.want)
		}
	}
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	if got := earliest(base, base.Add(time.Second)); !got.Equal(base) {
		t.Errorf("earliest() = %v, want %v", got, base)
	}
	if got := earliest(base, base.Add(-time.Second)); !got.Equal(base.Add(-time.Second)) {
		t.Errorf("earliest() = %v, want earlier", got)
	}
	var hash [32]byte
	for i := range hash {
		hash[i] = byte(i)
	}
	if !equalHash(hash[:], hash) {
		t.Fatal("equalHash rejected equal hash")
	}
	if equalHash(hash[:31], hash) || equalHash(nil, hash) {
		t.Fatal("equalHash accepted different length")
	}
	other := hash
	other[0] ^= 1
	if equalHash(other[:], hash) {
		t.Fatal("equalHash accepted different content")
	}
}

func TestInputValidationBeforeDatabase(t *testing.T) {
	service := New(nil)
	ctx := context.Background()

	if _, err := service.Receive(ctx, testAgentID, agentlink.EventBatch{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("Receive(empty) error = %v, want ErrInvalid", err)
	}
	if _, err := service.Receive(ctx, testAgentID, agentlink.EventBatch{SchemaVersion: 2, Events: []agentlink.Event{validJobEvent()}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("Receive(schema 2) error = %v, want ErrInvalid", err)
	}
	tooMany := make([]agentlink.Event, 101)
	for i := range tooMany {
		tooMany[i] = validJobEvent()
	}
	if _, err := service.Receive(ctx, testAgentID, agentlink.EventBatch{SchemaVersion: 1, Events: tooMany}); !errors.Is(err, ErrInvalid) {
		t.Errorf("Receive(101 events) error = %v, want ErrInvalid", err)
	}
	duplicateID := validJobEvent()
	duplicateID.Sequence = 2
	if _, err := service.Receive(ctx, testAgentID, agentlink.EventBatch{SchemaVersion: 1, Events: []agentlink.Event{validJobEvent(), duplicateID}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("Receive(duplicate id) error = %v, want ErrInvalid", err)
	}
	duplicateSequence := validJobEvent()
	duplicateSequence.ID = testEventID2
	if _, err := service.Receive(ctx, testAgentID, agentlink.EventBatch{SchemaVersion: 1, Events: []agentlink.Event{validJobEvent(), duplicateSequence}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("Receive(duplicate sequence) error = %v, want ErrInvalid", err)
	}

	for _, slots := range []int{0, 33, -1} {
		if _, err := service.Claim(ctx, testAgentID, slots); !errors.Is(err, ErrInvalid) {
			t.Errorf("Claim(%d) error = %v, want ErrInvalid", slots, err)
		}
	}
	if _, err := service.Progress(ctx, testAgentID, "bad", agentlink.Progress{Attempt: 1, Token: leaseToken(), Status: "running"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("Progress(bad id) error = %v, want ErrInvalid", err)
	}
	if _, err := service.Progress(ctx, testAgentID, testJobID, agentlink.Progress{Attempt: 1, Token: "bad", Status: "running"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("Progress(bad token) error = %v, want ErrInvalid", err)
	}
	if _, err := service.List(ctx, actorForTest(), "", 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("List(limit 0) error = %v, want ErrInvalid", err)
	}
	if _, err := service.List(ctx, actorForTest(), "", 101); !errors.Is(err, ErrInvalid) {
		t.Errorf("List(limit 101) error = %v, want ErrInvalid", err)
	}
	if _, err := service.List(ctx, actorForTest(), "not-base64!", 10); !errors.Is(err, ErrInvalid) {
		t.Errorf("List(bad cursor) error = %v, want ErrInvalid", err)
	}
	if _, err := service.Create(ctx, actorForTest(), "bad", "quick", "abcdefghijklmnop"); !errors.Is(err, ErrInvalid) {
		t.Errorf("Create(bad target) error = %v, want ErrInvalid", err)
	}
	if _, err := service.Create(ctx, actorForTest(), testTargetID, "fast", "abcdefghijklmnop"); !errors.Is(err, ErrInvalid) {
		t.Errorf("Create(bad profile) error = %v, want ErrInvalid", err)
	}
	if _, err := service.Create(ctx, actorForTest(), testTargetID, "quick", "short"); !errors.Is(err, ErrInvalid) {
		t.Errorf("Create(bad key) error = %v, want ErrInvalid", err)
	}
	if _, err := service.Cancel(ctx, actorForTest(), "bad", "abcdefghijklmnop"); !errors.Is(err, ErrInvalid) {
		t.Errorf("Cancel(bad id) error = %v, want ErrInvalid", err)
	}
	if _, err := service.Cancel(ctx, actorForTest(), testJobID, "short"); !errors.Is(err, ErrInvalid) {
		t.Errorf("Cancel(bad key) error = %v, want ErrInvalid", err)
	}
}

type fakeScanner struct {
	scan func(dest ...any) error
}

func (f fakeScanner) Scan(dest ...any) error { return f.scan(dest...) }

func TestReadJob(t *testing.T) {
	if _, err := readJob(fakeScanner{func(...any) error { return pgx.ErrNoRows }}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("readJob(no rows) error = %v, want ErrNotFound", err)
	}
	boom := errors.New("boom")
	if _, err := readJob(fakeScanner{func(...any) error { return boom }}); !errors.Is(err, boom) {
		t.Fatalf("readJob(error) error = %v, want boom", err)
	}
	created := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	job, err := readJob(fakeScanner{func(dest ...any) error {
		*dest[0].(*string) = testJobID
		*dest[1].(*string) = testTargetID
		*dest[2].(*string) = "running"
		*dest[3].(*string) = "full"
		*dest[4].(*string) = "manual"
		*dest[5].(*string) = "disk_limit"
		*dest[6].(*bool) = true
		*dest[7].(*time.Time) = created
		*dest[8].(*int64) = 7
		return nil
	}})
	if err != nil {
		t.Fatalf("readJob() error = %v", err)
	}
	if job.ID != testJobID || job.TargetID != testTargetID || job.Status != "running" || job.Profile != "full" ||
		job.Origin != "manual" || job.ErrorCode != "disk_limit" || !job.CancelRequested || !job.CreatedAt.Equal(created) || job.FilesProcessed != 7 {
		t.Fatalf("readJob() = %#v", job)
	}
}
