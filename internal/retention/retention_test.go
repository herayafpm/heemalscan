package retention

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/herayafpm/heemalscan/internal/config"
	"github.com/jackc/pgx/v5/pgconn"
)

type fakeSettings struct {
	value config.StorageRetention
	err   error
}

func (f fakeSettings) StorageRetention(context.Context) (config.StorageRetention, error) {
	return f.value, f.err
}

type fakeExecer struct {
	queries []string
	args    [][]any
	err     error
}

func (f *fakeExecer) Exec(_ context.Context, query string, args ...any) (pgconn.CommandTag, error) {
	f.queries = append(f.queries, query)
	f.args = append(f.args, args)
	return pgconn.CommandTag{}, f.err
}

func TestPruneUsesConfiguredRetentionPolicies(t *testing.T) {
	db := &fakeExecer{}
	policy := config.StorageRetention{AuditDays: 45, ScanDetailDays: 30, OperationalLogDays: 14}
	service := New(db, fakeSettings{value: policy})
	if err := service.Prune(context.Background()); err != nil {
		t.Fatalf("Prune() error = %v", err)
	}
	if len(db.queries) != 5 {
		t.Fatalf("Prune() executed %d queries, want 5", len(db.queries))
	}
	wants := []struct {
		table string
		days  int
	}{
		{"heemalscan.audit_events", 45},
		{"heemalscan.agent_scan_observations", 30},
		{"heemalscan.notification_deliveries", 14},
		{"heemalscan.git_repository_scans", 30},
		{"heemalscan.git_webhook_deliveries", 30},
	}
	for i, want := range wants {
		if !strings.Contains(db.queries[i], want.table) || len(db.args[i]) != 1 || db.args[i][0] != want.days {
			t.Fatalf("query %d = %s %v, want table %s days %d", i, db.queries[i], db.args[i], want.table, want.days)
		}
	}
	if !strings.Contains(db.queries[1], "jsonb_array_length(findings) = 0") {
		t.Fatalf("scan detail query would discard finding evidence: %s", db.queries[1])
	}
	if !strings.Contains(db.queries[2], "status IN ('sent','failed')") {
		t.Fatalf("operational log query would discard pending deliveries: %s", db.queries[2])
	}
	if !strings.Contains(db.queries[3], "status IN ('completed','partial','failed','canceled')") ||
		!strings.Contains(db.queries[3], "scan_retention_days") {
		t.Fatalf("git scan retention query incorrect: %s", db.queries[3])
	}
	if !strings.Contains(db.queries[4], "git_webhook_deliveries") {
		t.Fatalf("webhook delivery retention query missing: %s", db.queries[4])
	}
}

func TestPruneRejectsUnavailableServiceAndInvalidPolicy(t *testing.T) {
	settingsErr := errors.New("settings unavailable")
	db := &fakeExecer{}
	cases := []struct {
		name    string
		service *Service
		want    error
	}{
		{"nil service", nil, nil},
		{"nil database", New(nil, fakeSettings{}), nil},
		{"nil settings", New(db, nil), nil},
		{"invalid audit days", New(db, fakeSettings{value: config.StorageRetention{AuditDays: 0}}), config.ErrInvalid},
		{"settings error", New(db, fakeSettings{err: settingsErr}), settingsErr},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.service.Prune(context.Background())
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Fatalf("Prune() error = %v, want %v", err, tc.want)
			}
		})
	}
	if len(db.queries) != 0 {
		t.Fatal("invalid retention policy reached the database")
	}
}

func TestPrunePropagatesDatabaseError(t *testing.T) {
	dbErr := errors.New("database unavailable")
	service := New(&fakeExecer{err: dbErr}, fakeSettings{value: config.StorageRetention{AuditDays: 30, ScanDetailDays: 30, OperationalLogDays: 14}})
	if err := service.Prune(context.Background()); !errors.Is(err, dbErr) {
		t.Fatalf("Prune() error = %v, want %v", err, dbErr)
	}
}
