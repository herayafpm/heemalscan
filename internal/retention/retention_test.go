package retention

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"heemalscan.local/heemalscan/internal/config"
)

type fakeSettings struct {
	value config.StorageRetention
	err   error
}

func (f fakeSettings) StorageRetention(context.Context) (config.StorageRetention, error) {
	return f.value, f.err
}

type fakeExecer struct {
	query string
	args  []any
	err   error
	calls int
}

func (f *fakeExecer) Exec(_ context.Context, query string, args ...any) (pgconn.CommandTag, error) {
	f.calls++
	f.query = query
	f.args = args
	return pgconn.CommandTag{}, f.err
}

func TestPruneUsesConfiguredAuditRetention(t *testing.T) {
	db := &fakeExecer{}
	service := New(db, fakeSettings{value: config.StorageRetention{AuditDays: 45, ScanDetailDays: 90, OperationalLogDays: 14}})
	if err := service.Prune(context.Background()); err != nil {
		t.Fatalf("Prune() error = %v", err)
	}
	if db.calls != 1 || !strings.Contains(db.query, "DELETE FROM heemalscan.audit_events") ||
		len(db.args) != 1 || db.args[0] != 45 {
		t.Fatalf("Prune() executed %d queries with %v: %s", db.calls, db.args, db.query)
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
	if db.calls != 0 {
		t.Fatal("invalid retention policy reached the database")
	}
}

func TestPrunePropagatesDatabaseError(t *testing.T) {
	dbErr := errors.New("database unavailable")
	service := New(&fakeExecer{err: dbErr}, fakeSettings{value: config.StorageRetention{AuditDays: 30}})
	if err := service.Prune(context.Background()); !errors.Is(err, dbErr) {
		t.Fatalf("Prune() error = %v, want %v", err, dbErr)
	}
}
