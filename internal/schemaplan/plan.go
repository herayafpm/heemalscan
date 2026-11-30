package schemaplan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

const MaxBytes = 1 << 20

var checksum = regexp.MustCompile(`^[0-9a-f]{64}$`)
var name = regexp.MustCompile(`^[0-9]{4}_[a-z0-9_]+\.sql$`)

type Migration struct {
	Version  int    `json:"version"`
	Name     string `json:"name"`
	Checksum string `json:"checksum"`
}

type Plan []Migration

func Decode(input io.Reader) (Plan, error) {
	var plan Plan
	data, err := io.ReadAll(io.LimitReader(input, MaxBytes+1))
	if err != nil || len(data) > MaxBytes || json.Unmarshal(data, &plan) != nil || len(plan) == 0 {
		return nil, errors.New("daftar migrasi tidak valid")
	}
	for index, m := range plan {
		if m.Version != index+1 || !name.MatchString(m.Name) || !strings.HasPrefix(m.Name, fmt.Sprintf("%04d_", m.Version)) || !checksum.MatchString(m.Checksum) {
			return nil, errors.New("urutan atau checksum migrasi tidak valid")
		}
	}
	return plan, nil
}

func Open(path string) (Plan, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Decode(f)
}

type Queryer interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func History(ctx context.Context, db Queryer) (Plan, error) {
	rows, err := db.Query(ctx, `SELECT version,name,checksum FROM heemalscan.schema_migrations ORDER BY version LIMIT 10000`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Migration])
}

func Prefix(base, next Plan) bool {
	return len(base) <= len(next) && slices.Equal(base, next[:len(base)])
}

func Require(ctx context.Context, db Queryer, plan Plan) error {
	history, err := History(ctx, db)
	if err != nil || !slices.Equal(history, plan) {
		return errors.New("riwayat skema PostgreSQL berbeda dari build paket")
	}
	return nil
}
