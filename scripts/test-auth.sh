#!/usr/bin/env bash
set -euo pipefail

: "${PGHOST:?Set the PostgreSQL fixture host}"
: "${PGDATABASE:?Set the PostgreSQL maintenance database}"
maintenance=$PGDATABASE
test_db=heemalscan_auth_$$
createdb --no-password --maintenance-db="$maintenance" "$test_db"
trap 'dropdb --no-password --maintenance-db="$maintenance" "$test_db"' EXIT

export PGDATABASE=$test_db
npm run db:migrate
export HEEMALSCAN_TEST_DATABASE_URL="postgresql://$PGHOST:${PGPORT:-5432}/$test_db"
go test -count=1 -run "${1:-^TestAuthOverHTTPSWithPostgres$}" -v ./internal/server
