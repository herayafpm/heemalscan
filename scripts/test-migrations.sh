#!/usr/bin/env bash
set -euo pipefail

: "${PGHOST:?Set a PostgreSQL host for this test}"
: "${PGDATABASE:?Set an existing maintenance database for this test}"
maintenance=$PGDATABASE
source_db=heemalscan_migration_$$
restore_db=heemalscan_restore_$$
work=$(mktemp -d)
source_created=false
restore_created=false

cleanup() {
  if "$restore_created"; then dropdb --no-password --maintenance-db="$maintenance" "$restore_db"; fi
  if "$source_created"; then dropdb --no-password --maintenance-db="$maintenance" "$source_db"; fi
  rm -f -- "$work/snapshot.dump" "$work/drift.log" "$work/first.log" "$work/second.log"
  rmdir -- "$work"
}
trap cleanup EXIT

createdb --no-password --maintenance-db="$maintenance" "$source_db"
source_created=true
createdb --no-password --maintenance-db="$maintenance" "$restore_db"
restore_created=true

export PGDATABASE=$source_db
npm run db:migrate >"$work/first.log" 2>&1 &
first_migrate=$!
npm run db:migrate >"$work/second.log" 2>&1 &
second_migrate=$!
first_status=0
second_status=0
wait "$first_migrate" || first_status=$?
wait "$second_migrate" || second_status=$?
cat "$work/first.log" "$work/second.log"
if ((first_status != 0 || second_status != 0)); then exit 1; fi
npm run db:migrate
psql -X -w -v ON_ERROR_STOP=1 -f tests/database/constraints.sql
psql -X -w -v ON_ERROR_STOP=1 -c "INSERT INTO heemalscan.installations (public_key) VALUES (decode(repeat('ab', 32), 'hex'))"
pg_dump --no-password --format=custom --file="$work/snapshot.dump"

export PGDATABASE=$restore_db
pg_restore --no-password --exit-on-error --single-transaction --dbname="$restore_db" "$work/snapshot.dump"
npm run db:migrate
psql -X -w -v ON_ERROR_STOP=1 <<'SQL'
DO $$ BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM heemalscan.installations WHERE public_key = decode(repeat('ab', 32), 'hex')
    ) THEN
        RAISE EXCEPTION 'Backup and restore did not preserve installation data';
    END IF;
END $$;
UPDATE heemalscan.schema_migrations SET checksum = repeat('0', 64) WHERE version = 1;
SQL

if npm run db:migrate >"$work/drift.log" 2>&1; then
  echo 'Migration accepted checksum drift' >&2
  exit 1
fi
grep -q 'Checksum atau nama migrasi' "$work/drift.log"
echo 'PASS: concurrent migration, retry, constraints, backup/restore, and checksum drift detection.'

