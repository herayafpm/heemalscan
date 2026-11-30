import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFileSync, readdirSync } from 'node:fs'

const emitSQL = process.argv[2] === '--emit-sql' && process.argv.length === 3
const emitPlan = process.argv[2] === '--emit-plan' && process.argv.length === 3
if (process.argv.length > 2 && !emitSQL && !emitPlan) {
  console.error('Opsi migrasi tidak dikenal.')
  process.exit(2)
}
if (!emitSQL && !emitPlan && (!process.env.PGHOST || !process.env.PGDATABASE)) {
  console.error('Tetapkan PGHOST dan PGDATABASE untuk memilih database tujuan.')
  process.exit(2)
}

const directory = new URL('../migrations/', import.meta.url)
const names = readdirSync(directory)
  .filter((name) => /^\d{4}_[a-z0-9_]+\.sql$/.test(name))
  .sort()

const migrations = names.map((name, index) => {
  const version = Number(name.slice(0, 4))
  if (version !== index + 1)
    throw new Error(`Urutan migrasi tidak valid: ${name}`)
  const sql = readFileSync(new URL(name, directory), 'utf8').replaceAll(
    '\r\n',
    '\n',
  )
  const checksum = createHash('sha256').update(sql).digest('hex')
  return { name, version, sql, checksum }
})

if (!migrations.length) throw new Error('Tidak ada migrasi SQL.')

const statements = [
  'BEGIN;',
  'SET LOCAL search_path TO pg_catalog;',
  "SELECT current_setting('server_version_num')::integer >= 150000 AS supported \\gset",
  '\\if :supported',
  '\\else',
  "DO $$ BEGIN RAISE EXCEPTION 'HeemalScan membutuhkan PostgreSQL 15 atau lebih baru'; END $$;",
  '\\endif',
  'SELECT pg_advisory_xact_lock(1565489034, 1);',
  'CREATE SCHEMA IF NOT EXISTS heemalscan;',
  `CREATE TABLE IF NOT EXISTS heemalscan.schema_migrations (
    version integer PRIMARY KEY CHECK (version > 0),
    name text NOT NULL,
    checksum text NOT NULL CHECK (checksum ~ '^[a-f0-9]{64}$'),
    applied_at timestamptz NOT NULL DEFAULT now()
  );`,
  `DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM (
      SELECT version, row_number() OVER (ORDER BY version) AS expected
      FROM heemalscan.schema_migrations
    ) AS history WHERE version <> expected OR version > ${migrations.length}) THEN
      RAISE EXCEPTION 'Riwayat database tidak kompatibel dengan migrasi pada build ini';
    END IF;
  END $$;`,
  'SET LOCAL search_path TO pg_catalog, heemalscan;',
]

for (const { name, version, checksum, sql } of migrations) {
  statements.push(
    `SELECT EXISTS (SELECT 1 FROM heemalscan.schema_migrations WHERE version = ${version}) AS applied,
      EXISTS (SELECT 1 FROM heemalscan.schema_migrations WHERE version = ${version}
        AND name = '${name}' AND checksum = '${checksum}') AS verified \\gset`,
    '\\if :applied',
    '\\if :verified',
    `\\echo Terverifikasi: ${name}`,
    '\\else',
    `DO $$ BEGIN RAISE EXCEPTION 'Checksum atau nama migrasi ${name} berbeda dari riwayat'; END $$;`,
    '\\endif',
    '\\else',
    `\\echo Menerapkan: ${name}`,
    // CREATE statements need the application schema as the first search target.
    'SET LOCAL search_path TO heemalscan, pg_catalog;',
    sql,
    'SET LOCAL search_path TO pg_catalog, heemalscan;',
    `INSERT INTO heemalscan.schema_migrations (version, name, checksum)
      VALUES (${version}, '${name}', '${checksum}');`,
    '\\endif',
  )
}

const input = [...statements, 'COMMIT;', ''].join('\n')
if (emitPlan) {
  process.stdout.write(
    `${JSON.stringify(migrations.map(({ name, version, checksum }) => ({ name, version, checksum })))}\n`,
  )
} else if (emitSQL) {
  process.stdout.write(input)
  process.exitCode = 0
} else {
  const result = spawnSync(
    'psql',
    ['--no-psqlrc', '--no-password', '--set=ON_ERROR_STOP=1', '--quiet'],
    {
      input,
      stdio: ['pipe', 'inherit', 'inherit'],
      env: { ...process.env, PGCLIENTENCODING: 'UTF8' },
    },
  )

  if (result.error) console.error(result.error.message)
  process.exitCode = result.status ?? 1
}
