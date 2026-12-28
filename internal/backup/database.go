package backup

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os/exec"
	"regexp"
	"strings"

	"github.com/herayafpm/heemalscan/internal/agents"
	"github.com/jackc/pgx/v5"
)

var databaseName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}$`)

func CheckDatabaseURL(raw string) error { _, _, err := databaseEnvironment(raw); return err }

// Migrate uses the same protected libpq connection settings as the pre-upgrade snapshot.
func Migrate(ctx context.Context, raw string, sql io.Reader, log io.Writer) error {
	env, _, err := databaseEnvironment(raw)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/psql", "--no-psqlrc", "--no-password", "--set=ON_ERROR_STOP=1", "--quiet")
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = env, sql, log, log
	return cmd.Run()
}

func databaseEnvironment(raw string) ([]string, string, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Hostname() == "" || u.User == nil || u.User.Username() == "" || u.Fragment != "" {
		return nil, "", errors.New("URL PostgreSQL backup tidak valid")
	}
	name := strings.TrimPrefix(u.Path, "/")
	if !databaseName.MatchString(name) {
		return nil, "", errors.New("gunakan nama database aplikasi yang eksplisit")
	}
	settings, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, "", errors.New("opsi PostgreSQL backup tidak valid")
	}
	if (net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback()) && settings.Get("sslmode") != "verify-full" {
		return nil, "", errors.New("backup PostgreSQL jarak jauh memerlukan sslmode=verify-full")
	}
	password, _ := u.User.Password()
	port := u.Port()
	if port == "" {
		port = "5432"
	}
	env := []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "PGCLIENTENCODING=UTF8", "PGAPPNAME=heemalscan-backup",
		"PGHOST=" + u.Hostname(), "PGPORT=" + port, "PGDATABASE=" + name, "PGUSER=" + u.User.Username(), "PGPASSWORD=" + password,
		"PGPASSFILE=/dev/null", "PGSERVICEFILE=/dev/null"}
	supported := map[string]string{"sslmode": "PGSSLMODE", "sslrootcert": "PGSSLROOTCERT", "sslcert": "PGSSLCERT", "sslkey": "PGSSLKEY", "connect_timeout": "PGCONNECT_TIMEOUT"}
	for key, values := range settings {
		variable, ok := supported[key]
		if !ok || len(values) != 1 || strings.ContainsRune(values[0], 0) {
			return nil, "", errors.New("URL backup berisi opsi PostgreSQL yang tidak didukung")
		}
		env = append(env, variable+"="+values[0])
	}
	return env, name, nil
}

type upload struct {
	id     string
	size   int64
	digest string
}

type databaseSnapshot struct {
	conn     *pgx.Conn
	tx       pgx.Tx
	env      []string
	snapshot string
	source   string
	agents   []string
	uploads  []upload
}

func openSnapshot(ctx context.Context, raw, pki string) (_ *databaseSnapshot, result error) {
	env, _, err := databaseEnvironment(raw)
	if err != nil {
		return nil, err
	}
	key, err := agents.InstallationPublicKey(pki)
	if err != nil {
		return nil, err
	}
	conn, err := pgx.Connect(ctx, raw)
	if err != nil {
		return nil, errors.New("koneksi database backup gagal")
	}
	s := &databaseSnapshot{conn: conn, env: env}
	defer func() {
		if result != nil {
			s.close()
		}
	}()
	s.tx, err = conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	var stored []byte
	if err := s.tx.QueryRow(ctx, `SELECT id::text,public_key,pg_export_snapshot() FROM heemalscan.installations WHERE singleton`).Scan(&s.source, &stored, &s.snapshot); err != nil {
		return nil, errors.New("identitas database atau snapshot PostgreSQL tidak tersedia")
	}
	if !key.Equal(ed25519.PublicKey(stored)) {
		return nil, errors.New("identitas database berbeda dari PKI instalasi")
	}
	rows, err := s.tx.Query(ctx, `SELECT id::text FROM heemalscan.agents WHERE revoked_at IS NULL ORDER BY id LIMIT $1`, maxEntries+1)
	if err != nil {
		return nil, err
	}
	s.agents, err = pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(s.agents) > maxEntries {
		return nil, errors.Join(errors.New("daftar agent tidak dapat dicadangkan"), err)
	}
	rows, err = s.tx.Query(ctx, `SELECT id::text,size_bytes,encode(sha256,'hex') FROM heemalscan.dashboard_uploads
		WHERE job_id IS NOT NULL AND expires_at > now() ORDER BY id LIMIT $1`, maxEntries+1)
	if err != nil {
		return nil, err
	}
	s.uploads, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (upload, error) {
		var f upload
		err := row.Scan(&f.id, &f.size, &f.digest)
		return f, err
	})
	if err != nil || len(s.uploads) > maxEntries {
		return nil, errors.Join(errors.New("daftar upload tidak dapat dicadangkan"), err)
	}
	return s, nil
}

func (s *databaseSnapshot) close() { _ = s.conn.Close(context.Background()) }

func (s *databaseSnapshot) dump(ctx context.Context, out io.Writer) error {
	cmd := exec.CommandContext(ctx, "/usr/bin/pg_dump", "--no-password", "--format=custom", "--schema=heemalscan",
		"--no-owner", "--no-acl", "--lock-wait-timeout=30s", "--snapshot="+s.snapshot)
	cmd.Env, cmd.Stdout = s.env, out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("pg_dump gagal: %w", err)
	}
	return nil
}

// RestoreDatabase imports the verified dump into an explicitly empty database in one transaction.
func RestoreDatabase(ctx context.Context, raw, archive string) error {
	env, name, err := databaseEnvironment(raw)
	if err != nil {
		return err
	}
	conn, err := pgx.Connect(ctx, raw)
	if err != nil {
		return errors.New("koneksi database tujuan gagal")
	}
	defer conn.Close(context.Background())
	var empty, locked, safeRole bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(1565489034,2),
		NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname NOT IN ('pg_catalog','information_schema','public') AND nspname NOT LIKE 'pg\_%'),
		NOT (SELECT rolsuper FROM pg_roles WHERE rolname=current_user)`).Scan(&locked, &empty, &safeRole); err != nil {
		return errors.New("preflight database restore gagal")
	}
	if !locked || !empty || !safeRole {
		return errors.New("restore memerlukan database kosong, akun non-superuser, dan akses eksklusif")
	}
	if err := conn.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public')
		AND NOT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public')
		AND NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname <> 'plpgsql')`).Scan(&empty); err != nil || !empty {
		return errors.New("database tujuan sudah berisi objek pengguna")
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/pg_restore", "--no-password", "--exit-on-error", "--single-transaction",
		"--no-owner", "--no-acl", "--dbname="+name, "--", archive)
	cmd.Env = env
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("pg_restore gagal: %w", err)
	}
	return nil
}
