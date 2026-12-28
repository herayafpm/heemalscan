package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"net/url"
	"os"
	"time"

	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5/pgxpool"
)

// newAuthService juga mengembalikan salinan kunci instalasi untuk layanan yang menurunkan kunci
// sendiri, misalnya rahasia notifikasi. Pemanggil wajib menghapus salinan itu setelah dipakai.
func newAuthService(ctx context.Context, databaseURL string) (*auth.Service, *pgxpool.Pool, []byte, error) {
	parsed, err := url.Parse(databaseURL)
	if err != nil || (parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") || parsed.Hostname() == "" {
		return nil, nil, nil, errors.New("HEEMALSCAN_DATABASE_URL harus berupa URL PostgreSQL dengan host")
	}
	ip := net.ParseIP(parsed.Hostname())
	local := ip != nil && ip.IsLoopback()
	sslModes := parsed.Query()["sslmode"]
	if !local && (len(sslModes) != 1 || sslModes[0] != "verify-full") {
		return nil, nil, nil, errors.New("koneksi PostgreSQL jarak jauh memerlukan sslmode=verify-full")
	}
	// Disallow connection-identity overrides within the URL query.
	for _, parameter := range []string{"host", "hostaddr", "port", "service", "servicefile"} {
		if parsed.Query().Has(parameter) {
			return nil, nil, nil, errors.New("alamat PostgreSQL harus ditetapkan pada bagian host URL")
		}
	}
	if os.Getenv("PGSERVICE") != "" {
		return nil, nil, nil, errors.New("gunakan HEEMALSCAN_DATABASE_URL tanpa PGSERVICE untuk server")
	}

	key, err := base64.StdEncoding.Strict().DecodeString(os.Getenv("HEEMALSCAN_AUTH_KEY"))
	if err != nil || len(key) != 32 {
		return nil, nil, nil, errors.New("HEEMALSCAN_AUTH_KEY harus menggunakan 32 byte dalam Base64")
	}
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		clear(key)
		return nil, nil, nil, errors.New("konfigurasi koneksi PostgreSQL tidak valid")
	}
	cfg.MaxConns = 8
	cfg.MinConns = 0
	cfg.ConnConfig.ConnectTimeout = 4 * time.Second

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		clear(key)
		return nil, nil, nil, errors.New("gagal menyiapkan koneksi PostgreSQL")
	}
	service, err := auth.New(pool, key)
	if err != nil {
		clear(key)
		pool.Close()
		return nil, nil, nil, err
	}
	if err := service.RequireSchema(ctx); err != nil {
		clear(key)
		pool.Close()
		return nil, nil, nil, errors.New("PostgreSQL tidak tersedia atau migrasi 0002_auth.sql belum diterapkan")
	}
	return service, pool, key, nil
}

func generateAuthKey() string {
	var key [32]byte
	rand.Read(key[:])
	return base64.StdEncoding.EncodeToString(key[:])
}
