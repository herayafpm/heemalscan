package backup

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// RecordVerification stores a successful backup receipt for a server destination.
func RecordVerification(ctx context.Context, dsn, destination, receiptPath string) error {
	if strings.TrimSpace(dsn) == "" || len(destination) < 2 || len(destination) > 512 ||
		!strings.HasPrefix(destination, "/") || strings.ContainsAny(destination, "\\\x00\r\n\t") ||
		destination == "/" || destination == "/." || destination == "/.." {
		return errors.New("konfigurasi verifikasi backup tidak valid")
	}
	file, err := os.Open(receiptPath)
	if err != nil {
		return err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 2<<20))
	if err != nil || len(data) == 0 || len(data) == 2<<20 {
		return errors.New("bukti backup tidak valid")
	}
	var receipt Receipt
	if err := json.Unmarshal(data, &receipt); err != nil || receipt.Status != "complete" || receipt.Role != "server" {
		return errors.New("bukti backup belum lengkap")
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return errors.New("koneksi database verifikasi backup tidak tersedia")
	}
	defer pool.Close()
	_, err = pool.Exec(ctx, `INSERT INTO heemalscan.backup_verifications(destination, verified_at, receipt)
		VALUES ($1, clock_timestamp(), $2::jsonb)
		ON CONFLICT (destination) DO UPDATE SET verified_at=excluded.verified_at, receipt=excluded.receipt`,
		destination, string(data))
	if err != nil {
		return errors.New("bukti verifikasi backup tidak dapat disimpan")
	}
	return nil
}
