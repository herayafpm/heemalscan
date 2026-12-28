package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/herayafpm/heemalscan/internal/backup"
	"github.com/herayafpm/heemalscan/internal/config"
	"github.com/jackc/pgx/v5/pgxpool"
)

func printSettings(args []string) error {
	if len(args) > 1 || (len(args) == 1 && args[0] != "--shell") {
		return errors.New("gunakan settings [--shell]")
	}
	dsn := os.Getenv("HEEMALSCAN_DATABASE_URL")
	if dsn == "" {
		return errors.New("HEEMALSCAN_DATABASE_URL diperlukan untuk pengaturan backup")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return errors.New("koneksi database pengaturan backup tidak tersedia")
	}
	defer pool.Close()
	service, err := config.New(pool)
	if err != nil {
		return err
	}
	settings, err := service.BackupSettings(ctx)
	if err != nil {
		return errors.New("pengaturan backup tidak tersedia")
	}
	if len(args) == 0 {
		return json.NewEncoder(os.Stdout).Encode(struct {
			Destination   string `json:"destination"`
			Enabled       bool   `json:"enabled"`
			IntervalHours int    `json:"interval_hours_after_setup"`
			Keep          int    `json:"retain_successful_snapshots"`
		}{settings.Destination, settings.Enabled, settings.IntervalHours, settings.Keep})
	}
	_, err = fmt.Fprintf(os.Stdout, "destination=%s\nenabled=%t\ninterval_hours=%d\nkeep=%d\n",
		settings.Destination, settings.Enabled, settings.IntervalHours, settings.Keep)
	return err
}

func recordVerification(args []string) error {
	flags := flag.NewFlagSet("record-verification", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var destination, receipt string
	flags.StringVar(&destination, "destination", "", "direktori tujuan backup")
	flags.StringVar(&receipt, "receipt", "", "file bukti backup")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || destination == "" || receipt == "" {
		return errors.New("gunakan record-verification --destination DIR --receipt FILE")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return backup.RecordVerification(ctx, os.Getenv("HEEMALSCAN_DATABASE_URL"), destination, receipt)
}
