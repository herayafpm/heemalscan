package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"filippo.io/age"
	"github.com/herayafpm/heemalscan/internal/backup"
	"golang.org/x/sys/unix"
)

func run(command string, args []string) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	var keys values
	var role, repository, input, expected, destination, dbConfig string
	var keep int
	if command == "create" || command == "restore" {
		flags.StringVar(&role, "role", "", "server atau agent")
	}
	switch command {
	case "create":
		flags.StringVar(&repository, "repository", "", "direktori backup privat")
		flags.Var(&keys, "recipient", "kunci publik age, dapat diulang")
		flags.IntVar(&keep, "keep", 7, "jumlah snapshot sukses yang disimpan per identitas")
	case "verify", "unpack", "restore":
		flags.StringVar(&input, "archive", "", "arsip .hsbackup")
		flags.StringVar(&expected, "sha256", "", "checksum arsip dari bukti backup tepercaya")
		flags.Var(&keys, "identity", "file kunci age privat, dapat diulang")
		if command == "unpack" {
			flags.StringVar(&destination, "destination", "", "direktori baru untuk pemulihan offline")
		}
		if command == "restore" {
			flags.StringVar(&dbConfig, "database-env", "", "file konfigurasi PostgreSQL tujuan (server)")
		}
	default:
		return errors.New("perintah backup tidak dikenal")
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if len(keys) == 0 || flags.NArg() != 0 {
		return errors.New("lengkapi kunci dan opsi backup")
	}
	if command == "create" || command == "restore" {
		if os.Geteuid() != 0 || (role != "server" && role != "agent") {
			return errors.New("backup paket memerlukan root dan peran server atau agent")
		}
		if err := offline(role); err != nil {
			return err
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	managed := backup.ForRole(role)
	dsn := os.Getenv("HEEMALSCAN_DATABASE_URL")
	if command == "create" {
		var recipients []age.Recipient
		for _, key := range keys {
			r, err := age.ParseX25519Recipient(key)
			if err != nil {
				return fmt.Errorf("penerima age tidak valid: %w", err)
			}
			recipients = append(recipients, r)
		}
		receipt, err := managed.Create(ctx, repository, dsn, recipients, keep)
		if err != nil && receipt.Reason == "" {
			receipt.Reason = err.Error()
		}
		return errors.Join(err, printResult(receipt))
	}
	var identities []age.Identity
	for _, key := range keys {
		file, err := openFile(key, true)
		if err != nil {
			return err
		}
		ident, err := age.ParseIdentities(io.LimitReader(file, 64<<10))
		file.Close()
		if err != nil || len(ident) == 0 || len(ident)+len(identities) > 16 {
			return errors.New("file identitas age tidak valid")
		}
		identities = append(identities, ident...)
	}
	file, err := openFile(input, false)
	if err != nil {
		return err
	}
	defer file.Close()
	var receipt backup.Receipt
	switch command {
	case "unpack":
		receipt, err = backup.Extract(ctx, file, identities, expected, destination)
	case "restore":
		receipt, err = managed.Restore(ctx, file, identities, expected, dsn, dbConfig)
	default:
		receipt, err = backup.Inspect(file, identities, expected, nil)
	}
	if err != nil {
		return err
	}
	return printResult(receipt)
}

func openFile(path string, private bool) (*os.File, error) {
	if path == "" {
		return nil, errors.New("tentukan path file backup")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || (private && (info.Mode().Perm()&0077 != 0 || info.Size() > 64<<10)) {
		file.Close()
		return nil, errors.New("file backup atau private key tidak memenuhi syarat")
	}
	return file, nil
}

func offline(role string) error {
	units := []string{"heemalscan-" + role + ".service"}
	if role == "agent" {
		units = append(units, "heemalscan-quarantine.service")
	}
	for _, unit := range units {
		out, err := exec.Command("/usr/bin/systemctl", "show", "--property=ActiveState", "--value", unit).Output()
		if err != nil || (strings.TrimSpace(string(out)) != "inactive" && strings.TrimSpace(string(out)) != "failed") {
			return fmt.Errorf("%s harus berhenti selama backup atau restore", unit)
		}
	}
	return nil
}
