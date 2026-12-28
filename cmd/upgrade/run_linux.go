package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/herayafpm/heemalscan/internal/upgrade"
)

func run(args []string) error {
	if len(args) < 2 || (args[0] != "server" && args[0] != "agent") {
		return errors.New("gunakan heemalscan-{server,agent}-admin upgrade {apply|resume|rollback|status}")
	}
	if os.Geteuid() != 0 {
		return errors.New("upgrade paket memerlukan root")
	}
	h := upgrade.ForRole(args[0], os.Stderr)
	op := args[1]
	flags := flag.NewFlagSet(op, flag.ContinueOnError)
	var candidate, previous string
	switch op {
	case "apply":
		flags.StringVar(&candidate, "candidate", "", "arsip .hsupdate kandidat yang sudah ditandatangani")
		flags.StringVar(&previous, "previous", "", "arsip .hsupdate untuk rilis yang saat ini terpasang")
		fallthrough
	case "resume":
		flags.DurationVar(&h.Timeout, "drain-timeout", h.Timeout, "waktu maksimum menunggu pekerjaan aktif")
	case "rollback", "status":
	default:
		return errors.New("operasi upgrade tidak dikenal")
	}
	if err := flags.Parse(args[2:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || h.Timeout < time.Second || h.Timeout > 30*time.Minute {
		return errors.New("opsi upgrade tidak valid")
	}
	if op == "status" {
		j, err := h.Status()
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(j)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	j, err := h.Operate(ctx, op, candidate, previous)
	if j.ID != "" {
		err = errors.Join(err, json.NewEncoder(os.Stdout).Encode(j))
	}
	return err
}
