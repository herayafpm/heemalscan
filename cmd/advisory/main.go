package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"time"

	"github.com/herayafpm/heemalscan/internal/advisories"
	"github.com/herayafpm/heemalscan/internal/buildinfo"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 1 && args[0] == "--version" {
		return json.NewEncoder(os.Stdout).Encode(buildinfo.Current())
	}
	if len(args) == 0 || (len(args) == 1 && (args[0] == "--help" || args[0] == "-h")) {
		fmt.Fprintln(os.Stderr, "Penggunaan: heemalscan-advisory pack --source SUMBER --archive ZIP --private-key PEM --serial NOMOR --data-at RFC3339 --out PAKET")
		return nil
	}
	if args[0] != "pack" {
		return errors.New("perintah advisori tidak dikenal")
	}
	flags := flag.NewFlagSet("pack", flag.ContinueOnError)
	source := flags.String("source", "", "Nama sumber advisori yang didukung")
	archive := flags.String("archive", "", "File ZIP OSV atau OVAL Ubuntu .xml.bz2")
	privateKey := flags.String("private-key", "", "File private key Ed25519 PKCS#8 PEM")
	serial := flags.Int64("serial", 0, "Nomor paket yang meningkat untuk sumber ini")
	dataAt := flags.String("data-at", "", "Waktu data hulu dalam RFC3339")
	output := flags.String("out", "", "Path baru untuk paket .hsadv")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	at, err := time.Parse(time.RFC3339, *dataAt)
	if flags.NArg() != 0 || err != nil || *archive == "" || *privateKey == "" || *output == "" {
		return errors.New("lengkapi path arsip, kunci, waktu data hulu, dan output baru")
	}
	key, err := advisories.ReadPrivateKey(*privateKey)
	if err != nil {
		return errors.New("private key Ed25519 tidak dapat dibaca")
	}
	defer clear(key)
	input, err := os.Open(*archive)
	if err != nil {
		return err
	}
	defer input.Close()
	out, err := os.OpenFile(*output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	valid := false
	defer func() {
		_ = out.Close()
		if !valid {
			_ = os.Remove(*output)
		}
	}()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := advisories.WritePackage(ctx, out, input, key, *source, *serial, at); err != nil {
		return err
	}
	if err := out.Sync(); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	valid = true
	return nil
}
