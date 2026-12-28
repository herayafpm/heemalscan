package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"time"

	"github.com/herayafpm/heemalscan/internal/advisories"
	"github.com/herayafpm/heemalscan/internal/buildinfo"
	"github.com/herayafpm/heemalscan/internal/licensing"
	"github.com/herayafpm/heemalscan/internal/updatepkg"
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
		fmt.Fprintln(os.Stderr, "Penggunaan: heemalscan-update-package pack|verify|catalog [opsi]")
		return nil
	}
	if args[0] == "catalog" {
		return runCatalog(args[1:])
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	switch args[0] {
	case "pack":
		var m updatepkg.Manifest
		flags.StringVar(&m.Kind, "kind", "", "rules, signatures, advisory, atau software")
		flags.StringVar(&m.Channel, "channel", "", "Kanal paket")
		flags.StringVar(&m.Version, "version", "", "Versi rilis SemVer")
		flags.Int64Var(&m.Serial, "serial", 0, "Nomor rilis yang meningkat pada kanal")
		flags.StringVar(&m.ReleasedAt, "released-at", "", "Tanggal rilis UTC RFC3339, presisi detik")
		flags.StringVar(&m.MinimumEngine, "minimum-engine", "", "Versi engine minimum SemVer")
		flags.StringVar(&m.DataAt, "data-at", "", "Tanggal snapshot hulu UTC untuk paket advisori")
		flags.StringVar(&m.Provenance, "provenance", "", "Identitas sumber rilis yang ditandatangani")
		flags.StringVar(&m.KeyID, "key-id", "", "ID kunci pembaruan")
		path := flags.String("payload", "", "Berkas aturan, arsip advisori, atau .deb")
		private := flags.String("private-key", "", "Kunci privat Ed25519 pembaruan")
		output := flags.String("out", "", "Path baru untuk paket")
		if err := flags.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		if flags.NArg() != 0 || *path == "" || *private == "" || *output == "" {
			return updatepkg.ErrInvalid
		}
		info, err := os.Lstat(*private)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
			return errors.New("kunci privat pembaruan harus berupa file privat")
		}
		key, err := advisories.ReadPrivateKey(*private)
		if err != nil {
			return err
		}
		defer clear(key)
		input, err := os.Open(*path)
		if err != nil {
			return err
		}
		defer input.Close()
		file, err := os.OpenFile(*output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		err = updatepkg.Write(ctx, file, input, m, key, time.Now())
		if err == nil {
			err = file.Sync()
		}
		err = errors.Join(err, file.Close())
		if err != nil {
			return errors.Join(err, os.Remove(*output))
		}
		return nil
	case "verify":
		path := flags.String("package", "", "Berkas .hsupdate")
		engine := flags.String("engine", buildinfo.Current().Version, "Versi engine tujuan")
		var trust licensing.TrustFiles
		flags.Func("trust", "Kunci publik pembaruan ID=FILE", trust.Add)
		if err := flags.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		if flags.NArg() != 0 || *path == "" || len(trust) == 0 {
			return updatepkg.ErrInvalid
		}
		keys, err := trust.Load()
		if err != nil {
			return err
		}
		input, err := os.Open(*path)
		if err != nil {
			return err
		}
		defer input.Close()
		p, err := updatepkg.Read(ctx, input, keys, *engine, time.Now())
		if err != nil {
			return err
		}
		defer p.Close()
		return json.NewEncoder(os.Stdout).Encode(p.Manifest)
	default:
		return errors.New("perintah paket pembaruan tidak dikenal")
	}
}
