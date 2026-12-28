package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"time"

	"github.com/herayafpm/heemalscan/internal/buildinfo"
	"github.com/herayafpm/heemalscan/internal/licensing"
	"github.com/herayafpm/heemalscan/internal/licensing/issuer"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 1 && args[0] == "--version" {
		return json.NewEncoder(stdout).Encode(buildinfo.Current())
	}
	if len(args) == 0 || (len(args) == 1 && (args[0] == "--help" || args[0] == "-h")) {
		fmt.Fprintln(stderr, "Penggunaan: heemalscan-license-issuer issue|renew|revoke|transfer|export|history|activation-code [opsi]")
		return nil
	}
	kind := args[0]
	if kind == "activation-code" {
		return activationCode(args[1:], stdout, stderr)
	}
	switch kind {
	case "issue", "renew", "revoke", "transfer", "export", "history":
	default:
		return errors.New("perintah lisensi tidak dikenal")
	}
	flags := flag.NewFlagSet(kind, flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("registry", "", "File SQLite privat milik penerbit")
	var change issuer.Change
	change.Kind = kind
	flags.StringVar(&change.LicenseID, "license-id", "", "ID lisensi; otomatis jika issue tanpa ID")
	var licenseOut, revocationOut, privateKey, plan string
	var revision int64
	if kind != "history" {
		if kind != "revoke" {
			flags.StringVar(&licenseOut, "out", "", "Path baru untuk berkas lisensi")
		}
		if kind == "transfer" || kind == "revoke" || kind == "export" {
			flags.StringVar(&revocationOut, "revocation-out", "", "Path baru untuk berkas revokasi")
		}
	}
	if kind == "export" {
		flags.Int64Var(&revision, "revision", 0, "Revisi yang diekspor; default peristiwa terbaru")
	} else if kind != "history" {
		flags.StringVar(&privateKey, "private-key", "", "File private key Ed25519 PKCS#8 PEM")
		flags.StringVar(&change.KeyID, "key-id", "", "ID kunci publik yang didistribusikan ke pelanggan")
		if kind != "issue" {
			flags.Int64Var(&change.ExpectedRevision, "expect-revision", 0, "Revisi terbaru yang diketahui penerbit")
		}
	}
	if kind == "issue" {
		flags.StringVar(&change.CustomerID, "customer-id", "", "ID pelanggan tanpa data pribadi")
	}
	if kind == "issue" || kind == "transfer" {
		flags.StringVar(&change.Binding, "binding", "", "Hash kunci publik instalasi")
	}
	if kind == "issue" || kind == "renew" {
		flags.StringVar(&plan, "plan", "", "trial, subscription, atau perpetual")
		flags.Func("max-agents", "Kuota agent", func(raw string) error {
			value, err := strconv.Atoi(raw)
			if err == nil {
				change.MaxAgents = &value
			}
			return err
		})
		flags.Func("feature", "Kode fitur. Ulangi per fitur; gunakan none untuk mengosongkan daftar.", func(value string) error {
			if value == "none" {
				if change.Features != nil {
					return licensing.ErrInvalid
				}
				change.Features = []string{}
			} else {
				if change.Features != nil && len(change.Features) == 0 {
					return licensing.ErrInvalid
				}
				change.Features = append(change.Features, value)
			}
			return nil
		})
		flags.Func("valid-from", "Awal berlaku RFC3339; default waktu penerbitan", dateFlag(&change.ValidFrom))
		flags.Func("updates-until", "Batas tanggal rilis pembaruan RFC3339", dateFlag(&change.UpdatesUntil))
		flags.Func("expires-at", "Akhir berlaku RFC3339; none untuk perpetual tanpa expiry", func(raw string) error {
			var date string
			if raw != "none" {
				if err := dateFlag(&date)(raw); err != nil {
					return err
				}
			}
			change.ExpiresAt = &date
			return nil
		})
	}
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || *path == "" || (kind != "issue" && !licensing.ValidLicenseID(change.LicenseID)) ||
		(kind == "export" && licenseOut == "" && revocationOut == "") {
		return errors.New("lengkapi parameter perintah lisensi")
	}
	if licenseOut != "" && licenseOut == revocationOut {
		return errors.New("path lisensi dan revokasi harus berbeda")
	}
	var key ed25519.PrivateKey
	if kind != "history" && kind != "export" {
		if privateKey == "" || change.KeyID == "" || (kind != "issue" && change.ExpectedRevision < 1) {
			return errors.New("private key, key_id, dan revisi yang diharapkan wajib sesuai operasi")
		}
		var err error
		key, err = readPrivateKey(privateKey)
		if err != nil {
			return err
		}
		defer clear(key)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	registry, err := issuer.Open(ctx, *path, kind == "issue")
	if err != nil {
		return err
	}
	defer registry.Close()
	output := json.NewEncoder(stdout)
	if kind == "history" {
		events, err := registry.History(ctx, change.LicenseID)
		if err != nil {
			return err
		}
		return output.Encode(events)
	}
	var event issuer.Event
	if kind == "export" {
		event, err = registry.Export(ctx, change.LicenseID, revision)
	} else {
		change.Plan = licensing.Plan(plan)
		event, err = registry.Apply(ctx, change, key, time.Now())
	}
	if err != nil {
		return err
	}
	if err = output.Encode(event); err != nil {
		return err
	}
	if licenseOut != "" {
		if err = writeArtifact(licenseOut, event.License); err != nil {
			return fmt.Errorf("lisensi tercatat pada revisi %d. Ekspor ulang dengan export: %w", event.Revision, err)
		}
	}
	if revocationOut != "" {
		if err = writeArtifact(revocationOut, event.Revocation); err != nil {
			return fmt.Errorf("revokasi tercatat pada revisi %d. Ekspor ulang dengan export: %w", event.Revision, err)
		}
	}
	return nil
}

func activationCode(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("activation-code", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("registry", "", "Registri SQLite penerbit")
	id := flags.String("license-id", "", "ID lisensi")
	revision := flags.Int64("expect-revision", 0, "Revisi terbaru yang akan diaktifkan")
	lifetime := flags.Duration("expires-in", 24*time.Hour, "Masa berlaku kode, maksimal 168 jam")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || *path == "" {
		return licensing.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	r, err := issuer.Open(ctx, *path, false)
	if err != nil {
		return err
	}
	defer r.Close()
	code, err := r.CreateCode(ctx, *id, *revision, *lifetime, time.Now())
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, code)
	return err
}

func dateFlag(out *string) func(string) error {
	return func(value string) error {
		at, err := time.Parse(time.RFC3339, value)
		if err != nil || at.Nanosecond() != 0 {
			return errors.New("tanggal harus memakai RFC3339 dengan presisi detik")
		}
		*out = at.UTC().Format(time.RFC3339)
		return nil
	}
}

func readPrivateKey(path string) (ed25519.PrivateKey, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return nil, errors.New("private key penerbit harus berupa file privat")
	}
	data, err := licensing.ReadArtifactFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, licensing.ErrInvalid
	}
	defer clear(block.Bytes)
	if block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, licensing.ErrInvalid
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, licensing.ErrInvalid
	}
	return key, nil
}

func writeArtifact(path string, data []byte) error {
	if len(data) == 0 {
		return issuer.ErrNotFound
	}
	output, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := output.Write(data)
	syncErr := output.Sync()
	closeErr := output.Close()
	if err = errors.Join(writeErr, syncErr, closeErr); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return nil
}
