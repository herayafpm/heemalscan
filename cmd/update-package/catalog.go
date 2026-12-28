package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/herayafpm/heemalscan/internal/sigcatalog"
)

// runCatalog mengelola registri sumber hash dan menyusun katalog HSSIG1 untuk dikemas.
func runCatalog(args []string) error {
	if len(args) == 0 {
		return errors.New("gunakan: catalog add|build [opsi]")
	}
	flags := flag.NewFlagSet("catalog "+args[0], flag.ContinueOnError)
	switch args[0] {
	case "add":
		registry := flags.String("registry", "", "Berkas registri sumber (.hsreg), dibuat bila belum ada")
		var entry sigcatalog.Entry
		flags.StringVar(&entry.Category, "category", "", "malware atau backdoor")
		flags.StringVar(&entry.Severity, "severity", "", "high atau critical")
		flags.StringVar(&entry.Family, "family", "", "Kode keluarga, misalnya webshell.php-generic")
		flags.StringVar(&entry.Source, "source", "", "Kode sumber, misalnya own")
		note := flags.String("note", "", "Catatan satu baris, misalnya nomor kasus")
		var hashes []string
		flags.Func("sha256", "Hash SHA-256 tanpa berkas sampel (boleh diulang)", func(value string) error {
			hashes = append(hashes, value)
			return nil
		})
		if err := flags.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		if *registry == "" || (flags.NArg() == 0 && len(hashes) == 0) {
			return errors.New("sebutkan --registry dan sedikitnya satu berkas sampel atau --sha256")
		}
		var entries []sigcatalog.Entry
		for _, path := range flags.Args() {
			hash, err := sigcatalog.HashFile(path)
			if err != nil {
				return err
			}
			item := entry
			item.SHA256 = hash
			entries = append(entries, item)
		}
		for _, hash := range hashes {
			item := entry
			item.SHA256 = hash
			entries = append(entries, item)
		}
		added, err := sigcatalog.Add(*registry, *note, entries)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]int{"added": added, "skipped": len(entries) - added})
	case "build":
		version := flags.String("version", "", "Versi katalog x.y.z, sama dengan versi paket")
		output := flags.String("out", "", "Path baru untuk katalog HSSIG1")
		if err := flags.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		if *version == "" || *output == "" || flags.NArg() == 0 {
			return errors.New("gunakan: catalog build --version X --out FILE REGISTRI... (urutan menentukan prioritas)")
		}
		var registries [][]sigcatalog.Entry
		for _, path := range flags.Args() {
			file, err := os.Open(path)
			if err != nil {
				return err
			}
			entries, err := sigcatalog.ReadRegistry(file)
			file.Close()
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			registries = append(registries, entries)
		}
		catalog, summary, err := sigcatalog.Build(*version, registries...)
		if err != nil {
			return err
		}
		file, err := os.OpenFile(*output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		if _, err = file.Write(catalog); err == nil {
			err = file.Sync()
		}
		if err = errors.Join(err, file.Close()); err != nil {
			return errors.Join(err, os.Remove(*output))
		}
		return json.NewEncoder(os.Stdout).Encode(summary)
	default:
		return errors.New("perintah katalog tidak dikenal")
	}
}
