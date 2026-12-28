package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/herayafpm/heemalscan/internal/command"
	"github.com/herayafpm/heemalscan/internal/detect"
	"github.com/herayafpm/heemalscan/internal/workerbox"
)

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--help" || os.Args[1] == "-h") {
		fmt.Fprintln(os.Stdout, "Penggunaan: heemalscan-worker --version | --check-host | --validate-rules < aturan.json")
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--validate-rules" {
		if err := validateRules(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		return
	}
	if len(os.Args) == 2 {
		var work func() error
		switch os.Args[1] {
		case "--check-host":
			work = workerbox.CheckHost
		case "--target-probe":
			work = workerbox.ProbeWorker
		case "--inspect-file":
			work = workerbox.InspectWorker
		case "--inspect-upload":
			work = workerbox.UploadWorker
		case "--inventory":
			work = workerbox.InventoryWorker
		}
		if work != nil {
			err := work()
			if err == nil {
				return
			}
			fmt.Fprintln(os.Stderr, err)
			if errors.Is(err, workerbox.ErrDenied) {
				os.Exit(4)
			}
			os.Exit(5)
		}
	}
	os.Exit(command.RunUnavailable("heemalscan-worker", os.Args[1:], os.Stdout, os.Stderr))
}

func validateRules() error {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, detect.MaxRuleSetBytes+1))
	if err != nil {
		return errors.New("paket aturan tidak dapat dibaca dari stdin")
	}
	engine, err := detect.Compile(raw)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"schema_version": 1, "version": engine.Version()})
}
