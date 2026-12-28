// Package command defines the entrypoint contract for components not yet enabled.
package command

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/herayafpm/heemalscan/internal/buildinfo"
)

// RunUnavailable never pretends to start a service or perform a security action.
func RunUnavailable(name string, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	version := flags.Bool("version", false, "Cetak versi executable")
	flags.Usage = func() {
		fmt.Fprintf(stderr, "Penggunaan: %s --version\nKomponen belum diimplementasikan.\n", name)
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "Argumen tidak dikenal.")
		return 2
	}
	if *version {
		if err := json.NewEncoder(stdout).Encode(buildinfo.Current()); err != nil {
			return 1
		}
		return 0
	}
	fmt.Fprintf(stderr, "%s belum diimplementasikan; tidak ada layanan atau tindakan yang dijalankan.\n", name)
	return 2
}
