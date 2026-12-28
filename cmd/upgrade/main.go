package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/herayafpm/heemalscan/internal/buildinfo"
)

func main() {
	args := os.Args[1:]
	if len(args) == 1 && args[0] == "--version" {
		_ = json.NewEncoder(os.Stdout).Encode(buildinfo.Current())
		return
	}
	if err := run(args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
