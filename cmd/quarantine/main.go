package main

import (
	"context"
	"flag"
	"fmt"
	"math"
	"os"
	"os/signal"
	"syscall"

	"github.com/herayafpm/heemalscan/internal/command"
	"github.com/herayafpm/heemalscan/internal/quarantineipc"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "serve" {
		flags := flag.NewFlagSet("serve", flag.ExitOnError)
		socket := flags.String("socket", "", "Path socket Unix privat")
		manifest := flags.String("manifest", "", "Manifest target lokal milik operator")
		uid := flags.Uint("peer-uid", 0, "UID controller yang boleh mengirim permintaan")
		gid := flags.Uint("socket-gid", 0, "GID akses socket")
		vault := flags.String("vault", "", "Direktori privat blob dan jurnal karantina (0700)")
		quota := flags.Int("quota-gib", 5, "Kuota brankas lokal dalam GiB")
		disk := flags.Int("minimum-disk-gib", 1, "Cadangan disk dalam GiB")
		percent := flags.Int("minimum-disk-percent", 10, "Cadangan disk dalam persen")
		_ = flags.Parse(os.Args[2:])
		if flags.NArg() != 0 || *socket == "" || *manifest == "" || *uid == 0 || *uid >= math.MaxUint32 || *gid >= math.MaxUint32 {
			flags.Usage()
			os.Exit(2)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err := quarantineipc.Serve(ctx, quarantineipc.Options{Socket: *socket, Manifest: *manifest, PeerUID: uint32(*uid), GroupID: uint32(*gid),
			Vault: *vault, QuotaGiB: *quota, DiskGiB: *disk, DiskPercent: *percent})
		stop()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	os.Exit(command.RunUnavailable("heemalscan-quarantine", os.Args[1:], os.Stdout, os.Stderr))
}
