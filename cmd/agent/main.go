package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentclient"
	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/buildinfo"
	"github.com/herayafpm/heemalscan/internal/command"
	"github.com/herayafpm/heemalscan/internal/licensing"
	"github.com/herayafpm/heemalscan/internal/maintenance"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"github.com/herayafpm/heemalscan/internal/updatepkg"
	"github.com/herayafpm/heemalscan/internal/workerbox"
)

func main() {
	args := os.Args[1:]
	if len(args) == 1 && args[0] == "--protocol-version" {
		fmt.Println(agentlink.ProtocolVersion)
		return
	}
	if len(args) == 1 && args[0] == "--spool-version" {
		fmt.Println(agentclient.SpoolSchema)
		return
	}
	if len(args) == 1 && args[0] == "--version" {
		os.Exit(command.RunUnavailable("heemalscan-agent", args, os.Stdout, os.Stderr))
	}
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(os.Stderr, "Penggunaan: heemalscan-agent <enroll|heartbeat|renew|run|sync|schedule|approve-target|inspect-file|scan-status|quarantine-status|inventory> --state-dir DIREKTORI")
		if len(args) == 0 {
			os.Exit(2)
		}
		return
	}
	if err := run(args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	mode := args[0]
	switch mode {
	case "enroll", "heartbeat", "renew", "run", "sync", "schedule", "approve-target", "inspect-file", "scan-status", "quarantine-status", "inventory":
	default:
		return errors.New("perintah agent tidak dikenal")
	}
	options := flag.NewFlagSet(mode, flag.ContinueOnError)
	directory := options.String("state-dir", "", "Direktori privat identitas lokal")
	var center, rootCA, name *string
	var licenseTrust, updateTrust licensing.TrustFiles
	options.Func("license-trust", "Kunci publik penerbit ID=FILE_PEM; dapat diulang", licenseTrust.Add)
	options.Func("update-trust", "Kunci publik paket pembaruan ID=FILE_PEM; dapat diulang", updateTrust.Add)
	var scheduleTarget, scheduleProfile *string
	var scheduleMinutes *int
	var target, root, relative string
	var quarantineSocket string
	var maintenancePath, readyPath string
	if mode == "run" {
		options.StringVar(&maintenancePath, "maintenance-file", "", "Marker pemeliharaan operator")
		options.StringVar(&readyPath, "maintenance-ready-file", "", "Bukti drain untuk operator")
	}
	var worker workerbox.Options
	var uid, gid uint
	if mode == "enroll" {
		center = options.String("server", "", "Origin HTTPS listener agent")
		rootCA = options.String("server-ca", "", "File CA HTTPS pusat bila memakai CA privat")
		hostname, _ := os.Hostname()
		name = options.String("name", hostname, "Nama server pada dashboard")
	}
	if mode == "schedule" {
		scheduleTarget = options.String("target", "", "UUID target aktif")
		scheduleProfile = options.String("profile", "quick", "Profil quick atau full")
		scheduleMinutes = options.Int("every-minutes", -1, "Interval jadwal dalam menit. Gunakan 0 untuk menghapus.")
	}
	if mode == "approve-target" {
		options.StringVar(&target, "target", "", "UUID target dari dashboard")
		options.StringVar(&root, "root", "", "Direktori absolut persis seperti di dashboard")
	}
	if mode == "inspect-file" || mode == "scan-status" {
		options.StringVar(&target, "target", "", "UUID target aktif yang disetujui")
		options.StringVar(&relative, "path", "", "Path file relatif terhadap direktori target")
	}
	if mode == "quarantine-status" {
		options.StringVar(&target, "target", "", "UUID target yang ingin ditampilkan")
	}
	if mode == "inventory" {
		options.StringVar(&target, "target", "", "UUID target aktif yang disetujui")
	}
	if mode == "inventory" || mode == "run" || mode == "sync" {
		options.StringVar(&worker.InventoryEnvironment, "inventory-python-env", "", "Path relatif environment Python di dalam target")
		options.StringVar(&worker.InventoryRuntimes, "inventory-host-runtimes", "", "Runtime sistem yang dapat diperiksa: php,node,python")
	}
	if mode == "run" || mode == "sync" {
		options.StringVar(&quarantineSocket, "quarantine-socket", "", "Socket Unix helper karantina lokal")
	}
	if mode == "approve-target" || mode == "inspect-file" || mode == "inventory" || mode == "run" || mode == "sync" {
		options.StringVar(&worker.Binary, "worker-bin", "", "Binary worker lokal tepercaya")
		options.StringVar(&worker.Cgroup, "worker-cgroup", "", "Subgrup cgroup v2 khusus worker")
		options.UintVar(&uid, "worker-uid", 0, "UID sistem khusus worker")
		options.UintVar(&gid, "worker-gid", 0, "GID sistem khusus worker")
		options.IntVar(&worker.CPUPercent, "worker-cpu-percent", 50, "Batas CPU lokal dalam persen dari satu core")
		options.IntVar(&worker.MemoryMiB, "worker-memory-mib", 512, "Batas memori lokal dalam MiB")
		options.DurationVar(&worker.Timeout, "worker-timeout", 60*time.Second, "Batas waktu lokal worker")
		options.IntVar(&worker.DiskGiB, "minimum-disk-gib", 1, "Cadangan disk lokal dalam GiB")
		options.IntVar(&worker.DiskPercent, "minimum-disk-percent", 10, "Cadangan disk lokal dalam persen")
	}
	if err := options.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return errors.New("argumen agent tidak valid")
	}
	if *directory == "" || options.NArg() != 0 {
		return errors.New("tentukan --state-dir tanpa argumen tambahan")
	}
	if runtime.GOOS != "linux" {
		return errors.New("operasi agent didukung di Linux")
	}
	keys, err := licenseTrust.Load()
	if err != nil {
		return err
	}
	if mode == "enroll" && len(keys) == 0 {
		return errors.New("pendaftaran memerlukan --license-trust ID=FILE_PEM")
	}
	updateKeys, err := updateTrust.Load()
	if err != nil {
		return err
	}
	configuredWorker := mode == "approve-target" || mode == "inspect-file" || mode == "inventory" ||
		quarantineSocket != "" || worker.InventoryEnvironment != "" || worker.InventoryRuntimes != ""
	options.Visit(func(f *flag.Flag) {
		if strings.HasPrefix(f.Name, "worker-") || strings.HasPrefix(f.Name, "minimum-disk-") {
			configuredWorker = true
		}
	})
	worker.UID, worker.GID, worker.DiskPath = uint32(uid), uint32(gid), *directory
	if configuredWorker && (uid >= math.MaxUint32 || gid >= math.MaxUint32 || !worker.Valid()) {
		return errors.New("tetapkan worker-bin, worker-cgroup, worker-uid, worker-gid dan batas sumber daya yang valid")
	}
	if configuredWorker {
		if err := workerbox.PrepareController(); err != nil {
			return err
		}
	}
	if !worker.ValidInventory() || (mode == "inventory" && target == "") {
		return errors.New("tentukan target, environment relatif dan runtime inventaris yang valid")
	}
	if quarantineSocket != "" && !targetpath.Absolute(quarantineSocket) {
		return errors.New("path socket karantina harus absolut dan kanonis")
	}
	if mode == "approve-target" && (target == "" || root == "") {
		return errors.New("tentukan --target dan --root")
	}
	if mode == "inspect-file" && (target == "" || relative == "") {
		return errors.New("tentukan --target dan --path")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	store, err := agentclient.OpenStore(*directory, mode == "enroll")
	if err != nil {
		return err
	}
	defer store.Close()
	state, err := store.Read()
	if mode == "enroll" {
		if !errors.Is(err, os.ErrNotExist) {
			return errors.New("identitas sudah ada atau file identitas tidak dapat dibaca")
		}
		if !updatepkg.SeparateKeys(updateKeys, keys) {
			return updatepkg.ErrUntrusted
		}
		return enroll(ctx, store, *center, *rootCA, *name, keys, updateKeys)
	}
	if err != nil {
		return err
	}
	if len(keys) > 0 {
		state.LicenseKeys = keys
	}
	if len(updateKeys) > 0 {
		state.UpdateKeys = updateKeys
	}
	if !updatepkg.SeparateKeys(state.UpdateKeys, state.LicenseKeys) {
		return updatepkg.ErrUntrusted
	}
	if len(keys) > 0 || len(updateKeys) > 0 {
		if err = store.Write(state); err != nil {
			return err
		}
	}
	version := buildinfo.Current().Version
	switch mode {
	case "heartbeat":
		if err := agentclient.Heartbeat(ctx, store, &state, version); err != nil {
			return err
		}
		fmt.Println("Heartbeat diterima pusat.")
	case "renew":
		rotated, err := agentclient.Renew(ctx, store, &state)
		if err != nil {
			return err
		}
		if rotated {
			fmt.Println("Sertifikat agent diperbarui.")
		} else {
			fmt.Println("Sertifikat belum memasuki jadwal rotasi.")
		}
	case "run", "sync", "schedule", "approve-target", "inspect-file", "scan-status", "quarantine-status", "inventory":
		spool, err := store.OpenSpoolWithQuota(ctx, state.AgentID, state.SpoolQuotaMiB)
		if err != nil {
			return err
		}
		defer spool.Close()
		switch mode {
		case "inventory":
			report, err := agentclient.CollectTargetInventory(ctx, spool, state, target, worker)
			if report.Coverage != "" {
				return errors.Join(err, json.NewEncoder(os.Stdout).Encode(report))
			}
			return err
		case "quarantine-status":
			records, err := spool.QuarantineRecords(ctx, target)
			if err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(records)
		case "scan-status":
			observations, err := spool.Observations(ctx, target, relative)
			if err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(observations)
		case "inspect-file":
			return json.NewEncoder(os.Stdout).Encode(agentclient.InspectTargetFile(ctx, spool, state, target, relative, worker))
		case "approve-target":
			if err := agentclient.ApproveTarget(ctx, spool, state, target, root, worker); err != nil {
				return err
			}
			fmt.Println("Target disetujui dan aktif.")
		case "schedule":
			if *scheduleMinutes < 0 || *scheduleMinutes > 43200 {
				return errors.New("interval jadwal tidak valid")
			}
			if *scheduleMinutes > 0 {
				if err := agentclient.ActiveTarget(ctx, state, *scheduleTarget); err != nil {
					return err
				}
			}
			if err := spool.Schedule(ctx, *scheduleTarget, *scheduleProfile, *scheduleMinutes, time.Now()); err != nil {
				return err
			}
			fmt.Println("Jadwal lokal diperbarui.")
		case "sync":
			scanner := agentclient.NewScannerWithQuarantine(spool, worker, quarantineSocket)
			check, done := context.WithTimeout(ctx, 4*time.Second)
			err := scanner.ReconcileQuarantine(check)
			done()
			if err != nil {
				fmt.Fprintln(os.Stderr, "Rekonsiliasi karantina tertunda:", err)
			}
			return runJobs(ctx, spool, state, scanner)
		case "run":
			return runAgent(ctx, store, spool, state, version, agentclient.NewScannerWithQuarantine(spool, worker, quarantineSocket), maintenancePath, readyPath)
		}
	}
	return nil
}

func enroll(ctx context.Context, store *agentclient.Store, center, caPath, name string, keys, updateKeys map[string]ed25519.PublicKey) error {
	if _, err := agentclient.HTTPSOrigin(center); err != nil {
		return err
	}
	var ca string
	if caPath != "" {
		input, err := os.Open(caPath)
		if err != nil {
			return err
		}
		defer input.Close()
		value, err := io.ReadAll(io.LimitReader(input, 64*1024+1))
		if err != nil || len(value) > 64*1024 || len(strings.TrimSpace(string(value))) == 0 {
			return errors.New("file CA HTTPS pusat tidak dapat dibaca")
		}
		ca = string(value)
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 128))
	if err != nil {
		return errors.New("token enrollment tidak dapat dibaca dari stdin")
	}
	state, err := agentclient.Enroll(ctx, center, ca, name, buildinfo.Current().Version, strings.TrimSpace(string(raw)), keys)
	clear(raw)
	if err != nil {
		return err
	}
	state.UpdateKeys = updateKeys
	if err := store.Write(state); err != nil {
		return fmt.Errorf("identitas agent %s diterbitkan tetapi gagal disimpan: %w", state.AgentID, err)
	}
	fmt.Println(state.AgentID)
	return nil
}

func runJobs(ctx context.Context, spool *agentclient.Spool, state agentclient.State, scanner *agentclient.Scanner) error {
	scanner.SetWorkerConcurrency(state.FileWorkerConcurrency)
	slots := state.FullScanConcurrency
	if slots < 1 {
		slots = 1
	}
	stale, err := agentclient.RunJobsWithConcurrency(ctx, spool, state, scanner, slots)
	if stale > 0 {
		fmt.Fprintf(os.Stderr, "%d hasil kedaluwarsa dikonfirmasi pusat tanpa perubahan job.\n", stale)
	}
	return err
}

func runAgent(ctx context.Context, store *agentclient.Store, spool *agentclient.Spool, state agentclient.State, version string, scanner *agentclient.Scanner, maintenancePath, readyPath string) error {
	ctx, stop := context.WithCancelCause(ctx)
	var tasks sync.WaitGroup
	defer func() { stop(nil); tasks.Wait() }()
	var current atomic.Value
	current.Store(state)
	gate := maintenance.Gate{Path: maintenancePath}
	tasks.Go(func() {
		if gate.WaitActive(ctx) {
			scanner.Watch(ctx, func() agentclient.State { return current.Load().(agentclient.State) }, func(err error) { fmt.Fprintln(os.Stderr, err) })
		}
	})
	tasks.Go(func() {
		if !gate.WaitActive(ctx) {
			return
		}
		heartbeatInterval := time.Minute
		heartbeat := time.NewTimer(heartbeatInterval)
		defer heartbeat.Stop()
		var sampler agentclient.HealthSampler
		for ctx.Err() == nil {
			if rotated, err := agentclient.Renew(ctx, store, &state); err != nil && ctx.Err() == nil {
				fmt.Fprintln(os.Stderr, "Rotasi sertifikat tertunda:", err)
			} else if rotated {
				current.Store(state)
			}
			nextPolicy, err := agentclient.HeartbeatWithPolicy(ctx, store, &state, version, sampler.Sample(ctx, store, spool))
			if err != nil && ctx.Err() == nil {
				var response agentclient.HTTPError
				if errors.As(err, &response) && response.Status == 401 {
					stop(err)
					return
				}
				fmt.Fprintln(os.Stderr, "Heartbeat tertunda:", err)
			} else {
				current.Store(state)
				if nextPolicy.Interval >= 5*time.Second && nextPolicy.Interval <= 30*time.Minute {
					heartbeatInterval = nextPolicy.Interval
				}
				if nextPolicy.SpoolQuotaMiB >= 16 && nextPolicy.SpoolQuotaMiB <= 65536 {
					if err := spool.SetQuotaMiB(ctx, nextPolicy.SpoolQuotaMiB); err != nil && ctx.Err() == nil {
						fmt.Fprintln(os.Stderr, "Kuota antrean agent tidak dapat diterapkan:", err)
					}
				}
				if nextPolicy.FileWorkerConcurrency > 0 {
					scanner.SetWorkerConcurrency(nextPolicy.FileWorkerConcurrency)
				}
			}
			if !heartbeat.Stop() {
				select {
				case <-heartbeat.C:
				default:
				}
			}
			heartbeat.Reset(heartbeatInterval)
			select {
			case <-ctx.Done():
				return
			case <-heartbeat.C:
			}
		}
	})
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	lastMode := ""
	for ctx.Err() == nil {
		mode := maintenance.Mode(maintenancePath)
		if readyPath != "" && mode != lastMode {
			if err := writeMaintenanceReady(readyPath, mode, version); err != nil {
				return err
			}
			lastMode = mode
		}
		if mode == maintenance.Active {
			if err := runJobs(ctx, spool, current.Load().(agentclient.State), scanner); err != nil && ctx.Err() == nil {
				var response agentclient.HTTPError
				if errors.As(err, &response) && response.Status == 401 {
					return err
				}
				fmt.Fprintln(os.Stderr, "Sinkronisasi pekerjaan tertunda:", err)
			}
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	err := context.Cause(ctx)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func writeMaintenanceReady(path, mode, version string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".ready-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = fmt.Fprintln(f, mode, version)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
