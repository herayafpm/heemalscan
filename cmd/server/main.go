package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"heemalscan.local/heemalscan/internal/advisories"
	"heemalscan.local/heemalscan/internal/agentlink"
	"heemalscan.local/heemalscan/internal/agents"
	"heemalscan.local/heemalscan/internal/auth"
	"heemalscan.local/heemalscan/internal/buildinfo"
	"heemalscan.local/heemalscan/internal/config"
	"heemalscan.local/heemalscan/internal/containment"
	"heemalscan.local/heemalscan/internal/jobs"
	"heemalscan.local/heemalscan/internal/licensing"
	"heemalscan.local/heemalscan/internal/maintenance"
	"heemalscan.local/heemalscan/internal/notify"
	"heemalscan.local/heemalscan/internal/schemaplan"
	"heemalscan.local/heemalscan/internal/server"
	"heemalscan.local/heemalscan/internal/targets"
	"heemalscan.local/heemalscan/internal/updatepkg"
	"heemalscan.local/heemalscan/internal/uploads"
	"heemalscan.local/heemalscan/internal/vulnerabilities"
	"heemalscan.local/heemalscan/internal/workerbox"
	"heemalscan.local/heemalscan/web"
)

func main() {
	if err := run(); err != nil {
		slog.Error("server berhenti", "error", err)
		os.Exit(1)
	}
}

func run() error {
	address := flag.String("listen", "127.0.0.1:8080", "Alamat loopback untuk pengembangan lokal")
	version := flag.Bool("version", false, "Cetak versi executable")
	protocol := flag.Bool("protocol-version", false, "Cetak versi protokol agent")
	issueBootstrap := flag.Bool("issue-bootstrap", false, "Terbitkan token admin pertama")
	keygen := flag.Bool("generate-auth-key", false, "Buat kunci autentikasi Base64")
	tlsCert := flag.String("tls-cert", "", "File sertifikat TLS")
	tlsKey := flag.String("tls-key", "", "File private key TLS")
	agentListen := flag.String("agent-listen", "", "Alamat HTTPS khusus agent")
	agentPKI := flag.String("agent-pki-dir", "", "Direktori PKI instalasi")
	initAgentPKI := flag.String("init-agent-pki", "", "Buat PKI agent pada direktori baru")
	checkListeners := flag.Bool("check-listeners", false, "Periksa ketersediaan kedua alamat listener")
	maintenanceFile := flag.String("maintenance-file", "", "Marker pemeliharaan privat operator")
	schemaPlan := flag.String("schema-plan", "", "Daftar checksum migrasi yang diterima build ini")
	var localLicense offlineLicense
	localLicense.register(flag.CommandLine)
	var updateTrust licensing.TrustFiles
	flag.Func("update-trust", "Kunci publik paket pembaruan ID=FILE_PEM; dapat diulang", updateTrust.Add)
	licenseOrigin := flag.String("license-origin", "", "Origin HTTPS layanan aktivasi penerbit")
	licenseCA := flag.String("license-ca", "", "CA HTTPS privat untuk layanan penerbit")
	advisoryOnline := flag.Bool("advisory-online", false, "Aktifkan pembaruan otomatis dari sumber OSV dan Canonical")
	advisoryPublicKey := flag.String("advisory-public-key", "", "Kunci publik Ed25519 PEM yang dipercaya untuk paket advisori offline")
	var uploadOptions uploads.Options
	flag.StringVar(&uploadOptions.Staging, "upload-staging-dir", "", "Direktori privat upload dashboard (0700)")
	flag.StringVar(&uploadOptions.Worker.Binary, "upload-worker-bin", "", "Binary worker Linux untuk scan upload")
	flag.StringVar(&uploadOptions.Worker.Cgroup, "upload-worker-cgroup", "", "Subgrup cgroup v2 khusus worker upload")
	uploadUID := flag.Uint("upload-worker-uid", 0, "UID sistem khusus worker upload")
	uploadGID := flag.Uint("upload-worker-gid", 0, "GID sistem khusus worker upload")
	flag.IntVar(&uploadOptions.FileMiB, "upload-max-mib", 100, "Ukuran upload per file dalam MiB")
	flag.IntVar(&uploadOptions.QuotaMiB, "upload-quota-mib", 1024, "Kuota total staging upload dalam MiB")
	flag.Parse()
	if flag.NArg() != 0 {
		return errors.New("argumen tidak dikenal")
	}
	if *version {
		return json.NewEncoder(os.Stdout).Encode(buildinfo.Current())
	}
	if *protocol {
		_, err := fmt.Fprintln(os.Stdout, agentlink.ProtocolVersion)
		return err
	}
	if localLicense.requested() {
		if *keygen || *initAgentPKI != "" || *issueBootstrap || *agentListen != "" {
			return errors.New("jalankan perintah lisensi offline secara terpisah")
		}
		return localLicense.run(*agentPKI, time.Now(), os.Stdout)
	}
	if *keygen {
		_, err := fmt.Fprintln(os.Stdout, generateAuthKey())
		return err
	}
	if *initAgentPKI != "" {
		return agents.GeneratePKI(*initAgentPKI)
	}
	if err := server.ValidateListen(*address); err != nil {
		return err
	}
	if *checkListeners {
		return verifyListenerAddresses(*address, *agentListen)
	}
	databaseURL := os.Getenv("HEEMALSCAN_DATABASE_URL")
	if len(updateTrust) > 0 && (databaseURL == "" || *issueBootstrap || *agentPKI == "") {
		return errors.New("pembaruan bertanda tangan memerlukan PostgreSQL, TLS dan PKI instalasi")
	}
	if (len(localLicense.trust) > 0 || *licenseOrigin != "" || *licenseCA != "") &&
		(databaseURL == "" || *issueBootstrap || *agentPKI == "") {
		return errors.New("konfigurasi lisensi memerlukan PostgreSQL, TLS, dan --agent-pki-dir")
	}
	if *licenseCA != "" && *licenseOrigin == "" {
		return errors.New("--license-ca memerlukan --license-origin")
	}
	if (*advisoryOnline || *advisoryPublicKey != "") && (databaseURL == "" || *issueBootstrap) {
		return errors.New("pembaruan advisori memerlukan PostgreSQL dan TLS")
	}
	var advisoryKey ed25519.PublicKey
	if *advisoryPublicKey != "" {
		var err error
		advisoryKey, err = advisories.ReadPublicKey(*advisoryPublicKey)
		if err != nil {
			return errors.New("kunci publik paket advisori tidak dapat dimuat")
		}
	}
	uploadEnabled := uploadOptions.Staging != "" || uploadOptions.Worker.Binary != "" || uploadOptions.Worker.Cgroup != "" || *uploadUID != 0 || *uploadGID != 0
	if uploadEnabled {
		if err := workerbox.PrepareController(); err != nil {
			return err
		}
		if databaseURL == "" || *issueBootstrap || *uploadUID >= math.MaxUint32 || *uploadGID >= math.MaxUint32 {
			return errors.New("upload dashboard memerlukan PostgreSQL, TLS, dan UID/GID worker Linux")
		}
		uploadOptions.Worker = workerbox.Options{Binary: uploadOptions.Worker.Binary, Cgroup: uploadOptions.Worker.Cgroup,
			UID: uint32(*uploadUID), GID: uint32(*uploadGID), CPUPercent: 50, MemoryMiB: 512, Timeout: 60 * time.Second, DiskGiB: 1, DiskPercent: 10}
	}
	if (*agentListen != "" && *agentPKI == "") || (*agentPKI != "" && (databaseURL == "" || *issueBootstrap)) {
		return errors.New("listener agent memerlukan --agent-listen, --agent-pki-dir, PostgreSQL, dan TLS")
	}
	var authority *agents.Authority
	if *agentListen != "" {
		host, _, err := net.SplitHostPort(*agentListen)
		if err != nil || net.ParseIP(host) == nil {
			return errors.New("alamat listener agent harus berupa IP dan port")
		}
		authority, err = agents.LoadAuthority(*agentPKI)
		if err != nil {
			return err
		}
	}
	if *issueBootstrap && databaseURL == "" {
		return errors.New("tetapkan HEEMALSCAN_DATABASE_URL untuk menerbitkan token bootstrap")
	}
	if !*issueBootstrap && ((*tlsCert == "") != (*tlsKey == "") || (databaseURL != "" && *tlsCert == "")) {
		return errors.New("konfigurasikan --tls-cert dan --tls-key untuk mode autentikasi")
	}
	var service *auth.Service
	var configuration *config.Service
	var agentService *agents.Service
	var queue *jobs.Service
	var scope *targets.Service
	var upload *uploads.Service
	var life *containment.Service
	var updates *advisories.Service
	var matches *vulnerabilities.Service
	var licenses *licensing.Customer
	var packages *updatepkg.Service
	var notifications *notify.Service
	if databaseURL != "" {
		startup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		configured, pool, installationKey, err := newAuthService(startup, databaseURL)
		if err != nil {
			cancel()
			return err
		}
		defer clear(installationKey)
		defer pool.Close()
		service = configured
		if *schemaPlan != "" && !*issueBootstrap {
			plan, err := schemaplan.Open(*schemaPlan)
			if err == nil {
				err = schemaplan.Require(startup, pool, plan)
			}
			if err != nil {
				cancel()
				return err
			}
		}
		if !*issueBootstrap {
			configuration, err = config.New(pool)
			if err == nil && *agentPKI != "" {
				licenses, err = customerLicense(startup, pool, *agentPKI, localLicense.trust, *licenseOrigin, *licenseCA)
			}
			if err == nil && configuration.RequireSchema(startup) != nil {
				err = errors.New("migrasi 0003_configuration.sql belum diterapkan")
			}
			if err == nil && authority != nil {
				agentService, err = agents.New(startup, pool, authority, licenses)
				if err == nil && agentService.RequireOperationsSchema(startup) != nil {
					err = errors.New("migrasi 0009_operations.sql belum diterapkan")
				}
				if err == nil && agentService.RequireInventorySchema(startup) != nil {
					err = errors.New("migrasi 0010_component_inventory.sql belum diterapkan")
				}
			}
			if err == nil {
				queue = jobs.New(pool)
				if queue.RequireSchema(startup) != nil {
					err = errors.New("migrasi 0005_job_queue.sql belum diterapkan")
				}
			}
			if err == nil {
				scope = targets.New(pool, configuration)
				if scope.RequireSchema(startup) != nil {
					err = errors.New("migrasi 0006_target_sandbox.sql belum diterapkan")
				}
			}
			if err == nil {
				life = containment.New(pool)
				if life.RequireSchema(startup) != nil {
					err = errors.New("migrasi 0008_quarantine_lifecycle.sql belum diterapkan")
				}
			}
			if err == nil {
				updates = advisories.New(pool, func(ctx context.Context) (advisories.Settings, error) {
					interval, stale, err := configuration.AdvisoryTiming(ctx)
					return advisories.Settings{Interval: interval, StaleAfter: stale}, err
				}, *advisoryOnline, advisoryKey)
				if updates.RequireSchema(startup) != nil {
					err = errors.New("migrasi 0017_ubuntu_image_advisories.sql belum diterapkan")
				}
			}
			if err == nil && len(updateTrust) > 0 {
				var updateKeys, licenseKeys map[string]ed25519.PublicKey
				updateKeys, err = updateTrust.Load()
				if err == nil {
					licenseKeys, err = localLicense.trust.Load()
				}
				if err == nil && !updatepkg.SeparateKeys(updateKeys, licenseKeys) {
					err = errors.New("kunci paket pembaruan harus terpisah dari kunci lisensi")
				}
				if err == nil {
					packages, err = updatepkg.NewService(startup, pool, buildinfo.Current().Version, updateKeys, licenses, updates)
				}
			}
			if err == nil {
				matches = vulnerabilities.New(pool, func(ctx context.Context) (time.Duration, error) {
					_, stale, err := configuration.AdvisoryTiming(ctx)
					return stale, err
				})
				if matches.RequireSchema(startup) != nil {
					err = errors.New("migrasi 0013_remediation_tracking.sql belum diterapkan")
				}
			}
			if err == nil {
				notifications, err = notify.New(startup, pool, installationKey, notify.Options{})
			}
			clear(installationKey)
			if err == nil && uploadEnabled {
				if packages != nil {
					uploadOptions.Rules = packages.Rules
					uploadOptions.Signatures = packages.Signatures
				}
				uploadOptions.AssessImage = matches.AssessImage
				upload, err = uploads.New(startup, pool, uploadOptions)
				if err == nil {
					defer upload.Close()
				}
			}
		}
		cancel()
		if err != nil {
			return err
		}
	}
	if *issueBootstrap {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		token, err := service.IssueBootstrap(ctx)
		if errors.Is(err, auth.ErrConflict) {
			return errors.New("akun admin pertama sudah dibuat")
		}
		if err != nil {
			return errors.New("token bootstrap tidak dapat diterbitkan")
		}
		return json.NewEncoder(os.Stdout).Encode(token)
	}
	var certificates []tls.Certificate
	if *tlsCert != "" {
		certificate, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
		if err != nil {
			return errors.New("sertifikat atau private key TLS tidak dapat dimuat")
		}
		certificates = []tls.Certificate{certificate}
	}
	listener, err := net.Listen("tcp", *address)
	if err != nil {
		return err
	}
	defer listener.Close()
	gate := &maintenance.Gate{Path: *maintenanceFile}
	srv := &http.Server{
		Handler: gate.Wrap(server.NewNotificationDashboardHandler(web.Files(), service, configuration, agentService, queue, scope, upload, life, updates, matches, licenses, packages, notifications), false), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 1 << 20,
		TLSConfig:      &tls.Config{MinVersion: tls.VersionTLS12, Certificates: certificates},
	}
	defer srv.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	start := func(work func()) {
		if gate.WaitActive(ctx) {
			work()
		}
	}
	if service != nil {
		go start(func() { pruneAuth(ctx, service) })
	}
	if licenses != nil {
		licenseDone := make(chan struct{})
		go func() {
			defer close(licenseDone)
			start(func() { licenses.Run(ctx, func(err error) { slog.Warn("pemeriksaan lisensi tertunda", "error", err) }) })
		}()
		defer func() { stop(); <-licenseDone }()
	}
	if queue != nil {
		go start(func() { maintainJobs(ctx, queue) })
	}
	if notifications != nil {
		notifyDone := make(chan struct{})
		go func() {
			defer close(notifyDone)
			start(func() {
				notifications.Run(ctx, func(err error) { slog.Warn("notifikasi keluar tertunda", "error", err) })
			})
		}()
		defer func() { stop(); <-notifyDone }()
	}
	if updates != nil && *advisoryOnline {
		advisoryDone := make(chan struct{})
		go func() {
			defer close(advisoryDone)
			start(func() { updates.Run(ctx, func(err error) { slog.Warn("pembaruan advisori tertunda", "error", err) }) })
		}()
		defer func() { stop(); <-advisoryDone }()
	}
	if matches != nil {
		matchDone := make(chan struct{})
		go func() {
			defer close(matchDone)
			start(func() {
				matches.Run(ctx, func(err error) { slog.Warn("pencocokan kerentanan tertunda", "error", err) })
			})
		}()
		defer func() { stop(); <-matchDone }()
	}
	if upload != nil {
		uploadDone := make(chan struct{})
		go func() { defer close(uploadDone); start(func() { maintainUploads(ctx, upload, gate) }) }()
		defer func() { stop(); <-uploadDone }()
	}
	done := make(chan error, 2)
	var agentServer *http.Server
	if agentService != nil {
		connection, err := net.Listen("tcp", *agentListen)
		if err != nil {
			return err
		}
		defer connection.Close()
		agentServer = &http.Server{
			Handler:           gate.Wrap(server.NewUpdateAgentHandler(service, agentService, queue, scope, life, packages), true),
			ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
			WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 * 1024,
			TLSConfig: &tls.Config{
				MinVersion: tls.VersionTLS12, Certificates: certificates, ClientCAs: authority.ClientRoots(),
				ClientAuth: tls.VerifyClientCertIfGiven, SessionTicketsDisabled: true,
			},
		}
		defer agentServer.Close()
		go func() { done <- agentServer.ServeTLS(connection, "", "") }()
		fmt.Fprintf(os.Stdout, "HeemalScan agent: https://%s\n", connection.Addr())
	}
	scheme := "http"
	if len(certificates) > 0 {
		scheme = "https"
		go func() { done <- srv.ServeTLS(listener, "", "") }()
	} else {
		go func() { done <- srv.Serve(listener) }()
	}
	fmt.Fprintf(os.Stdout, "HeemalScan: %s://%s\n", scheme, listener.Addr())
	select {
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownContext, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var agentErr error
		if agentServer != nil {
			agentErr = agentServer.Shutdown(shutdownContext)
		}
		if err := srv.Shutdown(shutdownContext); err != nil {
			_ = srv.Close()
			return err
		}
		return agentErr
	}
}

func verifyListenerAddresses(addresses ...string) error {
	for _, address := range addresses {
		host, port, err := net.SplitHostPort(address)
		number, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || net.ParseIP(host) == nil || portErr != nil || number == 0 {
			return fmt.Errorf("gunakan IP dan port tetap untuk listener %q", address)
		}
		listener, err := net.Listen("tcp", address)
		if err != nil {
			return err
		}
		defer listener.Close()
	}
	return nil
}

func maintainJobs(ctx context.Context, queue *jobs.Service) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		work, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := queue.Maintain(work)
		cancel()
		if err != nil && ctx.Err() == nil {
			slog.Warn("Rekonsiliasi antrean pekerjaan tertunda")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func maintainUploads(ctx context.Context, service *uploads.Service, gate *maintenance.Gate) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var nextPrune time.Time
	for ctx.Err() == nil {
		if time.Now().After(nextPrune) {
			prune, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := service.Prune(prune)
			cancel()
			if err != nil && ctx.Err() == nil {
				slog.Warn("Rekonsiliasi staging upload tertunda")
			}
			nextPrune = time.Now().Add(time.Minute)
		}
		worked, err := gate.Work(func() (bool, error) { return service.RunOnce(ctx) })
		if err != nil && ctx.Err() == nil {
			slog.Warn("Pemrosesan upload tertunda")
		}
		if worked && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func pruneAuth(ctx context.Context, service *auth.Service) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		operation, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := service.Prune(operation)
		cancel()
		if err != nil && ctx.Err() == nil {
			slog.Warn("Pembersihan data autentikasi tertunda")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
