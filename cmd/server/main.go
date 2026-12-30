package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/herayafpm/heemalscan/internal/advisories"
	"github.com/herayafpm/heemalscan/internal/agents"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/buildinfo"
	"github.com/herayafpm/heemalscan/internal/config"
	"github.com/herayafpm/heemalscan/internal/containment"
	"github.com/herayafpm/heemalscan/internal/gitrepos"
	"github.com/herayafpm/heemalscan/internal/jobs"
	"github.com/herayafpm/heemalscan/internal/licensing"
	"github.com/herayafpm/heemalscan/internal/maintenance"
	"github.com/herayafpm/heemalscan/internal/notify"
	"github.com/herayafpm/heemalscan/internal/retention"
	"github.com/herayafpm/heemalscan/internal/schemaplan"
	"github.com/herayafpm/heemalscan/internal/server"
	"github.com/herayafpm/heemalscan/internal/targets"
	"github.com/herayafpm/heemalscan/internal/updatepkg"
	"github.com/herayafpm/heemalscan/internal/uploads"
	"github.com/herayafpm/heemalscan/internal/vulnerabilities"
	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	if err := run(); err != nil {
		slog.Error("server berhenti", "error", err)
		os.Exit(1)
	}
}

func run() error {
	opts, err := parseOptions()
	if err != nil {
		return err
	}
	if handled, err := opts.early(os.Stdout); handled {
		return err
	}
	if err := server.ValidateListen(opts.address); err != nil {
		return err
	}
	if opts.checkListeners {
		return verifyListenerAddresses(opts.address, opts.agentListen)
	}
	prepared, err := opts.prepare()
	if err != nil {
		return err
	}
	svc, err := buildServices(context.Background(), prepared)
	if err != nil {
		return err
	}
	defer svc.close()
	if opts.issueBootstrap {
		return issueBootstrap(svc.auth, os.Stdout)
	}
	certificates, err := loadCertificates(opts.tlsCert, opts.tlsKey)
	if err != nil {
		return err
	}
	gate := &maintenance.Gate{Path: opts.maintenanceFile}
	return serve(opts, gate, svc, certificates, prepared.authority)
}

type services struct {
	pool            *pgxpool.Pool
	auth            *auth.Service
	configuration   *config.Service
	agents          *agents.Service
	jobs            *jobs.Service
	targets         *targets.Service
	uploads         *uploads.Service
	containment     *containment.Service
	advisories      *advisories.Service
	vulnerabilities *vulnerabilities.Service
	licenses        *licensing.Customer
	packages        *updatepkg.Service
	notifications   *notify.Service
	gitRepositories *gitrepos.Service
	retention       *retention.Service
}

func (s *services) close() {
	if s == nil {
		return
	}
	if s.uploads != nil {
		_ = s.uploads.Close()
	}
	if s.pool != nil {
		s.pool.Close()
	}
}

func buildServices(ctx context.Context, p *prepared) (*services, error) {
	svc := &services{}
	if p.databaseURL == "" {
		return svc, nil
	}
	startup, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	configured, pool, installationKey, err := newAuthService(startup, p.databaseURL)
	if err != nil {
		return nil, err
	}
	svc.pool = pool
	defer clear(installationKey)
	svc.auth = configured
	o := p.options
	if o.schemaPlan != "" && !o.issueBootstrap {
		plan, err := schemaplan.Open(o.schemaPlan)
		if err == nil {
			err = schemaplan.Require(startup, pool, plan)
		}
		if err != nil {
			svc.close()
			return nil, err
		}
	}
	if !o.issueBootstrap {
		svc.configuration, err = config.New(pool)
		if err == nil && o.agentPKI != "" {
			svc.licenses, err = customerLicense(startup, pool, o.agentPKI, o.localLicense.trust, o.licenseOrigin, o.licenseCA)
		}
		if err == nil && svc.configuration.RequireSchema(startup) != nil {
			err = errors.New("migrasi 0003_configuration.sql belum diterapkan")
		}
		if err == nil {
			svc.retention = retention.New(pool, svc.configuration)
		}
		if err == nil && p.authority != nil {
			svc.agents, err = agents.New(startup, pool, p.authority, svc.licenses,
				agents.WithHeartbeatPolicy(svc.configuration.HeartbeatSeconds),
				agents.WithSpoolQuotaPolicy(svc.configuration.SpoolQuotaMiB),
				agents.WithScanConcurrencyPolicy(svc.configuration.ScanConcurrency))
			if err == nil && svc.agents.RequireOperationsSchema(startup) != nil {
				err = errors.New("migrasi 0009_operations.sql belum diterapkan")
			}
			if err == nil && svc.agents.RequireInventorySchema(startup) != nil {
				err = errors.New("migrasi 0010_component_inventory.sql belum diterapkan")
			}
		}
		if err == nil {
			svc.jobs = jobs.New(pool, jobs.WithRetryPolicy(func(ctx context.Context, agent string) (jobs.RetryPolicy, error) {
				initial, maximum, attempts, err := svc.configuration.RetryPolicy(ctx, agent)
				if err != nil {
					return jobs.RetryPolicy{}, err
				}
				return jobs.RetryPolicy{Initial: initial, Max: maximum, MaxAttempts: attempts}, nil
			}), jobs.WithScanConcurrencyPolicy(func(ctx context.Context, agent string) (int, error) {
				full, _, err := svc.configuration.ScanConcurrency(ctx, agent)
				return full, err
			}))
			if svc.jobs.RequireSchema(startup) != nil {
				err = errors.New("migrasi 0005_job_queue.sql belum diterapkan")
			}
		}
		if err == nil {
			svc.targets = targets.New(pool, svc.configuration)
			if svc.targets.RequireSchema(startup) != nil {
				err = errors.New("migrasi 0006_target_sandbox.sql belum diterapkan")
			}
		}
		if err == nil {
			svc.containment = containment.New(pool)
			if svc.containment.RequireSchema(startup) != nil {
				err = errors.New("migrasi 0008_quarantine_lifecycle.sql belum diterapkan")
			}
		}
		if err == nil {
			configuration := svc.configuration
			svc.advisories = advisories.New(pool, func(ctx context.Context) (advisories.Settings, error) {
				interval, stale, err := configuration.AdvisoryTiming(ctx)
				return advisories.Settings{Interval: interval, StaleAfter: stale}, err
			}, o.advisoryOnline, p.advisoryKey)
			if svc.advisories.RequireSchema(startup) != nil {
				err = errors.New("migrasi 0017_ubuntu_image_advisories.sql belum diterapkan")
			}
		}
		if err == nil && len(o.updateTrust) > 0 {
			var updateKeys, licenseKeys map[string]ed25519.PublicKey
			updateKeys, err = o.updateTrust.Load()
			if err == nil {
				licenseKeys, err = o.localLicense.trust.Load()
			}
			if err == nil && !updatepkg.SeparateKeys(updateKeys, licenseKeys) {
				err = errors.New("kunci paket pembaruan harus terpisah dari kunci lisensi")
			}
			if err == nil {
				svc.packages, err = updatepkg.NewService(startup, pool, buildinfo.Current().Version, updateKeys, svc.licenses, svc.advisories)
			}
		}
		if err == nil {
			configuration := svc.configuration
			svc.vulnerabilities = vulnerabilities.New(pool, func(ctx context.Context) (time.Duration, error) {
				_, stale, err := configuration.AdvisoryTiming(ctx)
				return stale, err
			})
			if svc.vulnerabilities.RequireSchema(startup) != nil {
				err = errors.New("migrasi 0013_remediation_tracking.sql belum diterapkan")
			}
		}
		if err == nil {
			svc.notifications, err = notify.New(startup, pool, installationKey, notify.Options{
				Timezone: svc.configuration.DisplayTimezone,
			})
		}
		if err == nil {
			svc.gitRepositories, err = gitrepos.New(pool, installationKey)
			if err == nil && svc.gitRepositories.RequireSchema(startup) != nil {
				err = errors.New("migrasi 0022_git_repositories.sql belum diterapkan")
			}
		}
		clear(installationKey)
		if err == nil && p.uploadEnabled {
			if svc.packages != nil {
				o.uploadOptions.Rules = svc.packages.Rules
				o.uploadOptions.Signatures = svc.packages.Signatures
			}
			o.uploadOptions.AssessImage = svc.vulnerabilities.AssessImage
			o.uploadOptions.QuotaWarnings = svc.configuration.QuotaWarningPercentages
			svc.uploads, err = uploads.New(startup, pool, o.uploadOptions)
		}
	}
	if err != nil {
		svc.close()
		return nil, err
	}
	return svc, nil
}

func issueBootstrap(service *auth.Service, stdout io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	token, err := service.IssueBootstrap(ctx)
	if errors.Is(err, auth.ErrConflict) {
		return errors.New("akun admin pertama sudah dibuat")
	}
	if err != nil {
		return errors.New("token bootstrap tidak dapat diterbitkan")
	}
	return json.NewEncoder(stdout).Encode(token)
}

func loadCertificates(certFile, keyFile string) ([]tls.Certificate, error) {
	if certFile == "" {
		return nil, nil
	}
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, errors.New("sertifikat atau private key TLS tidak dapat dimuat")
	}
	return []tls.Certificate{certificate}, nil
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

func maintainGitSchedules(ctx context.Context, service *gitrepos.Service, gate *maintenance.Gate) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		if _, err := gate.Work(func() (bool, error) {
			reports, reportErr := service.ProcessGitPRReports(ctx, 5)
			count, scanErr := service.RunScheduledScans(ctx)
			planErr := service.RefreshGitPlanNotifications(ctx)
			return reports+count > 0, errors.Join(reportErr, scanErr, planErr)
		}); err != nil && ctx.Err() == nil {
			slog.Warn("Penjadwalan scan Git atau laporan PR tertunda", "error", err)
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

func maintainRetention(ctx context.Context, service *retention.Service, gate *maintenance.Gate) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		if _, err := gate.Work(func() (bool, error) { return false, service.Prune(ctx) }); err != nil && ctx.Err() == nil {
			slog.Warn("Pembersihan retensi tertunda", "error", err)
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
