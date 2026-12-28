package upgrade

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/herayafpm/heemalscan/internal/buildinfo"
	"github.com/herayafpm/heemalscan/internal/maintenance"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sys/unix"
)

type Host struct {
	Role       string
	State      string
	Config     string
	DB         string
	Listen     string
	TLSName    string
	Repository string
	Recipients []string
	Timeout    time.Duration
	Log        io.Writer
}

func ForRole(role string, log io.Writer) Host {
	return Host{Role: role, State: "/var/lib/heemalscan-" + role, Config: "/etc/heemalscan-" + role,
		DB: os.Getenv("HEEMALSCAN_DATABASE_URL"), Listen: os.Getenv("HEEMALSCAN_LISTEN"),
		TLSName: os.Getenv("HEEMALSCAN_UPGRADE_TLS_NAME"), Repository: os.Getenv("HEEMALSCAN_BACKUP_DIR"),
		Recipients: strings.Fields(os.Getenv("HEEMALSCAN_BACKUP_RECIPIENTS")), Timeout: 3 * time.Minute, Log: log}
}

func (h Host) packageName() string { return "heemalscan-" + h.Role }
func (h Host) unit() string        { return h.packageName() + ".service" }
func (h Host) timer() string       { return h.packageName() + "-backup.timer" }
func (h Host) marker() string      { return filepath.Join(h.State, ".maintenance") }
func (h Host) blocked() string     { return filepath.Join(h.State, ".upgrade-blocked") }
func (h Host) dir() string         { return filepath.Join(h.State, ".upgrade") }

func (h Host) systemctl(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", args...)
	cmd.Stderr, cmd.Stdout = h.Log, h.Log
	return cmd.Run()
}

func (h Host) active(ctx context.Context, unit string) bool {
	return exec.CommandContext(ctx, "/usr/bin/systemctl", "is-active", "--quiet", unit).Run() == nil
}

func (h Host) stop(ctx context.Context) error {
	units := []string{"stop", h.unit()}
	if h.Role == "agent" {
		units = append(units, "heemalscan-quarantine.service")
	}
	return h.systemctl(ctx, units...)
}

func (h Host) start(ctx context.Context) error {
	units := []string{h.unit()}
	if h.Role == "agent" {
		units = append(units, "heemalscan-quarantine.service")
	}
	if err := h.systemctl(ctx, append([]string{"reset-failed"}, units...)...); err != nil {
		return err
	}
	return h.systemctl(ctx, "start", h.unit())
}

func (h Host) diskPreflight() error {
	for _, dir := range []string{h.State, "/usr"} {
		var stat unix.Statfs_t
		if unix.Statfs(dir, &stat) != nil || stat.Bsize <= 0 || stat.Bavail < stat.Blocks/10 || stat.Bavail < (1<<30)/uint64(stat.Bsize) {
			return errors.New("upgrade memerlukan ruang bebas 1 GiB dan 10% pada volume lokal")
		}
	}
	return nil
}

func (h Host) installed(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/dpkg-query", "-W", "-f=${db:Status-Status} ${Version}", h.packageName())
	result, err := cmd.Output()
	status, version, ok := strings.Cut(string(result), " ")
	if err != nil || !ok || status != "installed" || version == "" {
		return "", errors.New("paket HeemalScan tidak berstatus installed")
	}
	return version, nil
}

func (h Host) version(ctx context.Context) (string, error) {
	output, err := exec.CommandContext(ctx, "/usr/bin/"+h.packageName(), "--version").Output()
	var build buildinfo.Info
	if err != nil || json.Unmarshal(output, &build) != nil || build.Version == "" {
		return "", errors.New("versi executable terpasang tidak dapat diperiksa")
	}
	return build.Version, nil
}

func (h Host) putDeb(ctx context.Context, path string, release Release, downgrade bool) error {
	if err := verifyDeb(path, release.SHA256); err != nil {
		return err
	}
	args := []string{"--install"}
	if downgrade {
		args = append(args, "--force-downgrade")
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/dpkg", append(args, "--", path)...)
	cmd.Stderr, cmd.Stdout = h.Log, h.Log
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("dpkg gagal: %w", err)
	}
	installed, err := h.installed(ctx)
	if err != nil || installed != release.Debian {
		return errors.New("versi terpasang berbeda dari kandidat")
	}
	version, err := h.version(ctx)
	if err != nil || version != release.Version {
		return errors.New("versi executable berbeda dari manifest rilis")
	}
	return nil
}

var tlsName = regexp.MustCompile(`^[A-Za-z0-9.:_-]{1,253}$`)

func (h Host) probe() (*http.Client, string, error) {
	address := h.Listen
	if address == "" {
		address = "127.0.0.1:8080"
	}
	ip, port, err := net.SplitHostPort(address)
	if err != nil || net.ParseIP(ip) == nil || !net.ParseIP(ip).IsLoopback() {
		return nil, "", errors.New("health check upgrade memerlukan listener dashboard loopback")
	}
	name := h.TLSName
	if name == "" {
		name = ip
	}
	if !tlsName.MatchString(name) {
		return nil, "", errors.New("nama TLS health check tidak valid")
	}
	roots := x509.NewCertPool()
	// Pin the operator-installed leaf, including its configured hostname and validity checks.
	cert, err := os.ReadFile(filepath.Join(h.Config, "tls", "server.crt"))
	if err != nil || !roots.AppendCertsFromPEM(cert) {
		return nil, "", errors.New("sertifikat TLS lokal untuk health check tidak tersedia")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: name},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}, DisableKeepAlives: true}
	return &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, "https://" + net.JoinHostPort(name, port), nil
}

func getJSON(ctx context.Context, client *http.Client, address string, out any) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	res, err := client.Do(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("health check HTTP %d", res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(out)
}

func (h Host) check(ctx context.Context, version, mode string) error {
	if !h.active(ctx, h.unit()) {
		return errors.New("unit HeemalScan belum aktif")
	}
	if h.Role == "agent" {
		fd, err := unix.Open("/run/heemalscan-agent/maintenance-ready", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return errors.New("agent belum menulis bukti kesiapan")
		}
		f := os.NewFile(uintptr(fd), "agent-ready")
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() > 256 {
			return errors.New("bukti kesiapan agent tidak valid")
		}
		raw, err := io.ReadAll(io.LimitReader(f, 256))
		if err != nil || strings.TrimSpace(string(raw)) != mode+" "+version {
			return errors.New("agent belum menyelesaikan pekerjaan atau membuka antrean lokal")
		}
		if _, err := os.Stat(filepath.Join(h.Config, "quarantine", "targets.json")); err == nil && !h.active(ctx, "heemalscan-quarantine.service") {
			return errors.New("helper karantina belum aktif")
		}
		return nil
	}
	client, origin, err := h.probe()
	if err != nil {
		return err
	}
	var barrier struct{ Mode string }
	if err := getJSON(ctx, client, origin+"/health/maintenance", &barrier); err != nil {
		return err
	}
	if barrier.Mode != mode {
		return errors.New("pusat belum memasuki mode pemeliharaan yang diharapkan")
	}
	var ready struct{ Status string }
	if err := getJSON(ctx, client, origin+"/health/ready", &ready); err != nil {
		return err
	}
	if ready.Status != "ready" {
		return errors.New("pusat belum siap")
	}
	var status struct{ Build buildinfo.Info }
	if err := getJSON(ctx, client, origin+"/api/v1/system/status", &status); err != nil {
		return err
	}
	if status.Build.Version != version {
		return errors.New("versi pusat yang aktif tidak sesuai")
	}
	return nil
}

func wait(ctx context.Context, timeout time.Duration, test func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var last error
	for ctx.Err() == nil {
		last = test(ctx)
		if last == nil {
			return nil
		}
		select {
		case <-ctx.Done():
		case <-time.After(400 * time.Millisecond):
		}
	}
	return errors.Join(ctx.Err(), last)
}

func (h Host) drain(ctx context.Context, db *pgxpool.Pool, version string) error {
	if err := atomicFile(h.marker(), []byte(maintenance.Drain+"\n"), 0644); err != nil {
		return err
	}
	return wait(ctx, h.Timeout, func(ctx context.Context) error {
		if err := h.check(ctx, version, maintenance.Drain); err != nil {
			return err
		}
		if h.Role == "agent" {
			return nil
		}
		var live int
		err := db.QueryRow(ctx, `SELECT
		 (SELECT count(*) FROM heemalscan.job_attempts a JOIN heemalscan.jobs j ON j.id=a.job_id WHERE j.status='running' AND a.finished_at IS NULL AND a.lease_expires_at>clock_timestamp()) +
		 (SELECT count(*) FROM heemalscan.quarantine_actions a WHERE a.status='running' AND a.lease_expires_at>clock_timestamp())`).Scan(&live)
		if err != nil {
			return err
		}
		if live != 0 {
			return fmt.Errorf("%d pekerjaan dengan lease aktif belum selesai", live)
		}
		return nil
	})
}
