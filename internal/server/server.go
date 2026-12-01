// Package server hosts the local development dashboard and foundation status API.
package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"path"
	"strings"
	"time"

	"heemalscan.local/heemalscan/internal/advisories"
	"heemalscan.local/heemalscan/internal/agents"
	"heemalscan.local/heemalscan/internal/auth"
	"heemalscan.local/heemalscan/internal/buildinfo"
	"heemalscan.local/heemalscan/internal/config"
	"heemalscan.local/heemalscan/internal/containment"
	"heemalscan.local/heemalscan/internal/contract"
	"heemalscan.local/heemalscan/internal/jobs"
	"heemalscan.local/heemalscan/internal/licensing"
	"heemalscan.local/heemalscan/internal/notify"
	"heemalscan.local/heemalscan/internal/targets"
	"heemalscan.local/heemalscan/internal/updatepkg"
	"heemalscan.local/heemalscan/internal/uploads"
	"heemalscan.local/heemalscan/internal/vulnerabilities"
)

// ValidateListen only accepts literal loopback addresses until auth and TLS exist.
func ValidateListen(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return &net.AddrError{Err: "fondasi pengembangan hanya menerima alamat IP loopback", Addr: address}
	}
	return nil
}

func NewHandler(assets fs.FS) http.Handler {
	return NewAuthenticatedHandler(assets, nil)
}

func NewAuthenticatedHandler(assets fs.FS, service *auth.Service) http.Handler {
	return NewConfiguredHandler(assets, service, nil)
}

func NewConfiguredHandler(assets fs.FS, service *auth.Service, configuration *config.Service) http.Handler {
	return NewDashboardHandler(assets, service, configuration, nil)
}

func NewDashboardHandler(assets fs.FS, service *auth.Service, configuration *config.Service, agentService *agents.Service) http.Handler {
	return NewJobDashboardHandler(assets, service, configuration, agentService, nil)
}

func NewJobDashboardHandler(assets fs.FS, service *auth.Service, configuration *config.Service, agentService *agents.Service, queue *jobs.Service) http.Handler {
	return NewTargetDashboardHandler(assets, service, configuration, agentService, queue, nil)
}

func NewTargetDashboardHandler(assets fs.FS, service *auth.Service, configuration *config.Service, agentService *agents.Service, queue *jobs.Service, scope *targets.Service) http.Handler {
	return NewUploadDashboardHandler(assets, service, configuration, agentService, queue, scope, nil)
}

func NewUploadDashboardHandler(assets fs.FS, service *auth.Service, configuration *config.Service, agentService *agents.Service, queue *jobs.Service, scope *targets.Service, upload *uploads.Service) http.Handler {
	return NewLifecycleDashboardHandler(assets, service, configuration, agentService, queue, scope, upload, nil)
}

func NewLifecycleDashboardHandler(assets fs.FS, service *auth.Service, configuration *config.Service, agentService *agents.Service, queue *jobs.Service, scope *targets.Service, upload *uploads.Service, life *containment.Service) http.Handler {
	return NewAdvisoryDashboardHandler(assets, service, configuration, agentService, queue, scope, upload, life, nil)
}

func NewAdvisoryDashboardHandler(assets fs.FS, service *auth.Service, configuration *config.Service, agentService *agents.Service, queue *jobs.Service, scope *targets.Service, upload *uploads.Service, life *containment.Service, updates *advisories.Service) http.Handler {
	return NewVulnerabilityDashboardHandler(assets, service, configuration, agentService, queue, scope, upload, life, updates, nil)
}

func NewVulnerabilityDashboardHandler(assets fs.FS, service *auth.Service, configuration *config.Service, agentService *agents.Service, queue *jobs.Service, scope *targets.Service, upload *uploads.Service, life *containment.Service, updates *advisories.Service, matches *vulnerabilities.Service) http.Handler {
	return NewLicensedDashboardHandler(assets, service, configuration, agentService, queue, scope, upload, life, updates, matches, nil)
}

func NewLicensedDashboardHandler(assets fs.FS, service *auth.Service, configuration *config.Service, agentService *agents.Service, queue *jobs.Service, scope *targets.Service, upload *uploads.Service, life *containment.Service, updates *advisories.Service, matches *vulnerabilities.Service, licenses *licensing.Customer) http.Handler {
	return NewUpdateDashboardHandler(assets, service, configuration, agentService, queue, scope, upload, life, updates, matches, licenses, nil)
}

func NewUpdateDashboardHandler(assets fs.FS, service *auth.Service, configuration *config.Service, agentService *agents.Service, queue *jobs.Service, scope *targets.Service, upload *uploads.Service, life *containment.Service, updates *advisories.Service, matches *vulnerabilities.Service, licenses *licensing.Customer, packages *updatepkg.Service) http.Handler {
	return NewNotificationDashboardHandler(assets, service, configuration, agentService, queue, scope, upload, life, updates, matches, licenses, packages, nil)
}

func NewNotificationDashboardHandler(assets fs.FS, service *auth.Service, configuration *config.Service, agentService *agents.Service, queue *jobs.Service, scope *targets.Service, upload *uploads.Service, life *containment.Service, updates *advisories.Service, matches *vulnerabilities.Service, licenses *licensing.Customer, packages *updatepkg.Service, notifications *notify.Service) http.Handler {
	mux := http.NewServeMux()
	if service != nil {
		registerAuth(mux, service)
		if configuration != nil {
			registerConfiguration(mux, service, configuration)
		}
		if agentService != nil {
			registerAgentAdmin(mux, service, agentService)
		}
		if queue != nil {
			registerDashboardJobs(mux, service, queue)
		}
		if scope != nil {
			registerDashboardTargets(mux, service, scope)
		}
		if upload != nil {
			registerUploads(mux, service, upload)
		}
		if life != nil {
			registerContainment(mux, service, life)
		}
		if updates != nil {
			registerAdvisories(mux, service, updates)
		}
		if matches != nil {
			registerVulnerabilities(mux, service, matches)
		}
		if licenses != nil {
			registerLicenses(mux, service, licenses)
		}
		if packages != nil {
			registerUpdatePackages(mux, service, packages)
		}
		if notifications != nil {
			registerNotifications(mux, service, notifications)
		}
	}
	mux.HandleFunc("/health/live", readOnly(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "alive"})
	}))
	mux.HandleFunc("/health/ready", readOnly(func(w http.ResponseWriter, r *http.Request) {
		database := databaseStatus(r, service)
		queueStatus := "not_implemented"
		if queue != nil {
			queueStatus = "unavailable"
			if database == "available" {
				ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
				defer cancel()
				if queue.Ping(ctx) == nil {
					writeJSON(w, 200, map[string]any{"status": "ready", "dependencies": map[string]string{"database": "available", "queue": "available"}})
					return
				}
			}
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status": "not_ready", "reason": "dependencies_unavailable", "dependencies": map[string]string{"database": database, "queue": queueStatus},
		})
	}))
	mux.HandleFunc("/api/v1/system/status", readOnly(func(w http.ResponseWriter, r *http.Request) {
		agentStatus := contract.NotConfigured
		scannerStatus := contract.NotConfigured
		licenseStatus := contract.NotConfigured
		if licenses != nil {
			licenseStatus = contract.Available
		}
		protection := "not_active"
		if agentService != nil {
			agentStatus = contract.Available
		}
		if scope != nil && agentService != nil {
			protection = "per_target"
			scannerStatus = contract.Available
		}
		if upload != nil {
			scannerStatus = contract.Available
		}
		writeJSON(w, http.StatusOK, contract.SystemStatus{
			Stage: configuredAuthMode(service), Build: buildinfo.Current(), Protection: protection, CheckedAt: time.Now().UTC(),
			Components: []contract.Component{
				{ID: "api", Status: contract.Available},
				{ID: "dashboard", Status: contract.Available},
				{ID: "database", Status: contract.ComponentState(databaseStatus(r, service))},
				{ID: "agent", Status: agentStatus},
				{ID: "scanner", Status: scannerStatus},
				{ID: "licensing", Status: licenseStatus},
			},
		})
	}))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		for _, prefix := range []string{"/api", "/agent", "/health"} {
			if r.URL.Path == prefix || strings.HasPrefix(r.URL.Path, prefix+"/") {
				writeError(w, http.StatusNotFound, "not_found", "Endpoint tidak tersedia.")
				return
			}
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/")
		if r.URL.Path == "/" || r.URL.Path == "/setup" || r.URL.Path == "/masuk" || r.URL.Path == "/siapkan" || r.URL.Path == "/pengaturan" || r.URL.Path == "/server" || r.URL.Path == "/pekerjaan" || r.URL.Path == "/target" || r.URL.Path == "/unggah" || r.URL.Path == "/karantina" || r.URL.Path == "/temuan" || r.URL.Path == "/inventaris" || r.URL.Path == "/advisori" || r.URL.Path == "/kerentanan" || r.URL.Path == "/perbaikan" || r.URL.Path == "/lisensi" || r.URL.Path == "/pembaruan" {
			name = "index.html"
		}
		// No generic SPA fallback: missing assets and API URLs must stay 404.
		if !fs.ValidPath(name) || (name != "index.html" && !strings.HasPrefix(name, "assets/") && name != "favicon.svg") {
			http.NotFound(w, r)
			return
		}
		content, err := fs.ReadFile(assets, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if contentType := mime.TypeByExtension(path.Ext(name)); contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		if strings.HasPrefix(name, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(content))
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		mux.ServeHTTP(w, r)
	})
}

func readOnly(handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w)
			return
		}
		handler(w, r)
	}
}

func methodNotAllowed(w http.ResponseWriter) {
	w.Header().Set("Allow", "GET, HEAD")
	writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Metode HTTP tidak didukung.")
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	correlationID := newCorrelationID()
	w.Header().Set("X-Correlation-ID", correlationID)
	writeJSON(w, status, contract.Error{Code: code, Message: message, CorrelationID: correlationID,
		Retryable: status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable})
}

func newCorrelationID() string {
	var id [16]byte
	rand.Read(id[:])
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
