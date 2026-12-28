package server

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/config"
)

type configurationRoutes struct {
	auth    authRoutes
	service *config.Service
}

func registerConfiguration(mux *http.ServeMux, authentication *auth.Service, service *config.Service) {
	routes := configurationRoutes{auth: authRoutes{service: authentication}, service: service}
	routes.auth.register(mux, "/api/v1/configuration/schema", http.MethodGet, routes.schema)
	routes.auth.register(mux, "/api/v1/audit-events", http.MethodGet, routes.audit)
	get := routes.auth.protect(http.MethodGet, routes.get)
	put := routes.auth.protect(http.MethodPut, routes.put)
	mux.HandleFunc("/api/v1/configuration/{scope}", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			get(w, r)
		case http.MethodPut:
			put(w, r)
		default:
			w.Header().Set("Allow", "GET, PUT")
			writeError(w, 405, "method_not_allowed", "Metode HTTP tidak didukung.")
		}
	})
}

func (c configurationRoutes) administrator(w http.ResponseWriter, r *http.Request, csrf bool) (auth.Principal, bool) {
	session, ok := c.auth.requireSession(w, r, csrf)
	if !ok {
		return auth.Principal{}, false
	}
	if session.Role != auth.Admin {
		writeConfigurationError(w, config.ErrForbidden)
		return auth.Principal{}, false
	}
	return session.Principal, true
}

func (c configurationRoutes) schema(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.administrator(w, r, false); ok {
		writeJSON(w, 200, c.service.Schema())
	}
}

func configurationResource(r *http.Request) config.Resource {
	return config.Resource{Scope: config.Scope(r.PathValue("scope")), ID: r.URL.Query().Get("id")}
}

func (c configurationRoutes) get(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.administrator(w, r, false)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	result, err := c.service.Get(ctx, actor, configurationResource(r))
	if err != nil {
		writeConfigurationError(w, err)
		return
	}
	writeJSON(w, 200, result)
}

func (c configurationRoutes) put(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.administrator(w, r, true)
	if !ok {
		return
	}
	var input struct {
		ExpectedVersion string        `json:"expected_version"`
		Overrides       config.Values `json:"overrides"`
	}
	if !readJSONBody(w, r, &input, 256*1024) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	correlation := newCorrelationID()
	result, err := c.service.Save(ctx, actor, configurationResource(r), input.ExpectedVersion, correlation, input.Overrides)
	if err != nil {
		writeConfigurationError(w, err)
		return
	}
	w.Header().Set("X-Correlation-ID", correlation)
	writeJSON(w, 200, result)
}

func (c configurationRoutes) audit(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.administrator(w, r, false)
	if !ok {
		return
	}
	limit := 25
	if value := r.URL.Query().Get("limit"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil {
			writeConfigurationError(w, config.ErrInvalid)
			return
		}
		limit = parsed
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	page, err := c.service.Audit(ctx, actor, r.URL.Query().Get("cursor"), limit)
	if err != nil {
		writeConfigurationError(w, err)
		return
	}
	writeJSON(w, 200, page)
}

func writeConfigurationError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, config.ErrBackup):
		writeError(w, 409, "backup_verification_required", "Backup memerlukan tujuan yang sudah diverifikasi.")
	case errors.Is(err, config.ErrInvalid):
		writeError(w, 400, "invalid_configuration", "Periksa jenis, batas nilai, dan cakupan konfigurasi.")
	case errors.Is(err, config.ErrConflict):
		writeError(w, 409, "configuration_conflict", "Konfigurasi berubah. Muat ulang revisi sebelum menyimpan.")
	case errors.Is(err, config.ErrNotFound):
		writeError(w, 404, "not_found", "Cakupan konfigurasi tidak tersedia.")
	case errors.Is(err, config.ErrForbidden):
		writeError(w, 403, "access_denied", "Akses administrator diperlukan.")
	default:
		writeError(w, 503, "configuration_unavailable", "Konfigurasi sementara tidak dapat diakses.")
	}
}
