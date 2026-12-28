package server

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/vulnerabilities"
)

func registerVulnerabilities(mux *http.ServeMux, service *auth.Service, matches *vulnerabilities.Service) {
	a := authRoutes{service: service}
	a.register(mux, "/api/v1/targets/{id}/vulnerabilities", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		session, ok := a.requireSession(w, r, false)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		target := r.PathValue("id")
		if err := service.RequireTarget(ctx, session.Principal, target, auth.Read); err != nil {
			writeAuthError(w, err)
			return
		}
		offset := 0
		if raw := r.URL.Query().Get("offset"); raw != "" {
			var err error
			offset, err = strconv.Atoi(raw)
			if err != nil {
				writeError(w, 400, "invalid_vulnerability_query", "Periksa nomor halaman hasil.")
				return
			}
		}
		page, err := matches.Target(ctx, target, r.URL.Query().Get("check"), offset)
		switch {
		case err == nil:
			writeJSON(w, 200, page)
		case errors.Is(err, vulnerabilities.ErrInvalid):
			writeError(w, 400, "invalid_vulnerability_query", "Periksa permintaan pencocokan.")
		case errors.Is(err, vulnerabilities.ErrConflict):
			writeError(w, 409, "vulnerability_results_changed", "Hasil pencocokan berubah. Muat ulang halaman pertama.")
		default:
			writeError(w, 503, "vulnerability_unavailable", "Hasil pencocokan belum dapat diakses.")
		}
	})
	a.register(mux, "/api/v1/targets/{id}/remediation-plans", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		session, ok := a.requireSession(w, r, false)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		out, err := matches.Plans(ctx, session.Principal, r.PathValue("id"), r.URL.Query().Get("finding"), r.URL.Query().Get("cursor"))
		if err != nil {
			writePlanError(w, err)
			return
		}
		writeJSON(w, 200, out)
	})
	a.register(mux, "/api/v1/remediation-plans", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := a.requireSession(w, r, true)
		if !ok {
			return
		}
		var input struct {
			vulnerabilities.PlanInput
			Finding string `json:"finding_id"`
		}
		if !readAuthJSON(w, r, &input) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		out, err := matches.SavePlan(ctx, session.Principal, "", input.Finding, 0, r.Header.Get("Idempotency-Key"), newCorrelationID(), input.PlanInput)
		if err != nil {
			writePlanError(w, err)
			return
		}
		writeJSON(w, 201, out)
	})
	a.register(mux, "/api/v1/targets/{id}/remediation-plans/{finding}", http.MethodPut, func(w http.ResponseWriter, r *http.Request) {
		session, ok := a.requireSession(w, r, true)
		if !ok {
			return
		}
		var input struct {
			vulnerabilities.PlanInput
			Version int `json:"version"`
		}
		if !readAuthJSON(w, r, &input) {
			return
		}
		if input.Version < 1 {
			writePlanError(w, vulnerabilities.ErrInvalid)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		out, err := matches.SavePlan(ctx, session.Principal, r.PathValue("id"), r.PathValue("finding"), input.Version, "", newCorrelationID(), input.PlanInput)
		if err != nil {
			writePlanError(w, err)
			return
		}
		writeJSON(w, 200, out)
	})
	a.register(mux, "/api/v1/targets/{id}/remediation-notifications/{notice}/read", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := a.requireSession(w, r, true)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := matches.ReadPlanNotification(ctx, session.Principal, r.PathValue("id"), r.PathValue("notice")); err != nil {
			writePlanError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

func writePlanError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, vulnerabilities.ErrInvalid):
		writeError(w, 400, "invalid_remediation", "Periksa status, pemilik, alasan, tanggal, dan versi rencana.")
	case errors.Is(err, vulnerabilities.ErrConflict):
		writeError(w, 409, "remediation_conflict", "Rencana sudah berubah. Muat ulang untuk melihat status terbaru.")
	case errors.Is(err, auth.ErrNotFound), errors.Is(err, auth.ErrForbidden):
		writeAuthError(w, err)
	default:
		writeError(w, 503, "remediation_unavailable", "Rencana perbaikan sementara tidak dapat diakses.")
	}
}
