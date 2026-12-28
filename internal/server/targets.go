package server

import (
	"errors"
	"net/http"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/agents"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/targets"
)

func registerDashboardTargets(mux *http.ServeMux, service *auth.Service, scope *targets.Service) {
	a := authRoutes{service: service}
	mux.HandleFunc("POST /api/v1/targets", a.protect(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := a.requireSession(w, r, true)
		if !ok {
			return
		}
		var input targets.CreateRequest
		if !readAuthJSON(w, r, &input) {
			return
		}
		result, err := scope.Create(r.Context(), session.Principal, input, r.Header.Get("Idempotency-Key"), newCorrelationID())
		if err != nil {
			writeTargetError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, result)
	}))
	a.register(mux, "/api/v1/targets/{id}/disable", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := a.requireSession(w, r, true)
		if !ok {
			return
		}
		if err := scope.Disable(r.Context(), session.Principal, r.PathValue("id"), newCorrelationID()); err != nil {
			writeTargetError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

func registerAgentTargets(mux *http.ServeMux, a agentRoutes, scope *targets.Service) {
	mux.HandleFunc("/agent/v1/targets/{id}", a.authenticated(http.MethodGet, func(w http.ResponseWriter, r *http.Request, principal agents.Principal) {
		result, err := scope.Assigned(r.Context(), principal.ID, r.PathValue("id"))
		if err != nil {
			writeTargetError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	}))
	mux.HandleFunc("/agent/v1/targets/{id}/validation", a.authenticated(http.MethodPost, func(w http.ResponseWriter, r *http.Request, principal agents.Principal) {
		var input agentlink.TargetValidation
		if !readAuthJSON(w, r, &input) {
			return
		}
		if err := scope.Validate(r.Context(), principal.ID, r.PathValue("id"), input, newCorrelationID()); err != nil {
			writeTargetError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
}

func writeTargetError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, targets.ErrInvalid):
		writeError(w, 400, "invalid_target", "Periksa direktori absolut Linux dan data target.")
	case errors.Is(err, targets.ErrForbidden):
		writeError(w, 403, "access_denied", "Akses administrator diperlukan.")
	case errors.Is(err, targets.ErrNotFound):
		writeError(w, 404, "not_found", "Target atau server tidak tersedia.")
	case errors.Is(err, targets.ErrConflict):
		writeError(w, 409, "target_state_conflict", "Permintaan bertentangan dengan status atau versi target.")
	default:
		writeError(w, 503, "target_service_unavailable", "Layanan target sementara tidak dapat diakses.")
	}
}
