package server

import (
	"errors"
	"net/http"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/agents"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/containment"
)

func registerContainment(mux *http.ServeMux, authentication *auth.Service, s *containment.Service) {
	a := authRoutes{service: authentication}
	a.register(mux, "/api/v1/quarantine", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		session, ok := a.requireSession(w, r, false)
		if !ok {
			return
		}
		reply, err := s.Items(r.Context(), session.Principal, r.URL.Query().Get("cursor"))
		writeContainment(w, 200, reply, err)
	})
	a.register(mux, "/api/v1/quarantine/{id}/actions", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := a.requireSession(w, r, true)
		if !ok {
			return
		}
		var in containment.ActionInput
		if !readAuthJSON(w, r, &in) {
			return
		}
		reply, err := s.Request(r.Context(), session.Principal, r.PathValue("id"), r.Header.Get("Idempotency-Key"), newCorrelationID(), in)
		writeContainment(w, 202, reply, err)
	})
	a.register(mux, "/api/v1/whitelist", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		session, ok := a.requireSession(w, r, false)
		if !ok {
			return
		}
		reply, err := s.Whitelist(r.Context(), session.Principal, r.URL.Query().Get("cursor"))
		writeContainment(w, 200, reply, err)
	})
	mux.HandleFunc("POST /api/v1/whitelist", a.protect(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := a.requireSession(w, r, true)
		if !ok {
			return
		}
		var in containment.WhitelistInput
		if !readAuthJSON(w, r, &in) {
			return
		}
		reply, err := s.AddWhitelist(r.Context(), session.Principal, newCorrelationID(), in)
		writeContainment(w, 201, reply, err)
	}))
	a.register(mux, "/api/v1/whitelist/{id}/revoke", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := a.requireSession(w, r, true)
		if !ok {
			return
		}
		err := s.Revoke(r.Context(), session.Principal, r.PathValue("id"), newCorrelationID())
		writeContainment(w, 204, nil, err)
	})
}

func registerContainmentAgent(mux *http.ServeMux, a agentRoutes, s *containment.Service) {
	mux.HandleFunc("/agent/v1/quarantine/inventory", a.authenticated(http.MethodPost, func(w http.ResponseWriter, r *http.Request, p agents.Principal) {
		var in agentlink.QuarantineInventory
		if !readAuthJSON(w, r, &in) {
			return
		}
		err := s.Report(r.Context(), p.ID, newCorrelationID(), in)
		writeContainment(w, 204, nil, err)
	}))
	mux.HandleFunc("/agent/v1/quarantine/actions/claim", a.authenticated(http.MethodPost, func(w http.ResponseWriter, r *http.Request, p agents.Principal) {
		reply, err := s.Claim(r.Context(), p.ID, newCorrelationID())
		status := 200
		if reply == nil {
			status = 204
		}
		writeContainment(w, status, reply, err)
	}))
	mux.HandleFunc("/agent/v1/quarantine/actions/{id}/result", a.authenticated(http.MethodPost, func(w http.ResponseWriter, r *http.Request, p agents.Principal) {
		var in agentlink.QuarantineReceipt
		if !readAuthJSON(w, r, &in) {
			return
		}
		err := s.Complete(r.Context(), p.ID, r.PathValue("id"), newCorrelationID(), in)
		writeContainment(w, 204, nil, err)
	}))
	mux.HandleFunc("/agent/v1/targets/{id}/whitelist/{sha256}", a.authenticated(http.MethodGet, func(w http.ResponseWriter, r *http.Request, p agents.Principal) {
		reply, err := s.Allowed(r.Context(), p.ID, r.PathValue("id"), r.PathValue("sha256"))
		writeContainment(w, 200, reply, err)
	}))
}

func writeContainment(w http.ResponseWriter, status int, body any, err error) {
	switch {
	case err == nil:
		if status == http.StatusNoContent {
			w.WriteHeader(status)
		} else {
			writeJSON(w, status, body)
		}
	case errors.Is(err, containment.ErrInvalid):
		writeError(w, 400, "invalid_quarantine_request", "Periksa tindakan, alasan, versi, dan waktu kedaluwarsa.")
	case errors.Is(err, containment.ErrForbidden):
		writeError(w, 403, "access_denied", "Akun ini tidak memiliki izin tindakan.")
	case errors.Is(err, containment.ErrNotFound):
		writeError(w, 404, "not_found", "Entri tidak ditemukan pada cakupan ini.")
	case errors.Is(err, containment.ErrConflict):
		writeError(w, 409, "quarantine_conflict", "Versi berubah atau tindakan sebelumnya masih berjalan.")
	default:
		writeError(w, 503, "quarantine_unavailable", "Layanan karantina sementara tidak tersedia.")
	}
}
