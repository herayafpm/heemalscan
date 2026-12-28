package server

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/agents"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/jobs"
)

type jobRoutes struct {
	auth  authRoutes
	queue *jobs.Service
}

func registerDashboardJobs(mux *http.ServeMux, authService *auth.Service, queue *jobs.Service) {
	j := jobRoutes{auth: authRoutes{service: authService}, queue: queue}
	j.auth.register(mux, "/api/v1/jobs", http.MethodGet, j.list)
	j.auth.register(mux, "/api/v1/scans", http.MethodPost, j.create)
	j.auth.register(mux, "/api/v1/jobs/{id}/cancel", http.MethodPost, j.cancel)
}

func (j jobRoutes) list(w http.ResponseWriter, r *http.Request) {
	session, ok := j.auth.requireSession(w, r, false)
	if !ok {
		return
	}
	limit := 25
	if raw := r.URL.Query().Get("limit"); raw != "" {
		count, err := strconv.Atoi(raw)
		if err != nil {
			writeJobError(w, jobs.ErrInvalid)
			return
		}
		limit = count
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	result, err := j.queue.List(ctx, session.Principal, r.URL.Query().Get("cursor"), limit)
	if err != nil {
		writeJobError(w, err)
		return
	}
	writeJSON(w, 200, result)
}

func (j jobRoutes) create(w http.ResponseWriter, r *http.Request) {
	session, ok := j.auth.requireSession(w, r, true)
	if !ok {
		return
	}
	var input struct {
		TargetID string `json:"target_id"`
		Profile  string `json:"profile"`
	}
	if !readAuthJSON(w, r, &input) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	job, err := j.queue.Create(ctx, session.Principal, input.TargetID, input.Profile, r.Header.Get("Idempotency-Key"))
	if err != nil {
		writeJobError(w, err)
		return
	}
	writeJSON(w, 202, job)
}

func (j jobRoutes) cancel(w http.ResponseWriter, r *http.Request) {
	session, ok := j.auth.requireSession(w, r, true)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	job, err := j.queue.Cancel(ctx, session.Principal, r.PathValue("id"), r.Header.Get("Idempotency-Key"))
	if err != nil {
		writeJobError(w, err)
		return
	}
	writeJSON(w, 202, job)
}

func registerAgentJobs(mux *http.ServeMux, a agentRoutes, queue *jobs.Service) {
	mux.HandleFunc("/agent/v1/jobs/claim", a.authenticated(http.MethodPost, func(w http.ResponseWriter, r *http.Request, principal agents.Principal) {
		var request agentlink.Claim
		if !readAuthJSON(w, r, &request) {
			return
		}
		lease, err := queue.Claim(r.Context(), principal.ID, request.AvailableSlots)
		if err != nil {
			writeJobError(w, err)
			return
		}
		if lease == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeJSON(w, 200, lease)
	}))
	mux.HandleFunc("/agent/v1/jobs/{id}/progress", a.authenticated(http.MethodPost, func(w http.ResponseWriter, r *http.Request, principal agents.Principal) {
		var request agentlink.Progress
		if !readAuthJSON(w, r, &request) {
			return
		}
		ack, err := queue.Progress(r.Context(), principal.ID, r.PathValue("id"), request)
		if err != nil {
			writeJobError(w, err)
			return
		}
		writeJSON(w, 200, ack)
	}))
	mux.HandleFunc("/agent/v1/events:batch", a.authenticated(http.MethodPost, func(w http.ResponseWriter, r *http.Request, principal agents.Principal) {
		var batch agentlink.EventBatch
		if !readJSONBody(w, r, &batch, 128*1024) {
			return
		}
		ack, err := queue.Receive(r.Context(), principal.ID, batch)
		if err != nil {
			writeJobError(w, err)
			return
		}
		writeJSON(w, 200, ack)
	}))
}

func writeJobError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, jobs.ErrInvalid):
		writeError(w, 400, "invalid_job_input", "Periksa profil, ID, dan format permintaan pekerjaan.")
	case errors.Is(err, jobs.ErrNotFound):
		writeError(w, 404, "not_found", "Pekerjaan atau target tidak tersedia pada cakupan ini.")
	case errors.Is(err, jobs.ErrStale):
		writeError(w, 409, "stale_job_lease", "Lease pekerjaan tidak berlaku lagi.")
	case errors.Is(err, jobs.ErrConflict):
		writeError(w, 409, "job_state_conflict", "Permintaan bertentangan dengan status atau permintaan sebelumnya.")
	default:
		writeError(w, 503, "job_queue_unavailable", "Antrean pekerjaan sementara tidak tersedia.")
	}
}
