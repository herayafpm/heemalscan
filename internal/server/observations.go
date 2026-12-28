package server

import (
	"context"
	"net/http"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/agents"
)

func (a agentRoutes) findings(w http.ResponseWriter, r *http.Request) {
	session, ok := a.auth.requireSession(w, r, false)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	page, err := a.service.ListObservations(ctx, session.Principal, r.URL.Query().Get("cursor"))
	if err != nil {
		writeAgentError(w, err)
		return
	}
	writeJSON(w, 200, page)
}

func (a agentRoutes) observations(w http.ResponseWriter, r *http.Request, principal agents.Principal) {
	var batch agentlink.ObservationBatch
	if !readJSONBody(w, r, &batch, 256*1024) {
		return
	}
	if err := a.service.ReportObservations(r.Context(), principal, r.PathValue("id"), batch); err != nil {
		writeAgentError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
