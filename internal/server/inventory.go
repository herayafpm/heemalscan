package server

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/agents"
	"github.com/herayafpm/heemalscan/internal/auth"
)

func (a agentRoutes) readInventory(w http.ResponseWriter, r *http.Request) {
	session, ok := a.auth.requireSession(w, r, false)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	id := r.PathValue("id")
	if err := a.auth.service.RequireTarget(ctx, session.Principal, id, auth.Read); err != nil {
		writeAuthError(w, err)
		return
	}
	offset := 0
	if raw := r.URL.Query().Get("offset"); raw != "" {
		var err error
		offset, err = strconv.Atoi(raw)
		if err != nil {
			writeAgentError(w, agents.ErrInvalid)
			return
		}
	}
	page, err := a.service.Inventory(ctx, id, r.URL.Query().Get("snapshot"), offset)
	if err != nil {
		writeAgentError(w, err)
		return
	}
	if page == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (a agentRoutes) reportInventory(w http.ResponseWriter, r *http.Request, agent agents.Principal) {
	var report agentlink.InventoryReport
	if !readJSONBody(w, r, &report, agentlink.MaxInventoryBytes) {
		return
	}
	if err := a.service.ReportInventory(r.Context(), agent, r.PathValue("id"), report); err != nil {
		writeAgentError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
