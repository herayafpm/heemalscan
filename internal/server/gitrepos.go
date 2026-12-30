package server

import (
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/agents"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/gitrepos"
)

func registerDashboardGitRepos(mux *http.ServeMux, service *auth.Service, repositories *gitrepos.Service) {
	a := authRoutes{service: service}
	admin := func(w http.ResponseWriter, r *http.Request, csrf bool) (auth.Session, bool) {
		session, ok := a.requireSession(w, r, csrf)
		if !ok {
			return auth.Session{}, false
		}
		if session.Role != auth.Admin {
			writeGitError(w, gitrepos.ErrForbidden)
			return auth.Session{}, false
		}
		return session, true
	}
	operator := func(w http.ResponseWriter, r *http.Request, csrf bool) (auth.Session, bool) {
		session, ok := a.requireSession(w, r, csrf)
		if !ok {
			return auth.Session{}, false
		}
		if session.Role != auth.Admin && session.Role != auth.Operator {
			writeGitError(w, gitrepos.ErrForbidden)
			return auth.Session{}, false
		}
		return session, true
	}
	mux.HandleFunc("POST /api/v1/git/credentials", a.protect(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, true)
		if !ok || !limitGitMutation(w, r, service, "credential.create", 20) {
			return
		}
		var input gitrepos.CreateCredentialRequest
		if !readJSONBody(w, r, &input, 70000) {
			return
		}
		correlation := newCorrelationID()
		result, err := repositories.CreateCredential(r.Context(), session.Principal, input, correlation)
		if err != nil {
			writeGitError(w, err)
			return
		}
		w.Header().Set("X-Correlation-ID", correlation)
		writeJSON(w, http.StatusCreated, result)
	}))
	a.register(mux, "/api/v1/git/credentials", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, false)
		if !ok {
			return
		}
		result, err := repositories.ListCredentials(r.Context(), session.Principal)
		if err != nil {
			writeGitError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	})
	a.register(mux, "/api/v1/git/credentials/{id}/rotate", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, true)
		if !ok || !limitGitMutation(w, r, service, "credential.rotate", 20) {
			return
		}
		var input gitrepos.RotateCredentialRequest
		if !readJSONBody(w, r, &input, 70000) {
			return
		}
		correlation := newCorrelationID()
		result, err := repositories.RotateCredential(r.Context(), session.Principal, r.PathValue("id"), input, correlation)
		if err != nil {
			writeGitError(w, err)
			return
		}
		w.Header().Set("X-Correlation-ID", correlation)
		writeJSON(w, http.StatusOK, result)
	})
	a.register(mux, "/api/v1/git/credentials/{id}/revoke", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, true)
		if !ok || !limitGitMutation(w, r, service, "credential.revoke", 20) {
			return
		}
		correlation := newCorrelationID()
		if err := repositories.RevokeCredential(r.Context(), session.Principal, r.PathValue("id"), correlation); err != nil {
			writeGitError(w, err)
			return
		}
		w.Header().Set("X-Correlation-ID", correlation)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /api/v1/git/repositories", a.protect(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, true)
		if !ok || !limitGitMutation(w, r, service, "repository.create", 20) {
			return
		}
		var input gitrepos.CreateRepositoryRequest
		if !readJSONBody(w, r, &input, 16384) {
			return
		}
		correlation := newCorrelationID()
		result, err := repositories.CreateRepository(r.Context(), session.Principal, input, correlation)
		if err != nil {
			writeGitError(w, err)
			return
		}
		w.Header().Set("X-Correlation-ID", correlation)
		writeJSON(w, http.StatusCreated, result)
	}))
	a.register(mux, "/api/v1/git/repositories", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, false)
		if !ok {
			return
		}
		result, err := repositories.ListRepositories(r.Context(), session.Principal)
		if err != nil {
			writeGitError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	})
	a.register(mux, "/api/v1/git/repositories/{id}", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, false)
		if !ok {
			return
		}
		result, err := repositories.GetRepository(r.Context(), session.Principal, r.PathValue("id"))
		if err != nil {
			writeGitError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	})
	mux.HandleFunc("PUT /api/v1/git/repositories/{id}", a.protect(http.MethodPut, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, true)
		if !ok || !limitGitMutation(w, r, service, "repository.update", 20) {
			return
		}
		var input gitrepos.UpdateRepositoryRequest
		if !readJSONBody(w, r, &input, 16384) {
			return
		}
		correlation := newCorrelationID()
		result, err := repositories.UpdateRepository(r.Context(), session.Principal, r.PathValue("id"), input, correlation)
		if err != nil {
			writeGitError(w, err)
			return
		}
		w.Header().Set("X-Correlation-ID", correlation)
		writeJSON(w, http.StatusOK, result)
	}))
	mux.HandleFunc("POST /api/v1/git/repositories/{id}/test", a.protect(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, true)
		if !ok || !limitGitMutation(w, r, service, "repository.test", 20) {
			return
		}
		correlation := newCorrelationID()
		result, err := repositories.TestRepository(r.Context(), session.Principal, r.PathValue("id"), correlation)
		if err != nil {
			writeGitError(w, err)
			return
		}
		w.Header().Set("X-Correlation-ID", correlation)
		writeJSON(w, http.StatusAccepted, result)
	}))
	a.register(mux, "/api/v1/git/repositories/{id}/disable", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, true)
		if !ok || !limitGitMutation(w, r, service, "repository.disable", 20) {
			return
		}
		correlation := newCorrelationID()
		if err := repositories.DisableRepository(r.Context(), session.Principal, r.PathValue("id"), correlation); err != nil {
			writeGitError(w, err)
			return
		}
		w.Header().Set("X-Correlation-ID", correlation)
		w.WriteHeader(http.StatusNoContent)
	})
	a.register(mux, "/api/v1/git/repositories/{id}/scans", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, false)
		if !ok {
			return
		}
		query, ok := parseScanListQuery(w, r)
		if !ok {
			return
		}
		result, err := repositories.ListScansQuery(r.Context(), session.Principal, r.PathValue("id"), query)
		if err != nil {
			writeGitError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	})
	mux.HandleFunc("POST /api/v1/git/repositories/{id}/scans", a.protect(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, true)
		if !ok || !limitGitMutation(w, r, service, "scan.create", 20) {
			return
		}
		var input gitrepos.ScanCreateRequest
		if !readJSONBody(w, r, &input, 8192) {
			return
		}
		correlation := newCorrelationID()
		result, err := repositories.CreateScan(r.Context(), session.Principal, r.PathValue("id"), input, correlation)
		if err != nil {
			writeGitError(w, err)
			return
		}
		w.Header().Set("X-Correlation-ID", correlation)
		writeJSON(w, http.StatusAccepted, result)
	}))
	a.register(mux, "/api/v1/git/repositories/{id}/scans/{scanId}", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, false)
		if !ok {
			return
		}
		query, ok := parseFindingQuery(w, r)
		if !ok {
			return
		}
		result, err := repositories.GetScanQuery(r.Context(), session.Principal, r.PathValue("id"), r.PathValue("scanId"), query)
		if err != nil {
			writeGitError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	})
	a.register(mux, "/api/v1/git/repositories/{id}/scans/{scanId}/cancel", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, true)
		if !ok || !limitGitMutation(w, r, service, "scan.cancel", 20) {
			return
		}
		correlation := newCorrelationID()
		result, err := repositories.CancelScan(r.Context(), session.Principal, r.PathValue("id"), r.PathValue("scanId"), correlation)
		if err != nil {
			writeGitError(w, err)
			return
		}
		w.Header().Set("X-Correlation-ID", correlation)
		writeJSON(w, http.StatusOK, result)
	})
	a.register(mux, "/api/v1/git/repositories/{id}/scans/{scanId}/retry", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, true)
		if !ok || !limitGitMutation(w, r, service, "scan.retry", 20) {
			return
		}
		correlation := newCorrelationID()
		result, err := repositories.RetryScan(r.Context(), session.Principal, r.PathValue("id"), r.PathValue("scanId"), correlation)
		if err != nil {
			writeGitError(w, err)
			return
		}
		w.Header().Set("X-Correlation-ID", correlation)
		writeJSON(w, http.StatusAccepted, result)
	})
	a.register(mux, "/api/v1/git/repositories/{id}/webhooks", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, false)
		if !ok {
			return
		}
		limit, _, valid := parseOptionalQueryInt(w, r, "limit")
		if !valid {
			return
		}
		if limit == 0 {
			limit = 20
		}
		result, err := repositories.ListWebhookDeliveries(r.Context(), session.Principal, r.PathValue("id"), limit)
		if err != nil {
			writeGitError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": result})
	})
	a.register(mux, "/api/v1/git/repositories/{id}/webhooks/{deliveryId}/retry", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, true)
		if !ok || !limitGitMutation(w, r, service, "webhook.retry", 20) {
			return
		}
		correlation := newCorrelationID()
		result, err := repositories.RetryWebhookDelivery(r.Context(), session.Principal, r.PathValue("id"), r.PathValue("deliveryId"), correlation)
		if err != nil {
			writeGitError(w, err)
			return
		}
		w.Header().Set("X-Correlation-ID", correlation)
		writeJSON(w, http.StatusAccepted, result)
	})
	a.register(mux, "/api/v1/git/repositories/{id}/pr-reports", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, false)
		if !ok {
			return
		}
		limit, _, valid := parseOptionalQueryInt(w, r, "limit")
		if !valid {
			return
		}
		if limit == 0 {
			limit = 20
		}
		result, err := repositories.ListGitPRReports(r.Context(), session.Principal, r.PathValue("id"), limit)
		if err != nil {
			writeGitError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": result})
	})
	a.register(mux, "/api/v1/git/repositories/{id}/pr-reports/{scanId}/retry", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, true)
		if !ok || !limitGitMutation(w, r, service, "pr_report.retry", 20) {
			return
		}
		correlation := newCorrelationID()
		result, err := repositories.RetryGitPRReport(r.Context(), session.Principal, r.PathValue("id"), r.PathValue("scanId"), correlation)
		if err != nil {
			writeGitError(w, err)
			return
		}
		w.Header().Set("X-Correlation-ID", correlation)
		writeJSON(w, http.StatusAccepted, result)
	})
	a.register(mux, "/api/v1/git/notifications", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		session, ok := operator(w, r, false)
		if !ok {
			return
		}
		limit, _, valid := parseOptionalQueryInt(w, r, "limit")
		if !valid {
			return
		}
		result, err := repositories.ListGitPlanNotices(r.Context(), session.Principal, limit)
		if err != nil {
			writeGitError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": result})
	})
	a.register(mux, "/api/v1/git/notifications/{id}/read", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := operator(w, r, true)
		if !ok {
			return
		}
		if err := repositories.ReadGitPlanNotice(r.Context(), session.Principal, r.PathValue("id")); err != nil {
			writeGitError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	a.register(mux, "/api/v1/git/findings", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		session, ok := operator(w, r, false)
		if !ok {
			return
		}
		query := gitrepos.GitFindingQuery{
			Status: r.URL.Query().Get("status"), Severity: r.URL.Query().Get("severity"),
			RepositoryID: r.URL.Query().Get("repository_id"),
		}
		var valid bool
		if query.Limit, _, valid = parseOptionalQueryInt(w, r, "limit"); !valid {
			return
		}
		if query.Offset, _, valid = parseOptionalQueryInt(w, r, "offset"); !valid {
			return
		}
		result, err := repositories.ListGitFindings(r.Context(), session.Principal, query)
		if err != nil {
			writeGitError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	})
	a.register(mux, "/api/v1/git/findings/{id}/occurrences", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		session, ok := operator(w, r, false)
		if !ok {
			return
		}
		limit, _, valid := parseOptionalQueryInt(w, r, "limit")
		if !valid {
			return
		}
		offset, _, valid := parseOptionalQueryInt(w, r, "offset")
		if !valid {
			return
		}
		result, err := repositories.ListGitFindingOccurrences(r.Context(), session.Principal, r.PathValue("id"), limit, offset)
		if err != nil {
			writeGitError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	})
	mux.HandleFunc("POST /api/v1/git/findings/{id}/status", a.protect(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := operator(w, r, true)
		if !ok || !limitGitMutation(w, r, service, "finding.status", 20) {
			return
		}
		var input struct {
			Status  string `json:"status"`
			Version int    `json:"version"`
		}
		if !readJSONBody(w, r, &input, 4096) {
			return
		}
		correlation := newCorrelationID()
		result, err := repositories.UpdateGitFindingStatus(r.Context(), session.Principal, r.PathValue("id"), input.Status, input.Version, correlation)
		if err != nil {
			writeGitError(w, err)
			return
		}
		w.Header().Set("X-Correlation-ID", correlation)
		writeJSON(w, http.StatusOK, result)
	}))
	mux.HandleFunc("PUT /api/v1/git/findings/{id}/plan", a.protect(http.MethodPut, func(w http.ResponseWriter, r *http.Request) {
		session, ok := operator(w, r, true)
		if !ok || !limitGitMutation(w, r, service, "finding.plan", 20) {
			return
		}
		var input struct {
			gitrepos.GitPlanInput
			Version int `json:"version"`
		}
		if !readJSONBody(w, r, &input, 16384) {
			return
		}
		correlation := newCorrelationID()
		result, err := repositories.SaveGitPlan(r.Context(), session.Principal, r.PathValue("id"), input.GitPlanInput, input.Version, correlation)
		if err != nil {
			writeGitError(w, err)
			return
		}
		w.Header().Set("X-Correlation-ID", correlation)
		writeJSON(w, http.StatusOK, result)
	}))
	a.register(mux, "/api/v1/git/repositories/{id}/grants", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, false)
		if !ok {
			return
		}
		result, err := repositories.ListGitGrants(r.Context(), session.Principal, r.PathValue("id"))
		if err != nil {
			writeGitError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	})
	mux.HandleFunc("PUT /api/v1/git/repositories/{id}/grants", a.protect(http.MethodPut, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, true)
		if !ok || !limitGitMutation(w, r, service, "grants.update", 20) {
			return
		}
		var input gitrepos.UpdateGitGrantsRequest
		if !readJSONBody(w, r, &input, 16384) {
			return
		}
		correlation := newCorrelationID()
		result, err := repositories.SetGitGrants(r.Context(), session.Principal, r.PathValue("id"), input, correlation)
		if err != nil {
			writeGitError(w, err)
			return
		}
		w.Header().Set("X-Correlation-ID", correlation)
		writeJSON(w, http.StatusOK, result)
	}))
	a.register(mux, "/api/v1/git/summary", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, false)
		if !ok {
			return
		}
		result, err := repositories.ScanSummary(r.Context(), session.Principal)
		if err != nil {
			writeGitError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	})
	mux.HandleFunc("POST /api/v1/git/repositories/{id}/webhook", a.protect(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, true)
		if !ok || !limitGitMutation(w, r, service, "webhook.enable", 20) {
			return
		}
		correlation := newCorrelationID()
		result, err := repositories.EnableWebhook(r.Context(), session.Principal, r.PathValue("id"), correlation)
		if err != nil {
			writeGitError(w, err)
			return
		}
		w.Header().Set("X-Correlation-ID", correlation)
		writeJSON(w, http.StatusOK, result)
	}))
	a.register(mux, "/api/v1/git/repositories/{id}/webhook", http.MethodDelete, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, true)
		if !ok || !limitGitMutation(w, r, service, "webhook.disable", 20) {
			return
		}
		correlation := newCorrelationID()
		if err := repositories.DisableWebhook(r.Context(), session.Principal, r.PathValue("id"), correlation); err != nil {
			writeGitError(w, err)
			return
		}
		w.Header().Set("X-Correlation-ID", correlation)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /api/v1/git/webhooks/{id}", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			writeError(w, http.StatusForbidden, "https_required", "Webhook repositori memerlukan HTTPS.")
			return
		}
		ip, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			ip = "unknown"
		}
		if err := service.Limit(r.Context(), "git:webhook:"+ip, 120); err != nil {
			writeAuthError(w, err)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				writeError(w, http.StatusRequestEntityTooLarge, "body_too_large", "Isi permintaan terlalu besar.")
			} else {
				writeError(w, http.StatusBadRequest, "invalid_input", "Isi permintaan tidak dapat dibaca.")
			}
			return
		}
		input := gitrepos.WebhookRequest{
			Signature:          r.Header.Get("X-HeemalScan-Signature"),
			GitHubSignature:    r.Header.Get("X-Hub-Signature-256"),
			BitbucketSignature: r.Header.Get("X-Hub-Signature"),
			GitLabToken:        r.Header.Get("X-Gitlab-Token"),
			DeliveryID:         firstHeader(r, "X-GitHub-Delivery", "X-Gitlab-Event-UUID", "X-Request-UUID", "X-HeemalScan-Delivery"),
			Timestamp:          r.Header.Get("X-HeemalScan-Timestamp"),
			Event:              firstHeader(r, "X-GitHub-Event", "X-Gitlab-Event", "X-Event-Key"),
			Body:               body,
		}
		result, err := repositories.HandleWebhook(r.Context(), r.PathValue("id"), input, newCorrelationID())
		if err != nil {
			writeGitError(w, err)
			return
		}
		writeJSON(w, http.StatusAccepted, result)
	})
	mux.HandleFunc("GET /api/v1/git/agents/{agentId}/allowlist", a.protect(http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, false)
		if !ok {
			return
		}
		result, err := repositories.GetAllowlist(r.Context(), session.Principal, r.PathValue("agentId"))
		if err != nil {
			writeGitError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	}))
	mux.HandleFunc("PUT /api/v1/git/agents/{agentId}/allowlist", a.protect(http.MethodPut, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, true)
		if !ok || !limitGitMutation(w, r, service, "allowlist.update", 20) {
			return
		}
		var input gitrepos.UpdateAllowlistRequest
		if !readJSONBody(w, r, &input, 16384) {
			return
		}
		correlation := newCorrelationID()
		result, err := repositories.SetAllowlist(r.Context(), session.Principal, r.PathValue("agentId"), input, correlation)
		if err != nil {
			writeGitError(w, err)
			return
		}
		w.Header().Set("X-Correlation-ID", correlation)
		writeJSON(w, http.StatusOK, result)
	}))
	mux.HandleFunc("GET /api/v1/git/agents/{agentId}/known-hosts", a.protect(http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, false)
		if !ok {
			return
		}
		result, err := repositories.GetKnownHosts(r.Context(), session.Principal, r.PathValue("agentId"))
		if err != nil {
			writeGitError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	}))
	mux.HandleFunc("PUT /api/v1/git/agents/{agentId}/known-hosts", a.protect(http.MethodPut, func(w http.ResponseWriter, r *http.Request) {
		session, ok := admin(w, r, true)
		if !ok || !limitGitMutation(w, r, service, "known_hosts.update", 20) {
			return
		}
		var input gitrepos.UpdateKnownHostsRequest
		if !readJSONBody(w, r, &input, 70000) {
			return
		}
		correlation := newCorrelationID()
		result, err := repositories.SetKnownHosts(r.Context(), session.Principal, r.PathValue("agentId"), input, correlation)
		if err != nil {
			writeGitError(w, err)
			return
		}
		w.Header().Set("X-Correlation-ID", correlation)
		writeJSON(w, http.StatusOK, result)
	}))
}

func firstHeader(r *http.Request, names ...string) string {
	for _, name := range names {
		if value := strings.TrimSpace(r.Header.Get(name)); value != "" {
			return value
		}
	}
	return ""
}

func parseOptionalQueryInt(w http.ResponseWriter, r *http.Request, name string) (int, bool, bool) {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return 0, false, true
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		writeGitError(w, gitrepos.ErrInvalid)
		return 0, false, false
	}
	return value, true, true
}

func parseScanListQuery(w http.ResponseWriter, r *http.Request) (gitrepos.ScanListQuery, bool) {
	query := gitrepos.ScanListQuery{Status: r.URL.Query().Get("status")}
	var ok bool
	if query.Limit, _, ok = parseOptionalQueryInt(w, r, "limit"); !ok {
		return gitrepos.ScanListQuery{}, false
	}
	if query.Offset, _, ok = parseOptionalQueryInt(w, r, "offset"); !ok {
		return gitrepos.ScanListQuery{}, false
	}
	if raw := r.URL.Query().Get("include_history"); raw != "" {
		value, err := strconv.ParseBool(raw)
		if err != nil {
			writeGitError(w, gitrepos.ErrInvalid)
			return gitrepos.ScanListQuery{}, false
		}
		query.IncludeHistory = &value
	}
	return query, true
}

func parseFindingQuery(w http.ResponseWriter, r *http.Request) (gitrepos.FindingQuery, bool) {
	query := gitrepos.FindingQuery{
		Severity:  r.URL.Query().Get("severity"),
		Category:  r.URL.Query().Get("category"),
		CommitSHA: r.URL.Query().Get("commit_sha"),
	}
	var ok bool
	if query.Limit, _, ok = parseOptionalQueryInt(w, r, "limit"); !ok {
		return gitrepos.FindingQuery{}, false
	}
	if query.Offset, _, ok = parseOptionalQueryInt(w, r, "offset"); !ok {
		return gitrepos.FindingQuery{}, false
	}
	return query, true
}

func limitGitMutation(w http.ResponseWriter, r *http.Request, service *auth.Service, scope string, limit int) bool {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = "unknown"
	}
	if err := service.Limit(r.Context(), "git:"+scope+":"+ip, limit); err != nil {
		writeAuthError(w, err)
		return false
	}
	return true
}

func registerAgentGitScans(mux *http.ServeMux, a agentRoutes, repositories *gitrepos.Service) {
	mux.HandleFunc("/agent/v1/git/scans/claim", a.authenticated(http.MethodPost, func(w http.ResponseWriter, r *http.Request, principal agents.Principal) {
		lease, err := repositories.ClaimScan(r.Context(), principal.ID)
		if errors.Is(err, gitrepos.ErrNotFound) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if err != nil {
			writeGitError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, lease)
	}))
	mux.HandleFunc("/agent/v1/git/scans/{id}/result", a.authenticated(http.MethodPost, func(w http.ResponseWriter, r *http.Request, principal agents.Principal) {
		var report gitrepos.ScanReport
		if !readJSONBody(w, r, &report, 8*1024*1024) {
			return
		}
		if err := repositories.CompleteScan(r.Context(), principal.ID, r.PathValue("id"), report, newCorrelationID()); err != nil {
			writeGitError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("/agent/v1/git/blobs/lookup", a.authenticated(http.MethodPost, func(w http.ResponseWriter, r *http.Request, principal agents.Principal) {
		var input agentlink.GitBlobCacheLookup
		if !readJSONBody(w, r, &input, 256*1024) {
			return
		}
		items, err := repositories.LookupGitBlobCache(r.Context(), principal.ID, input.Keys)
		if err != nil {
			writeGitError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, agentlink.GitBlobCacheResponse{Items: items})
	}))
	mux.HandleFunc("/agent/v1/git/blobs/store", a.authenticated(http.MethodPost, func(w http.ResponseWriter, r *http.Request, principal agents.Principal) {
		var input agentlink.GitBlobCacheStore
		if !readJSONBody(w, r, &input, 2*1024*1024) {
			return
		}
		if err := repositories.StoreGitBlobCache(r.Context(), principal.ID, input.Items); err != nil {
			writeGitError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
}

func writeGitError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, gitrepos.ErrHostNotAllowed):
		writeError(w, http.StatusBadRequest, "git_host_not_allowed", "Host lokal atau privat harus ditambahkan ke allowlist agent terlebih dahulu.")
	case errors.Is(err, gitrepos.ErrInvalid):
		writeError(w, http.StatusBadRequest, "invalid_git_input", "Periksa URL HTTPS/SSH tanpa kredensial tertanam, nama, branch, dan secret.")
	case errors.Is(err, gitrepos.ErrUnauthorized):
		writeError(w, http.StatusUnauthorized, "invalid_git_webhook_signature", "Tanda tangan webhook Git tidak valid.")
	case errors.Is(err, gitrepos.ErrForbidden):
		writeError(w, http.StatusForbidden, "access_denied", "Akses administrator diperlukan.")
	case errors.Is(err, gitrepos.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "Kredensial, repositori, atau agent tidak tersedia.")
	case errors.Is(err, gitrepos.ErrConflict):
		writeError(w, http.StatusConflict, "git_state_conflict", "Permintaan bertentangan dengan nama, URL, status, atau kredensial yang masih dipakai.")
	default:
		writeError(w, http.StatusServiceUnavailable, "git_service_unavailable", "Layanan repositori Git sementara tidak dapat diakses.")
	}
}
