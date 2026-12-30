package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/agents"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/containment"
	"github.com/herayafpm/heemalscan/internal/gitrepos"
	"github.com/herayafpm/heemalscan/internal/jobs"
	"github.com/herayafpm/heemalscan/internal/licensing"
	"github.com/herayafpm/heemalscan/internal/targets"
	"github.com/herayafpm/heemalscan/internal/updatepkg"
)

type agentRoutes struct {
	auth    authRoutes
	service *agents.Service
}

func registerAgentAdmin(mux *http.ServeMux, authentication *auth.Service, service *agents.Service) {
	a := agentRoutes{auth: authRoutes{service: authentication}, service: service}
	a.auth.post(mux, "/api/v1/agent-enrollment-tokens", 20, a.token)
	a.auth.register(mux, "/api/v1/agents", http.MethodGet, a.list)
	a.auth.register(mux, "/api/v1/agents/{id}/revoke", http.MethodPost, a.revoke)
	a.auth.register(mux, "/api/v1/findings", http.MethodGet, a.findings)
	a.auth.register(mux, "/api/v1/targets/{id}/inventory", http.MethodGet, a.readInventory)
}

func NewAgentHandler(authentication *auth.Service, service *agents.Service) http.Handler {
	return NewAgentJobHandler(authentication, service, nil)
}

func NewAgentJobHandler(authentication *auth.Service, service *agents.Service, queue *jobs.Service) http.Handler {
	return NewTargetAgentHandler(authentication, service, queue, nil)
}

func NewTargetAgentHandler(authentication *auth.Service, service *agents.Service, queue *jobs.Service, scope *targets.Service) http.Handler {
	return NewLifecycleAgentHandler(authentication, service, queue, scope, nil)
}

func NewLifecycleAgentHandler(authentication *auth.Service, service *agents.Service, queue *jobs.Service, scope *targets.Service, life *containment.Service) http.Handler {
	return NewUpdateAgentHandler(authentication, service, queue, scope, life, nil)
}

func NewUpdateAgentHandler(authentication *auth.Service, service *agents.Service, queue *jobs.Service, scope *targets.Service, life *containment.Service, updates *updatepkg.Service) http.Handler {
	return NewGitAgentHandler(authentication, service, queue, scope, life, updates, nil)
}

func NewGitAgentHandler(authentication *auth.Service, service *agents.Service, queue *jobs.Service, scope *targets.Service, life *containment.Service, updates *updatepkg.Service, repositories *gitrepos.Service) http.Handler {
	mux := http.NewServeMux()
	a := agentRoutes{auth: authRoutes{service: authentication}, service: service}
	mux.HandleFunc("/api/v1/agent-enrollments", agentMethod(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		if compatibleAgent(w, r) {
			a.enroll(w, r)
		}
	}))
	mux.HandleFunc("/agent/v1/protocol", a.authenticated(http.MethodGet, func(w http.ResponseWriter, _ *http.Request, _ agents.Principal) {
		writeJSON(w, 200, map[string]string{"protocol_version": agentlink.ProtocolVersion})
	}))
	mux.HandleFunc("/agent/v1/heartbeat", a.authenticated(http.MethodPost, a.heartbeat))
	mux.HandleFunc("/agent/v1/targets/{id}/observations", a.authenticated(http.MethodPost, a.observations))
	mux.HandleFunc("/agent/v1/targets/{id}/inventory", a.authenticated(http.MethodPost, a.reportInventory))
	mux.HandleFunc("/agent/v1/certificates/renew", a.authenticated(http.MethodPost, a.renew))
	if scope == nil {
		mux.HandleFunc("/agent/v1/targets/{id}", a.authenticated(http.MethodGet, a.target))
	} else {
		registerAgentTargets(mux, a, scope)
	}
	if queue != nil {
		registerAgentJobs(mux, a, queue)
	}
	if life != nil {
		registerContainmentAgent(mux, a, life)
	}
	if updates != nil {
		registerRuleDelivery(mux, a, updates)
	}
	if repositories != nil {
		registerAgentGitScans(mux, a, repositories)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, 404, "not_found", "Endpoint tidak tersedia.")
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(agentlink.ProtocolHeader, agentlink.ProtocolVersion)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}

func agentMethod(method string, handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method {
			w.Header().Set("Allow", method)
			writeError(w, 405, "method_not_allowed", "Metode HTTP tidak didukung.")
			return
		}
		if r.TLS == nil {
			writeError(w, 403, "https_required", "Koneksi agent memerlukan HTTPS.")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		handler(w, r.WithContext(ctx))
	}
}

func (a agentRoutes) authenticated(method string, handler func(http.ResponseWriter, *http.Request, agents.Principal)) http.HandlerFunc {
	return agentMethod(method, func(w http.ResponseWriter, r *http.Request) {
		principal, err := a.service.Authenticate(r.Context(), r.TLS)
		if err != nil {
			writeAgentError(w, err)
			return
		}
		// The scoped policy and certificate routes keep their v1 contracts independently of job negotiation.
		if method != http.MethodGet && r.URL.Path != "/agent/v1/certificates/renew" && !compatibleAgent(w, r) {
			return
		}
		handler(w, r, principal)
	})
}

func compatibleAgent(w http.ResponseWriter, r *http.Request) bool {
	versions := r.Header.Values(agentlink.ProtocolHeader)
	if len(versions) == 0 || (len(versions) == 1 && versions[0] == agentlink.ProtocolVersion) {
		return true
	}
	writeError(w, http.StatusUpgradeRequired, "agent_protocol_incompatible", "Protokol operasi pusat mendukung versi "+agentlink.ProtocolVersion+".")
	return false
}

func (a agentRoutes) admin(w http.ResponseWriter, r *http.Request, csrf bool) (auth.Principal, bool) {
	session, ok := a.auth.requireSession(w, r, csrf)
	if !ok {
		return auth.Principal{}, false
	}
	if session.Role != auth.Admin {
		writeAgentError(w, agents.ErrForbidden)
		return auth.Principal{}, false
	}
	return session.Principal, true
}

func (a agentRoutes) token(w http.ResponseWriter, r *http.Request) {
	actor, ok := a.admin(w, r, true)
	if !ok {
		return
	}
	var input struct {
		Expires *int `json:"expires_in_seconds"`
	}
	if !readAuthJSON(w, r, &input) {
		return
	}
	expires := 900
	if input.Expires != nil {
		expires = *input.Expires
	}
	correlation := newCorrelationID()
	token, err := a.service.IssueToken(r.Context(), actor, expires, correlation)
	if err != nil {
		writeAgentError(w, err)
		return
	}
	w.Header().Set("X-Correlation-ID", correlation)
	writeJSON(w, 201, token)
}

func (a agentRoutes) list(w http.ResponseWriter, r *http.Request) {
	actor, ok := a.admin(w, r, false)
	if !ok {
		return
	}
	limit := 25
	if raw := r.URL.Query().Get("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil {
			writeAgentError(w, agents.ErrInvalid)
			return
		}
		limit = value
	}
	result, err := a.service.List(r.Context(), actor, r.URL.Query().Get("cursor"), limit)
	if err != nil {
		writeAgentError(w, err)
		return
	}
	writeJSON(w, 200, result)
}

func (a agentRoutes) revoke(w http.ResponseWriter, r *http.Request) {
	actor, ok := a.admin(w, r, true)
	if !ok {
		return
	}
	correlation := newCorrelationID()
	if err := a.service.Revoke(r.Context(), actor, r.PathValue("id"), correlation); err != nil {
		writeAgentError(w, err)
		return
	}
	w.Header().Set("X-Correlation-ID", correlation)
	w.WriteHeader(http.StatusNoContent)
}

func (a agentRoutes) enroll(w http.ResponseWriter, r *http.Request) {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = "unknown"
	}
	if err := a.auth.service.Limit(r.Context(), "agent:enrollment:"+ip, 60); err != nil {
		writeAuthError(w, err)
		return
	}
	var input agentlink.Enrollment
	if !readJSONBody(w, r, &input, 32*1024) {
		return
	}
	result, err := a.service.Enroll(r.Context(), input, newCorrelationID())
	if err != nil {
		writeAgentError(w, err)
		return
	}
	writeJSON(w, 201, result)
}

func (a agentRoutes) heartbeat(w http.ResponseWriter, r *http.Request, principal agents.Principal) {
	var input agentlink.Heartbeat
	if !readAuthJSON(w, r, &input) {
		return
	}
	ack, err := a.service.Beat(r.Context(), principal, input)
	if err != nil {
		writeAgentError(w, err)
		return
	}
	writeJSON(w, 200, ack)
}

func (a agentRoutes) renew(w http.ResponseWriter, r *http.Request, principal agents.Principal) {
	var input agentlink.Renewal
	if !readJSONBody(w, r, &input, 32*1024) {
		return
	}
	result, err := a.service.Renew(r.Context(), principal, input, newCorrelationID())
	if err != nil {
		writeAgentError(w, err)
		return
	}
	writeJSON(w, 200, result)
}

func (a agentRoutes) target(w http.ResponseWriter, r *http.Request, principal agents.Principal) {
	result, err := a.service.Target(r.Context(), principal, r.PathValue("id"))
	if err != nil {
		writeAgentError(w, err)
		return
	}
	writeJSON(w, 200, result)
}

func writeAgentError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, agents.ErrInvalid):
		writeError(w, 400, "invalid_agent_input", "Periksa isian identitas atau permintaan agent.")
	case errors.Is(err, agents.ErrUnauthorized):
		writeError(w, 401, "invalid_agent_credential", "Token atau sertifikat agent tidak berlaku.")
	case errors.Is(err, agents.ErrForbidden):
		writeError(w, 403, "access_denied", "Akses administrator diperlukan.")
	case errors.Is(err, licensing.ErrDenied):
		writeError(w, 403, "license_enrollment_denied", "Pendaftaran memerlukan lisensi aktif dan slot agent yang tersedia.")
	case errors.Is(err, agents.ErrNotFound):
		writeError(w, 404, "not_found", "Objek agent tidak tersedia.")
	case errors.Is(err, agents.ErrConflict):
		writeError(w, 409, "agent_state_conflict", "Permintaan tidak sesuai dengan status atau urutan agent.")
	default:
		writeError(w, 503, "agent_service_unavailable", "Layanan agent sementara tidak dapat diakses.")
	}
}
