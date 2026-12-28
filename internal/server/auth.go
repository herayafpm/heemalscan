package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/herayafpm/heemalscan/internal/auth"
)

const sessionCookie = "__Host-heemalscan_session"

type authRoutes struct {
	service *auth.Service
}

func registerAuth(mux *http.ServeMux, service *auth.Service) {
	routes := authRoutes{service: service}
	routes.post(mux, "/api/v1/auth/setup/start", 25, routes.startSetup)
	routes.post(mux, "/api/v1/auth/setup/finish", 25, routes.finishSetup)
	routes.post(mux, "/api/v1/auth/login", 40, routes.login)
	routes.post(mux, "/api/v1/auth/mfa/verify", 60, routes.verify)
	routes.post(mux, "/api/v1/auth/logout", 40, routes.logout)
	routes.post(mux, "/api/v1/auth/invitations", 20, routes.invite)
	routes.register(mux, "/api/v1/auth/session", http.MethodGet, routes.currentSession)
	routes.register(mux, "/api/v1/targets", http.MethodGet, routes.targets)
	routes.register(mux, "/api/v1/targets/{id}", http.MethodGet, routes.target)
	routes.register(mux, "/api/v1/auth/users/{id}/targets/{targetId}/grants", http.MethodPut, routes.grants)
}

func (a authRoutes) register(mux *http.ServeMux, path, method string, handler http.HandlerFunc) {
	mux.HandleFunc(path, a.protect(method, handler))
}

func (a authRoutes) protect(method string, handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method {
			w.Header().Set("Allow", method)
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Metode HTTP tidak didukung.")
			return
		}
		if r.TLS == nil {
			writeError(w, http.StatusForbidden, "https_required", "Autentikasi memerlukan HTTPS.")
			return
		}
		if method != http.MethodGet && r.Header.Get("Origin") != "https://"+r.Host {
			writeError(w, http.StatusForbidden, "invalid_origin", "Permintaan harus berasal dari alamat dashboard.")
			return
		}
		handler(w, r)
	}
}

func (a authRoutes) post(mux *http.ServeMux, path string, limit int, handler http.HandlerFunc) {
	a.register(mux, path, http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		ip, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			ip = "unknown"
		}
		if err := a.service.Limit(r.Context(), path+":"+ip, limit); err != nil {
			writeAuthError(w, err)
			return
		}
		handler(w, r)
	})
}

func readAuthJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	return readJSONBody(w, r, target, 8192)
}

func readJSONBody(w http.ResponseWriter, r *http.Request, target any, limit int64) bool {
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Gunakan JSON untuk permintaan ini.")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(target); err == nil {
		if err = decoder.Decode(new(any)); errors.Is(err, io.EOF) {
			return true
		}
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "body_too_large", "Isi permintaan terlalu besar.")
	} else {
		writeAuthError(w, auth.ErrInvalid)
	}
	return false
}

func writeAuthError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, auth.ErrInvalid):
		writeError(w, 400, "invalid_input", "Periksa kembali isian Anda.")
	case errors.Is(err, auth.ErrUnauthorized):
		writeError(w, 401, "authentication_failed", "Kredensial, kode, atau sesi tidak valid.")
	case errors.Is(err, auth.ErrForbidden):
		writeError(w, 403, "access_denied", "Izin untuk tindakan ini tidak tersedia.")
	case errors.Is(err, auth.ErrNotFound):
		writeError(w, 404, "not_found", "Objek tidak tersedia.")
	case errors.Is(err, auth.ErrConflict):
		writeError(w, 409, "account_conflict", "Pembuatan akun tidak dapat dilanjutkan. Periksa status akun atau token.")
	case errors.Is(err, auth.ErrLimited):
		w.Header().Set("Retry-After", "300")
		writeError(w, 429, "rate_limited", "Terlalu banyak permintaan. Coba kembali dalam beberapa menit.")
	default:
		writeError(w, 503, "auth_unavailable", "Layanan autentikasi sementara tidak tersedia.")
	}
}

func setSessionCookie(w http.ResponseWriter, value string, expires time.Time, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: value, Path: "/", Expires: expires, MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

func (a authRoutes) startSetup(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Token string `json:"token"`
	}
	if !readAuthJSON(w, r, &input) {
		return
	}
	secret, err := a.service.StartSetup(r.Context(), input.Token)
	if err != nil {
		writeAuthError(w, err)
		return
	}
	writeJSON(w, 200, map[string]string{"totp_secret": secret})
}

func (a authRoutes) finishSetup(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Token    string `json:"token"`
		Login    string `json:"login"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !readAuthJSON(w, r, &input) {
		return
	}
	codes, err := a.service.FinishSetup(r.Context(), input.Token, input.Login, input.Password, input.Code)
	if err != nil {
		writeAuthError(w, err)
		return
	}
	writeJSON(w, 201, map[string][]string{"recovery_codes": codes})
}

func (a authRoutes) login(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Login    string `json:"login"`
		Password string `json:"password"`
	}
	if !readAuthJSON(w, r, &input) {
		return
	}
	challenge, err := a.service.Login(r.Context(), input.Login, input.Password)
	if err != nil {
		writeAuthError(w, err)
		return
	}
	writeJSON(w, 202, struct {
		Token   string    `json:"challenge_token"`
		Expires time.Time `json:"expires_at"`
	}{challenge.Token, challenge.ExpiresAt})
}

func (a authRoutes) verify(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Token  string `json:"challenge_token"`
		Method string `json:"method"`
		Code   string `json:"code"`
	}
	if !readAuthJSON(w, r, &input) {
		return
	}
	session, err := a.service.VerifyMFA(r.Context(), input.Token, input.Method, input.Code)
	if err != nil {
		writeAuthError(w, err)
		return
	}
	setSessionCookie(w, session.Token, session.ExpiresAt, 0)
	writeJSON(w, 200, session)
}

func (a authRoutes) requireSession(w http.ResponseWriter, r *http.Request, csrf bool) (auth.Session, bool) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		writeAuthError(w, auth.ErrUnauthorized)
		return auth.Session{}, false
	}
	session, err := a.service.Session(r.Context(), cookie.Value)
	if err != nil {
		writeAuthError(w, err)
		return auth.Session{}, false
	}
	if csrf && !a.service.CheckCSRF(session, r.Header.Get("X-CSRF-Token")) {
		writeError(w, 403, "invalid_csrf", "Token keamanan sesi tidak valid.")
		return auth.Session{}, false
	}
	// Session metadata returned by GET must not be embedded by a cross-origin caller.
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	return session, true
}

func (a authRoutes) currentSession(w http.ResponseWriter, r *http.Request) {
	if session, ok := a.requireSession(w, r, false); ok {
		writeJSON(w, 200, session)
	}
}

func (a authRoutes) logout(w http.ResponseWriter, r *http.Request) {
	session, ok := a.requireSession(w, r, true)
	if !ok {
		return
	}
	if err := a.service.Revoke(r.Context(), session.Token); err != nil {
		writeAuthError(w, err)
		return
	}
	setSessionCookie(w, "", time.Unix(1, 0).UTC(), -1)
	w.WriteHeader(http.StatusNoContent)
}

func (a authRoutes) invite(w http.ResponseWriter, r *http.Request) {
	session, ok := a.requireSession(w, r, true)
	if !ok {
		return
	}
	var input struct {
		Login string    `json:"login"`
		Role  auth.Role `json:"role"`
	}
	if !readAuthJSON(w, r, &input) {
		return
	}
	result, err := a.service.Invite(r.Context(), session.Principal, input.Login, input.Role)
	if err != nil {
		writeAuthError(w, err)
		return
	}
	writeJSON(w, 201, result)
}

func (a authRoutes) grants(w http.ResponseWriter, r *http.Request) {
	session, ok := a.requireSession(w, r, true)
	if !ok {
		return
	}
	var input struct {
		Capabilities []auth.Capability `json:"capabilities"`
	}
	if !readAuthJSON(w, r, &input) {
		return
	}
	if err := a.service.SetGrants(r.Context(), session.Principal, r.PathValue("id"), r.PathValue("targetId"), input.Capabilities); err != nil {
		writeAuthError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a authRoutes) targets(w http.ResponseWriter, r *http.Request) {
	session, ok := a.requireSession(w, r, false)
	if !ok {
		return
	}
	limit := 25
	if value := r.URL.Query().Get("limit"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil {
			writeAuthError(w, auth.ErrInvalid)
			return
		}
		limit = parsed
	}
	page, err := a.service.Targets(r.Context(), session.Principal, r.URL.Query().Get("cursor"), limit)
	if err != nil {
		writeAuthError(w, err)
		return
	}
	writeJSON(w, 200, page)
}

func (a authRoutes) target(w http.ResponseWriter, r *http.Request) {
	session, ok := a.requireSession(w, r, false)
	if !ok {
		return
	}
	target, err := a.service.Target(r.Context(), session.Principal, r.PathValue("id"))
	if err != nil {
		writeAuthError(w, err)
		return
	}
	writeJSON(w, 200, target)
}

func databaseStatus(r *http.Request, service *auth.Service) string {
	if service == nil {
		return "not_configured"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := service.Ping(ctx); err != nil {
		return "unavailable"
	}
	return "available"
}

func configuredAuthMode(service *auth.Service) string {
	if service != nil {
		return "authenticated"
	}
	return "foundation"
}
