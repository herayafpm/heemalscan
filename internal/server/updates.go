package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"mime"
	"net/http"
	"time"

	"github.com/herayafpm/heemalscan/internal/advisories"
	"github.com/herayafpm/heemalscan/internal/agents"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/licensing"
	"github.com/herayafpm/heemalscan/internal/updatepkg"
)

func registerUpdatePackages(mux *http.ServeMux, authentication *auth.Service, updates *updatepkg.Service) {
	a := authRoutes{service: authentication}
	admin := func(w http.ResponseWriter, r *http.Request, change bool) (auth.Principal, bool) {
		session, ok := a.requireSession(w, r, change)
		if !ok {
			return auth.Principal{}, false
		}
		if session.Role != auth.Admin {
			writeAuthError(w, auth.ErrForbidden)
			return auth.Principal{}, false
		}
		return session.Principal, true
	}
	a.register(mux, "/api/v1/updates", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admin(w, r, false); !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		items, err := updates.List(ctx)
		if err != nil {
			writeUpdateError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"items": items})
	})
	a.post(mux, "/api/v1/updates/import", 12, func(w http.ResponseWriter, r *http.Request) {
		actor, ok := admin(w, r, true)
		if !ok {
			return
		}
		content, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || content != "application/octet-stream" {
			writeError(w, 415, "unsupported_media_type", "Unggah berkas .hsupdate dalam format biner.")
			return
		}
		if r.ContentLength > int64(updatepkg.MaxEnvelope) {
			writeUpdateError(w, updatepkg.ErrTooLarge)
			return
		}
		controller := http.NewResponseController(w)
		_ = controller.SetReadDeadline(time.Now().Add(2 * time.Minute))
		_ = controller.SetWriteDeadline(time.Now().Add(4*time.Minute + 10*time.Second))
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
		defer cancel()
		m, err := updates.Import(ctx, actor, newCorrelationID(), http.MaxBytesReader(w, r.Body, int64(updatepkg.MaxEnvelope)))
		if err != nil {
			writeUpdateError(w, err)
			return
		}
		writeJSON(w, 201, m)
	})
	a.post(mux, "/api/v1/updates/rollback", 12, func(w http.ResponseWriter, r *http.Request) {
		actor, ok := admin(w, r, true)
		if !ok {
			return
		}
		var in updatepkg.Rollback
		if !readAuthJSON(w, r, &in) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		if err := updates.Rollback(ctx, actor, newCorrelationID(), in); err != nil {
			writeUpdateError(w, err)
			return
		}
		w.WriteHeader(204)
	})
	a.register(mux, "/api/v1/updates/{id}/download", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admin(w, r, false); !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		blob, m, err := updates.Software(ctx, r.PathValue("id"))
		if err != nil {
			writeUpdateError(w, err)
			return
		}
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(2 * time.Minute))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="`+m.Channel+"-"+m.Version+`.hsupdate"`)
		_, _ = w.Write(blob)
	})
}

func registerRuleDelivery(mux *http.ServeMux, a agentRoutes, updates *updatepkg.Service) {
	mux.HandleFunc("/agent/v1/rules", a.authenticated(http.MethodGet, deliverPackage(updates.RulePackage)))
	mux.HandleFunc("/agent/v1/signatures", a.authenticated(http.MethodGet, deliverPackage(updates.SignaturePackage)))
}

// deliverPackage mengirim amplop bertanda tangan apa adanya; agent memverifikasi sendiri tanda tangan dan hak lisensi.
func deliverPackage(selected func(context.Context) ([]byte, error)) func(http.ResponseWriter, *http.Request, agents.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ agents.Principal) {
		blob, err := selected(r.Context())
		if err != nil {
			writeUpdateError(w, err)
			return
		}
		if len(blob) == 0 {
			w.WriteHeader(204)
			return
		}
		sum := sha256.Sum256(blob)
		tag := `"` + hex.EncodeToString(sum[:]) + `"`
		w.Header().Set("ETag", tag)
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(304)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(blob)
	}
}

func writeUpdateError(w http.ResponseWriter, err error) {
	var oversized *http.MaxBytesError
	switch {
	case errors.Is(err, auth.ErrForbidden), errors.Is(err, advisories.ErrForbidden):
		writeAuthError(w, auth.ErrForbidden)
	case errors.Is(err, licensing.ErrDenied):
		writeError(w, 403, "update_entitlement_denied", "Lisensi tidak mencakup fitur atau tanggal rilis paket.")
	case errors.Is(err, updatepkg.ErrTooLarge), errors.Is(err, advisories.ErrTooLarge), errors.As(err, &oversized):
		writeError(w, 413, "update_too_large", "Paket melebihi batas ukuran.")
	case errors.Is(err, updatepkg.ErrUntrusted), errors.Is(err, advisories.ErrSignature):
		writeError(w, 422, "update_untrusted", "Tanda tangan atau integritas paket tidak dapat diverifikasi.")
	case errors.Is(err, updatepkg.ErrIncompatible):
		writeError(w, 409, "update_incompatible", "Versi engine saat ini belum memenuhi persyaratan paket.")
	case errors.Is(err, updatepkg.ErrConflict), errors.Is(err, advisories.ErrConflict):
		writeError(w, 409, "update_conflict", "Versi aktif berubah atau revisi rilis sudah disusul.")
	case errors.Is(err, updatepkg.ErrNotFound):
		writeError(w, 404, "update_not_found", "Paket tidak tersedia.")
	case errors.Is(err, updatepkg.ErrInvalid), errors.Is(err, advisories.ErrInvalid):
		writeError(w, 400, "invalid_update", "Format atau isi paket tidak valid.")
	default:
		writeError(w, 503, "update_unavailable", "Pembaruan sementara tidak dapat diakses.")
	}
}
