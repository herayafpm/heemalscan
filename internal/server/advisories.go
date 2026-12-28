package server

import (
	"context"
	"errors"
	"mime"
	"net/http"
	"time"

	"github.com/herayafpm/heemalscan/internal/advisories"
	"github.com/herayafpm/heemalscan/internal/auth"
)

func registerAdvisories(mux *http.ServeMux, service *auth.Service, updates *advisories.Service) {
	a := authRoutes{service: service}
	a.register(mux, "/api/v1/advisories/sources", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		if _, ok := a.requireSession(w, r, false); !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		result, err := updates.Status(ctx)
		if err != nil {
			writeAdvisoryError(w, err)
			return
		}
		writeJSON(w, 200, result)
	})
	a.register(mux, "/api/v1/update-packages/import", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := a.requireSession(w, r, true)
		if !ok {
			return
		}
		if session.Principal.Role != auth.Admin {
			writeAdvisoryError(w, advisories.ErrForbidden)
			return
		}
		content, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || content != "application/octet-stream" {
			writeError(w, 415, "unsupported_media_type", "Unggah berkas paket HeemalScan dalam format biner.")
			return
		}
		if r.ContentLength > advisories.MaxPackageBytes {
			writeAdvisoryError(w, advisories.ErrTooLarge)
			return
		}
		control := http.NewResponseController(w)
		_ = control.SetReadDeadline(time.Now().Add(2 * time.Minute))
		_ = control.SetWriteDeadline(time.Now().Add(4*time.Minute + 5*time.Second))
		r.Body = http.MaxBytesReader(w, r.Body, advisories.MaxPackageBytes)
		err = updates.Import(r.Context(), session.Principal, newCorrelationID(), r.Body)
		if err != nil {
			writeAdvisoryError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	a.register(mux, "/api/v1/advisories/sources/{source}/rollback", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := a.requireSession(w, r, true)
		if !ok {
			return
		}
		var input advisories.RollbackInput
		if !readAuthJSON(w, r, &input) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := updates.Rollback(ctx, session.Principal, r.PathValue("source"), newCorrelationID(), input); err != nil {
			writeAdvisoryError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	a.register(mux, "/api/v1/advisories/sources/{source}/resume", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		session, ok := a.requireSession(w, r, true)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := updates.Resume(ctx, session.Principal, r.PathValue("source"), newCorrelationID()); err != nil {
			writeAdvisoryError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

func writeAdvisoryError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	switch {
	case errors.Is(err, advisories.ErrTooLarge), errors.As(err, &tooLarge):
		writeError(w, 413, "advisory_package_too_large", "Paket advisori melebihi batas ukuran.")
	case errors.Is(err, advisories.ErrInvalid):
		writeError(w, 400, "invalid_advisory_package", "Format paket atau data sumber advisori tidak valid.")
	case errors.Is(err, advisories.ErrSignature):
		writeError(w, 422, "untrusted_advisory_package", "Tanda tangan atau integritas paket advisori tidak dapat diverifikasi.")
	case errors.Is(err, advisories.ErrForbidden):
		writeError(w, 403, "access_denied", "Akses administrator diperlukan.")
	case errors.Is(err, advisories.ErrConflict):
		writeError(w, 409, "advisory_conflict", "Sumber sedang diperbarui, versi telah berubah, atau paket sudah disusul versi baru.")
	default:
		writeError(w, 503, "advisory_unavailable", "Layanan pembaruan advisori sementara tidak tersedia.")
	}
}
