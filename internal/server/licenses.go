package server

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/licensing"
)

func registerLicenses(mux *http.ServeMux, authentication *auth.Service, service *licensing.Customer) {
	a := authRoutes{service: authentication}
	admin := func(w http.ResponseWriter, r *http.Request, change bool) (auth.Principal, bool) {
		session, ok := a.requireSession(w, r, change)
		if !ok {
			return auth.Principal{}, false
		}
		if session.Principal.Role != auth.Admin {
			writeAuthError(w, auth.ErrForbidden)
			return auth.Principal{}, false
		}
		return session.Principal, true
	}
	a.register(mux, "/api/v1/licenses", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		actor, ok := admin(w, r, false)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		status, err := service.Summary(ctx, actor.UserID)
		writeLicenseResult(w, status, err, 200)
	})
	a.post(mux, "/api/v1/licenses/activate", 20, func(w http.ResponseWriter, r *http.Request) {
		actor, ok := admin(w, r, true)
		if !ok {
			return
		}
		var input struct {
			Code string `json:"code"`
		}
		if !readAuthJSON(w, r, &input) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		status, err := service.Activate(ctx, actor, newCorrelationID(), input.Code)
		writeLicenseResult(w, status, err, 201)
	})
	upload := func(apply func(context.Context, auth.Principal, string, []byte) (licensing.CustomerStatus, error)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			actor, ok := admin(w, r, true)
			if !ok {
				return
			}
			content, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || content != "application/octet-stream" {
				writeError(w, 415, "unsupported_media_type", "Unggah berkas lisensi atau revokasi dalam format biner.")
				return
			}
			data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, licensing.MaxArtifactBytes))
			if err != nil {
				var tooLarge *http.MaxBytesError
				if errors.As(err, &tooLarge) {
					writeError(w, 413, "license_too_large", "Berkas lisensi terlalu besar.")
				} else {
					writeError(w, 400, "invalid_license_file", "Berkas lisensi tidak dapat dibaca.")
				}
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			status, err := apply(ctx, actor, newCorrelationID(), data)
			writeLicenseResult(w, status, err, 201)
		}
	}
	a.post(mux, "/api/v1/licenses/import", 20, upload(service.Import))
	a.post(mux, "/api/v1/licenses/revocations", 20, upload(service.ImportRevocation))
}

func writeLicenseResult(w http.ResponseWriter, out licensing.CustomerStatus, err error, success int) {
	switch {
	case err == nil:
		writeJSON(w, success, out)
	case errors.Is(err, auth.ErrForbidden):
		writeAuthError(w, err)
	case errors.Is(err, licensing.ErrCode):
		writeError(w, 409, "invalid_activation_code", "Kode tidak valid, kedaluwarsa, atau milik instalasi lain.")
	case errors.Is(err, licensing.ErrConflict):
		writeError(w, 409, "license_conflict", "Revisi lisensi sudah diganti, dicabut, atau tidak aktif.")
	case errors.Is(err, licensing.ErrOffline):
		writeError(w, 409, "activation_offline", "Layanan penerbit belum dikonfigurasi. Gunakan impor lisensi.")
	case errors.Is(err, licensing.ErrInvalid), errors.Is(err, licensing.ErrBinding), errors.Is(err, licensing.ErrSignature),
		errors.Is(err, licensing.ErrUnknownKey), errors.Is(err, licensing.ErrNotYetValid):
		writeError(w, 400, "invalid_license", err.Error()+".")
	default:
		writeError(w, 503, "license_unavailable", "Layanan lisensi sementara tidak dapat diakses.")
	}
}
