package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/notify"
)

type versionInput struct {
	ExpectedVersion int `json:"expected_version"`
}

func registerNotifications(mux *http.ServeMux, authentication *auth.Service, service *notify.Service) {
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
	const base = "/api/v1/notification-channels"
	a.register(mux, base, http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		actor, ok := admin(w, r, false)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		channels, deliveries, err := service.List(ctx, actor)
		if err != nil {
			writeNotifyError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": channels, "deliveries": deliveries})
	})
	a.post(mux, base+"/create", 20, func(w http.ResponseWriter, r *http.Request) {
		actor, ok := admin(w, r, true)
		if !ok {
			return
		}
		var in notify.Input
		if !readAuthJSON(w, r, &in) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		channel, secret, err := service.Create(ctx, actor, newCorrelationID(), in)
		if err != nil {
			writeNotifyError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"channel": channel, "secret": secret})
	})
	a.post(mux, base+"/{id}/update", 20, func(w http.ResponseWriter, r *http.Request) {
		actor, ok := admin(w, r, true)
		if !ok {
			return
		}
		var in notify.Input
		if !readAuthJSON(w, r, &in) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		channel, err := service.Update(ctx, actor, newCorrelationID(), r.PathValue("id"), in)
		if err != nil {
			writeNotifyError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"channel": channel})
	})
	a.post(mux, base+"/{id}/delete", 20, func(w http.ResponseWriter, r *http.Request) {
		actor, ok := admin(w, r, true)
		if !ok {
			return
		}
		var in versionInput
		if !readAuthJSON(w, r, &in) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := service.Delete(ctx, actor, newCorrelationID(), r.PathValue("id"), in.ExpectedVersion); err != nil {
			writeNotifyError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	a.post(mux, base+"/{id}/rotate-secret", 10, func(w http.ResponseWriter, r *http.Request) {
		actor, ok := admin(w, r, true)
		if !ok {
			return
		}
		var in versionInput
		if !readAuthJSON(w, r, &in) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		channel, secret, err := service.RotateSecret(ctx, actor, newCorrelationID(), r.PathValue("id"), in.ExpectedVersion)
		if err != nil {
			writeNotifyError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"channel": channel, "secret": secret})
	})
	a.post(mux, base+"/{id}/test", 10, func(w http.ResponseWriter, r *http.Request) {
		actor, ok := admin(w, r, true)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
		defer cancel()
		// Pengiriman uji dapat memakan waktu jaringan; batas tulis koneksi diperpanjang sementara.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(60 * time.Second))
		code, err := service.Test(ctx, actor, newCorrelationID(), r.PathValue("id"))
		if err != nil {
			writeNotifyError(w, err)
			return
		}
		result := map[string]string{"result": "sent"}
		if code != "" {
			result = map[string]string{"result": "failed", "code": code}
		}
		writeJSON(w, http.StatusOK, result)
	})
}

func writeNotifyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, notify.ErrForbidden), errors.Is(err, auth.ErrForbidden):
		writeAuthError(w, auth.ErrForbidden)
	case errors.Is(err, notify.ErrInvalid):
		writeError(w, http.StatusBadRequest, "invalid_notification", "Periksa kembali pengaturan saluran notifikasi.")
	case errors.Is(err, notify.ErrNotFound):
		writeError(w, http.StatusNotFound, "notification_not_found", "Saluran notifikasi tidak tersedia.")
	case errors.Is(err, notify.ErrConflict):
		writeError(w, http.StatusConflict, "notification_conflict", "Saluran sudah diubah. Muat ulang lalu coba lagi.")
	default:
		writeError(w, http.StatusServiceUnavailable, "notification_unavailable", "Notifikasi sementara tidak dapat diakses.")
	}
}
