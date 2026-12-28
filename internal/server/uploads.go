package server

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"time"

	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/uploads"
)

type uploadRoutes struct {
	auth    authRoutes
	service *uploads.Service
}

func registerUploads(mux *http.ServeMux, authentication *auth.Service, service *uploads.Service) {
	a := uploadRoutes{auth: authRoutes{service: authentication}, service: service}
	mux.HandleFunc("POST /api/v1/uploads", a.auth.protect(http.MethodPost, a.stage))
	a.auth.register(mux, "/api/v1/uploads", http.MethodGet, a.list)
	a.auth.register(mux, "/api/v1/uploads/{id}", http.MethodGet, a.detail)
	a.auth.register(mux, "/api/v1/uploads/{id}/preview", http.MethodGet, a.preview)
	a.auth.register(mux, "/api/v1/uploads/{id}/blob", http.MethodGet, a.blob)
}

func (a uploadRoutes) actor(w http.ResponseWriter, r *http.Request, mutate bool) (auth.Principal, bool) {
	session, ok := a.auth.requireSession(w, r, mutate)
	if !ok {
		return auth.Principal{}, false
	}
	if !uploads.CanUpload(session.Principal) {
		writeUploadError(w, uploads.ErrForbidden)
		return auth.Principal{}, false
	}
	return session.Principal, true
}

func (a uploadRoutes) stage(w http.ResponseWriter, r *http.Request) {
	actor, ok := a.actor(w, r, true)
	if !ok {
		return
	}
	content, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || content != "multipart/form-data" || params["boundary"] == "" {
		writeError(w, 415, "unsupported_media_type", "Gunakan multipart/form-data untuk upload.")
		return
	}
	const overhead = 64 * 1024
	maxBody := a.service.MaxBytes() + overhead
	if r.ContentLength > maxBody {
		writeUploadError(w, uploads.ErrTooLarge)
		return
	}
	if !a.service.Acquire() {
		writeUploadError(w, uploads.ErrQuota)
		return
	}
	defer a.service.Release()
	ctl := http.NewResponseController(w)
	_ = ctl.SetReadDeadline(time.Now().Add(90 * time.Second))
	_ = ctl.SetWriteDeadline(time.Now().Add(105 * time.Second))
	ctx, cancel := context.WithTimeout(r.Context(), 95*time.Second)
	defer cancel()
	if err := a.auth.service.Limit(ctx, "dashboard-upload:"+actor.UserID, 32); err != nil {
		writeAuthError(w, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	reader, err := r.MultipartReader()
	if err != nil {
		writeUploadError(w, uploads.ErrInvalid)
		return
	}
	part, err := reader.NextRawPart()
	if err != nil {
		writeUploadError(w, errors.Join(uploads.ErrInvalid, err))
		return
	}
	if part.FormName() != "file" || part.FileName() == "" || part.Header.Get("Content-Transfer-Encoding") != "" {
		writeUploadError(w, uploads.ErrInvalid)
		return
	}
	correlation := newCorrelationID()
	item, err := a.service.Stage(ctx, actor, part.FileName(), correlation, part, func() error {
		if _, err := reader.NextRawPart(); !errors.Is(err, io.EOF) {
			return errors.Join(uploads.ErrInvalid, err)
		}
		_, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			return errors.Join(uploads.ErrInvalid, err)
		}
		return nil
	})
	if err != nil {
		writeUploadError(w, err)
		return
	}
	w.Header().Set("X-Correlation-ID", correlation)
	w.Header().Set("Location", "/api/v1/uploads/"+item.ID)
	writeJSON(w, http.StatusAccepted, item)
}

func (a uploadRoutes) list(w http.ResponseWriter, r *http.Request) {
	actor, ok := a.actor(w, r, false)
	if !ok {
		return
	}
	out, err := a.service.List(r.Context(), actor, r.URL.Query().Get("cursor"))
	if err != nil {
		writeUploadError(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (a uploadRoutes) detail(w http.ResponseWriter, r *http.Request) {
	actor, ok := a.actor(w, r, false)
	if !ok {
		return
	}
	out, err := a.service.Get(r.Context(), actor, r.PathValue("id"))
	if err != nil {
		writeUploadError(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (a uploadRoutes) preview(w http.ResponseWriter, r *http.Request) {
	actor, ok := a.actor(w, r, false)
	if !ok {
		return
	}
	out, err := a.service.Preview(r.Context(), actor, r.PathValue("id"))
	if err != nil {
		writeUploadError(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (a uploadRoutes) blob(w http.ResponseWriter, r *http.Request) {
	actor, ok := a.actor(w, r, false)
	if !ok {
		return
	}
	record, file, err := a.service.Open(r.Context(), actor, r.PathValue("id"))
	if err != nil {
		writeUploadError(w, err)
		return
	}
	defer file.Close()
	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": record.Filename})
	if disposition == "" {
		disposition = "attachment"
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(90 * time.Second))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", disposition)
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Content-Length", strconv.FormatInt(record.Size, 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.CopyN(w, file, record.Size)
}

func writeUploadError(w http.ResponseWriter, err error) {
	var large *http.MaxBytesError
	switch {
	case errors.Is(err, uploads.ErrTooLarge), errors.As(err, &large):
		writeError(w, 413, "upload_too_large", "Ukuran file melebihi batas upload.")
	case errors.Is(err, uploads.ErrForbidden):
		writeError(w, 403, "access_denied", "Upload memerlukan akses administrator atau operator.")
	case errors.Is(err, uploads.ErrNotFound):
		writeError(w, 404, "not_found", "Upload tidak tersedia.")
	case errors.Is(err, uploads.ErrQuota):
		writeError(w, 429, "upload_quota", "Kuota penyimpanan atau antrean upload tercapai.")
	case errors.Is(err, uploads.ErrPreview):
		writeError(w, 409, "preview_unavailable", "Pratinjau teks tersedia setelah file teks diperiksa.")
	case errors.Is(err, uploads.ErrInvalid):
		writeError(w, 400, "invalid_upload", "Kirim tepat satu file dengan nama yang valid.")
	default:
		writeError(w, 503, "upload_unavailable", "Layanan atau penyimpanan upload sementara tidak tersedia.")
	}
}
