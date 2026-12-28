package issuer

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/herayafpm/heemalscan/internal/licensing"
)

func Handler(registry *Registry) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.TLS == nil {
			w.WriteHeader(403)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			w.WriteHeader(405)
			return
		}
		if r.URL.RawQuery != "" {
			w.WriteHeader(400)
			return
		}
		kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || kind != "application/json" {
			w.WriteHeader(415)
			return
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		decoder.DisallowUnknownFields()
		read := func(body any) bool { return decoder.Decode(body) == nil && errors.Is(decoder.Decode(new(any)), io.EOF) }
		now := time.Now().UTC()
		switch r.URL.Path {
		case licensing.ChallengePath:
			if !read(new(struct{})) {
				w.WriteHeader(400)
				return
			}
			token, err := registry.Challenge(r.Context(), now)
			if errors.Is(err, ErrConflict) {
				w.WriteHeader(429)
				return
			}
			if err != nil {
				w.WriteHeader(503)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(licensing.Challenge{Value: token})
		case licensing.ActivatePath, licensing.StatusPath:
			var input licensing.ExchangeRequest
			if !read(&input) {
				w.WriteHeader(400)
				return
			}
			result, err := registry.Exchange(r.Context(), r.URL.Path, input, now)
			switch {
			case errors.Is(err, licensing.ErrCode):
				w.WriteHeader(409)
			case errors.Is(err, licensing.ErrInvalid), errors.Is(err, licensing.ErrSignature):
				w.WriteHeader(400)
			case err != nil:
				w.WriteHeader(503)
			default:
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(result)
			}
		default:
			w.WriteHeader(404)
		}
	})
}
