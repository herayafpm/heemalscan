package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/contract"
)

const (
	Active = "active"
	Drain  = "drain"
	Frozen = "frozen"
)

func Mode(path string) string {
	if path == "" {
		return Active
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Active
	}
	if err == nil && strings.TrimSpace(string(data)) == Drain {
		return Drain
	}
	return Frozen
}

type Gate struct {
	Path string
	mu   sync.RWMutex
}

// Work holds a claim in the same barrier as mutating HTTP requests.
func (g *Gate) Work(work func() (bool, error)) (bool, error) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if Mode(g.Path) != Active {
		return false, nil
	}
	return work()
}

// WaitActive postpones background tasks on a candidate booted for health checks.
func (g *Gate) WaitActive(ctx context.Context) bool {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if Mode(g.Path) == Active {
			return true
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	return false
}

func (g *Gate) Wrap(next http.Handler, agent bool) http.Handler {
	if g.Path == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		read := r.Method == http.MethodGet || r.Method == http.MethodHead
		if !agent && r.URL.Path == "/health/maintenance" && read {
			g.mu.Lock()
			mode := Mode(g.Path)
			g.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_ = json.NewEncoder(w).Encode(map[string]string{"mode": mode})
			return
		}
		g.mu.RLock()
		defer g.mu.RUnlock()
		mode := Mode(g.Path)
		probe := !agent && read && (r.URL.Path == "/health/ready" || r.URL.Path == "/health/live" || r.URL.Path == "/api/v1/system/status")
		claim := r.URL.Path == "/agent/v1/jobs/claim" || r.URL.Path == "/agent/v1/quarantine/actions/claim" || r.URL.Path == "/api/v1/agent-enrollments"
		if (mode == Frozen && !probe) || (mode == Drain && !read && (!agent || claim)) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "15")
			w.Header().Set("Cache-Control", "no-store")
			id := agentlink.NewID()
			w.Header().Set("X-Correlation-ID", id)
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(contract.Error{Code: "maintenance", Message: "Pusat sedang dalam pemeliharaan.", CorrelationID: id, Retryable: true})
			return
		}
		next.ServeHTTP(w, r)
	})
}
