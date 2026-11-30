package maintenance

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMaintenanceDrainAndFreeze(t *testing.T) {
	gate := &Gate{Path: filepath.Join(t.TempDir(), "maintenance")}
	writeMode := func(mode string) {
		t.Helper()
		if err := os.WriteFile(gate.Path, []byte(mode), 0644); err != nil {
			t.Fatal(err)
		}
	}
	entered, finish := make(chan struct{}), make(chan struct{})
	go func() { _, _ = gate.Work(func() (bool, error) { close(entered); <-finish; return true, nil }) }()
	<-entered
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	dashboard := gate.Wrap(next, false)
	agent := gate.Wrap(next, true)
	request := func(handler http.Handler, method, path string) *httptest.ResponseRecorder {
		r := httptest.NewRecorder()
		handler.ServeHTTP(r, httptest.NewRequest(method, path, nil))
		return r
	}
	writeMode(Drain)
	barrier := make(chan *httptest.ResponseRecorder, 1)
	go func() { barrier <- request(dashboard, http.MethodGet, "/health/maintenance") }()
	select {
	case <-barrier:
		close(finish)
		t.Fatal("barrier did not wait for an in-flight upload job")
	case <-time.After(20 * time.Millisecond):
	}
	close(finish)
	var state map[string]string
	if json.Unmarshal((<-barrier).Body.Bytes(), &state) != nil || state["mode"] != Drain {
		t.Fatal("drain barrier returned wrong mode")
	}
	if request(agent, "POST", "/agent/v1/jobs/claim").Code != 503 || request(agent, "POST", "/agent/v1/jobs/id/progress").Code != 204 || request(dashboard, "POST", "/api/v1/scans").Code != 503 {
		t.Fatal("drain did not preserve in-flight progress while stopping new work")
	}
	writeMode(Frozen)
	if request(agent, "GET", "/agent/v1/targets/id").Code != 503 || request(dashboard, "GET", "/health/ready").Code != 204 {
		t.Fatal("candidate freeze did not restrict work to readiness probes")
	}
}
