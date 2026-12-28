package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/herayafpm/heemalscan/internal/contract"
)

func TestRoutingAndReadiness(t *testing.T) {
	handler := NewHandler(fstest.MapFS{
		"index.html":        {Data: []byte("<!doctype html><title>HeemalScan</title>")},
		"assets/app-123.js": {Data: []byte("console.log('app')")},
	})
	for _, tc := range []struct {
		method  string
		path    string
		status  int
		content string
	}{
		{"GET", "/", 200, "text/html"},
		{"GET", "/setup", 200, "text/html"},
		{"GET", "/masuk", 200, "text/html"},
		{"GET", "/siapkan", 200, "text/html"},
		{"GET", "/pengaturan", 200, "text/html"},
		{"GET", "/pembaruan", 200, "text/html"},
		{"GET", "/notifikasi", 200, "text/html"},
		{"GET", "/assets/app-123.js", 200, "javascript"},
		{"GET", "/assets/missing.js", 404, "text/plain"},
		{"GET", "/assets/", 404, "text/plain"},
		{"GET", "/.env", 404, "text/plain"},
		{"GET", "/api/v1/not-here", 404, "application/json"},
		{"POST", "/setup", 405, "application/json"},
		{"GET", "/health/live", 200, "application/json"},
		{"GET", "/health/ready", 503, "application/json"},
	} {
		t.Run(tc.method+tc.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(tc.method, tc.path, nil))
			if response.Code != tc.status || !strings.Contains(response.Header().Get("Content-Type"), tc.content) {
				t.Fatalf("got %d %s: %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
			}
			if response.Header().Get("X-Content-Type-Options") != "nosniff" || response.Header().Get("Content-Security-Policy") == "" {
				t.Fatal("missing security headers")
			}
		})
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/system/status", nil))
	var status contract.SystemStatus
	if err := json.Unmarshal(response.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status.Protection != "not_active" || status.Stage != "foundation" {
		t.Fatal("foundation must not claim active protection")
	}
}

func TestDashboardTimezoneInjection(t *testing.T) {
	handler := NewHandler(fstest.MapFS{
		"index.html": {Data: []byte(`<meta name="heemalscan-timezone" content="__HEEMALSCAN_TIMEZONE__">`)},
	})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/masuk", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `content="Asia/Jakarta"`) ||
		strings.Contains(response.Body.String(), timezonePlaceholder) {
		t.Fatalf("dashboard timezone fallback missing: %d %s", response.Code, response.Body.String())
	}
	if got := string(injectTimezone([]byte(timezonePlaceholder), `Etc/"Test`)); strings.Contains(got, `"`) {
		t.Fatalf("timezone was not escaped: %s", got)
	}
}

func TestAPIErrorContract(t *testing.T) {
	handler := NewHandler(fstest.MapFS{})
	for _, tc := range []struct {
		path   string
		status int
		code   string
		allow  string
	}{
		{"/api/v1/system/status", 405, "method_not_allowed", "GET, HEAD"},
		{"/api/v1/scans", 404, "not_found", ""},
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, tc.path, nil))
		var body contract.Error
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if response.Code != tc.status || body.Code != tc.code || body.Message == "" ||
			len(body.CorrelationID) != 36 || body.CorrelationID != response.Header().Get("X-Correlation-ID") ||
			body.Retryable || response.Header().Get("Allow") != tc.allow {
			t.Fatalf("unexpected response for %s: %d %s", tc.path, response.Code, response.Body.String())
		}
	}
}

func TestListenRejectsPublicAndAmbiguousHosts(t *testing.T) {
	for _, address := range []string{"0.0.0.0:8080", ":8080", "[::]:8080", "192.168.1.10:8080", "localhost:8080", "bad-address"} {
		if ValidateListen(address) == nil {
			t.Errorf("unsafe address accepted: %s", address)
		}
	}
	for _, address := range []string{"127.0.0.1:8080", "[::1]:8080", "127.0.0.1:0"} {
		if err := ValidateListen(address); err != nil {
			t.Errorf("loopback rejected: %v", err)
		}
	}
}
