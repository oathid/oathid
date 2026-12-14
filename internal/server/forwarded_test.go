package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/storetest"
)

// forwardedIgnored reads oathid_forwarded_header_ignored_total for the listener.
func forwardedIgnored(t *testing.T, listener string) float64 {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "oathid_forwarded_header_ignored_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "listener" && l.GetValue() == listener {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	t.Fatal("no oathid_forwarded_header_ignored_total series")
	return 0
}

// TestForwardedIgnoredWarning makes sure that X-Forwarded-For from a private peer
// that is not a trusted proxy gives the metric and the warning of the readiness
// endpoint. The process starts and stays ready.
func TestForwardedIgnoredWarning(t *testing.T) {
	s := storetest.New(t)
	km := keys.NewManager(s, storetest.MasterKey(t))
	if _, err := New(config.Config{Role: config.RoleAll, TrustedProxies: "10.0.0.0/33"}, s, km); err == nil {
		t.Fatal("an invalid OATHID_TRUSTED_PROXIES did not stop the start")
	}
	app, err := New(config.Config{Role: config.RoleAll}, s, km)
	if err != nil {
		t.Fatal(err)
	}
	h := app.PublicHandler()
	ready := func() (int, []string) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/health/ready", nil))
		var body struct {
			Warnings []string `json:"warnings"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return w.Code, body.Warnings
	}
	if code, warnings := ready(); code != http.StatusOK || warnings != nil {
		t.Fatalf("before: %d %v", code, warnings)
	}
	before := forwardedIgnored(t, "public")
	// A public peer with the header: no warning.
	r := httptest.NewRequest(http.MethodGet, "/health/live", nil)
	r.RemoteAddr = "198.51.100.7:5555"
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if code, warnings := ready(); code != http.StatusOK || warnings != nil || forwardedIgnored(t, "public") != before {
		t.Fatalf("public peer: %d %v", code, warnings)
	}
	// A private peer with the header, and an empty OATHID_TRUSTED_PROXIES.
	r = httptest.NewRequest(http.MethodGet, "/health/live", nil)
	r.RemoteAddr = "10.0.0.5:5555"
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if got := forwardedIgnored(t, "public"); got != before+1 {
		t.Fatalf("metric %v, want %v", got, before+1)
	}
	if code, warnings := ready(); code != http.StatusOK || !slices.Equal(warnings, []string{WarningForwardedIgnored}) {
		t.Fatalf("after: %d %v", code, warnings)
	}
}
