package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSuite is the part of the REST API of the suite that the driver uses.
type fakeSuite struct {
	mu      sync.Mutex
	plans   []string // The config bodies of the plans.
	started map[string]bool
	polls   map[string]int
}

func (f *fakeSuite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method == http.MethodPost && r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}
	writeJSON := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	switch p := r.URL.Path; {
	case r.Method == http.MethodGet && p == "/api/plan":
		writeJSON(http.StatusOK, map[string]any{"data": []any{}})
	case r.Method == http.MethodPost && p == "/api/plan":
		b, _ := io.ReadAll(r.Body)
		f.plans = append(f.plans, string(b))
		if r.URL.Query().Get("planName") != "test-plan" || r.URL.Query().Get("variant") != `{"server_metadata":"discovery"}` {
			http.Error(w, "bad plan", http.StatusBadRequest)
			return
		}
		writeJSON(http.StatusCreated, map[string]any{"id": "plan1", "modules": []any{
			map[string]any{"testModule": "mod-pass", "variant": map[string]string{"response_type": "code"}},
			map[string]any{"testModule": "mod-manual", "variant": map[string]string{"response_type": "code"}},
			map[string]any{"testModule": "mod-warn"},
		}})
	case r.Method == http.MethodPost && p == "/api/runner":
		q := r.URL.Query()
		if q.Get("plan") != "plan1" {
			http.Error(w, "bad plan", http.StatusBadRequest)
			return
		}
		writeJSON(http.StatusCreated, map[string]string{"id": "id-" + q.Get("test")})
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/api/runner/"):
		f.started[strings.TrimPrefix(p, "/api/runner/")] = true
		writeJSON(http.StatusOK, map[string]string{})
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/api/info/"):
		id := strings.TrimPrefix(p, "/api/info/")
		f.polls[id]++
		status, result := "FINISHED", "PASSED"
		switch {
		case id == "id-mod-manual" && !f.started[id]:
			status, result = "CONFIGURED", ""
		case f.polls[id] < 2:
			status, result = "RUNNING", ""
		case id == "id-mod-warn":
			result = "WARNING"
		}
		writeJSON(http.StatusOK, map[string]string{"testName": strings.TrimPrefix(id, "id-"), "status": status, "result": result})
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/api/log/"):
		var entries []logEntry
		if p == "/api/log/id-mod-warn" {
			entries = append(entries, logEntry{Src: "CheckW", Result: "WARNING", Msg: "a warning"})
		}
		writeJSON(http.StatusOK, entries)
	case r.Method == http.MethodGet && (p == "/api/plan/export/plan1" || p == "/api/plan/exporthtml/plan1"):
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write([]byte("PK zip of " + p))
	default:
		http.NotFound(w, r)
	}
}

func TestRun(t *testing.T) {
	fake := &fakeSuite{started: map[string]bool{}, polls: map[string]int{}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	s := &suite{base: srv.URL + "/", http: srv.Client()}
	if err := s.waitReady(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	exps, err := parseExpectations(strings.NewReader("mod-warn warning CheckW The cause of the warning.\n"))
	if err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	mods, errs := run(context.Background(), s, runParams{
		Plans:  []planSpec{{Name: "test-plan", Variant: map[string]string{"server_metadata": "discovery"}}},
		Config: []byte(`{"alias":"oathid"}`), Expectations: exps, OutDir: dir, ModuleTimeout: 10 * time.Second,
	}, &log)
	if len(errs) != 0 {
		t.Fatalf("run: %v\n%s", errs, log.String())
	}
	if len(mods) != 3 || mods[0].Result != "PASSED" || mods[1].Result != "PASSED" || mods[2].Result != "WARNING" {
		t.Fatalf("modules = %+v", mods)
	}
	if !fake.started["id-mod-manual"] || fake.started["id-mod-pass"] {
		t.Errorf("started = %v, want only the CONFIGURED module", fake.started)
	}
	if len(fake.plans) != 1 || fake.plans[0] != `{"alias":"oathid"}` {
		t.Errorf("plan bodies = %q", fake.plans)
	}
	for _, name := range []string{"plan1-json.zip", "plan1-html.zip"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("export %s: %v", name, err)
		}
	}
	if _, problems := evaluate(mods, exps); len(problems) != 0 {
		t.Errorf("problems = %q", problems)
	}

	// -only runs the matching modules only. A pattern without a match is an error.
	mods, errs = run(context.Background(), s, runParams{
		Plans:  []planSpec{{Name: "test-plan", Variant: map[string]string{"server_metadata": "discovery"}}},
		Config: []byte(`{}`), Only: "mod-p*", ModuleTimeout: 10 * time.Second,
	}, io.Discard)
	if len(errs) != 0 || len(mods) != 1 || mods[0].Test != "mod-pass" {
		t.Fatalf("run with -only: %+v %v", mods, errs)
	}
	if _, errs = run(context.Background(), s, runParams{
		Plans:  []planSpec{{Name: "test-plan", Variant: map[string]string{"server_metadata": "discovery"}}},
		Config: []byte(`{}`), Only: "mod-typo", ModuleTimeout: 10 * time.Second,
	}, io.Discard); len(errs) != 1 || !strings.Contains(errs[0].Error(), "no test module matches") {
		t.Fatalf("run with an -only without a match: %v", errs)
	}
}

func TestRunModuleError(t *testing.T) {
	// The API fails for one module: the module gets the status ERROR, and the
	// run continues with the next module and the export.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/plan":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"p1","modules":[{"testModule":"bad"},{"testModule":"good"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/runner":
			if r.URL.Query().Get("test") == "bad" {
				http.Error(w, "bad gateway", http.StatusBadGateway)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"m-good"}`))
		case r.URL.Path == "/api/info/m-good":
			_, _ = w.Write([]byte(`{"status":"FINISHED","result":"PASSED"}`))
		case r.URL.Path == "/api/log/m-good":
			_, _ = w.Write([]byte(`[]`))
		case strings.HasPrefix(r.URL.Path, "/api/plan/export"):
			_, _ = w.Write([]byte("zip"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	s := &suite{base: srv.URL + "/", http: srv.Client()}
	dir := t.TempDir()
	mods, errs := run(context.Background(), s, runParams{
		Plans: []planSpec{{Name: "p"}}, Config: []byte(`{}`), OutDir: dir, ModuleTimeout: 5 * time.Second,
	}, io.Discard)
	if len(errs) != 0 || len(mods) != 2 || mods[0].Status != "ERROR" || mods[1].Result != "PASSED" {
		t.Fatalf("modules = %+v, errors = %v", mods, errs)
	}
	if _, problems := evaluate(mods, nil); len(problems) == 0 || !strings.Contains(problems[0], "bad: the module did not finish (status ERROR)") {
		t.Fatalf("problems = %q", problems)
	}
	if _, err := os.Stat(filepath.Join(dir, "p1-json.zip")); err != nil {
		t.Fatalf("no export after a module error: %v", err)
	}
}

func TestRunModuleTimeout(t *testing.T) {
	var stopped bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/runner":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"m1"}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/runner/m1":
			stopped = true
			_, _ = w.Write([]byte(`{}`))
		case r.URL.Path == "/api/info/m1":
			_, _ = w.Write([]byte(`{"status":"WAITING","result":"UNKNOWN"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	s := &suite{base: srv.URL + "/", http: srv.Client()}
	_, m, err := s.runModule(context.Background(), "p", "t", nil, 10*time.Millisecond)
	if err != nil || m.Status != "TIMEOUT" || !stopped {
		t.Fatalf("runModule = %+v, %v, stopped %v", m, err, stopped)
	}
}

func TestRunModuleStartError(t *testing.T) {
	// The module finishes before the start request: the start gives 404. That is
	// not an error of the run.
	polls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/runner":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"m1"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/runner/m1":
			http.NotFound(w, r)
		case r.URL.Path == "/api/info/m1":
			polls++
			if polls == 1 {
				_, _ = w.Write([]byte(`{"status":"CONFIGURED"}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"FINISHED","result":"PASSED"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	s := &suite{base: srv.URL + "/", http: srv.Client()}
	_, m, err := s.runModule(context.Background(), "p", "t", nil, 10*time.Second)
	if err != nil || m.Status != "FINISHED" || m.Result != "PASSED" {
		t.Fatalf("runModule = %+v, %v", m, err)
	}
}
