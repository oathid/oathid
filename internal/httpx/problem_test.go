package httpx

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestEachCodeHasADocPage makes sure that each error code has the page
// docs/errors/<code>.md with the correct status and title. CI stops a release if a
// code has no page.
func TestEachCodeHasADocPage(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range AllCodes {
		if seen[c.Name] {
			t.Errorf("duplicate code %s", c.Name)
		}
		seen[c.Name] = true
		path := filepath.Join("..", "..", "docs", "errors", c.Name+".md")
		b, err := os.ReadFile(path)
		if err != nil {
			t.Errorf("code %s has no doc page: %v", c.Name, err)
			continue
		}
		page := string(b)
		if !strings.HasPrefix(page, "# "+c.Name+"\n") {
			t.Errorf("%s: the page must start with the heading %q", path, "# "+c.Name)
		}
		if !strings.Contains(page, "| HTTP status | "+strconv.Itoa(c.Status)+" |") {
			t.Errorf("%s: the page does not give the status %d", path, c.Status)
		}
		if !strings.Contains(page, "| Title | "+c.Title+" |") {
			t.Errorf("%s: the page does not give the title %q", path, c.Title)
		}
	}
	entries, err := os.ReadDir(filepath.Join("..", "..", "docs", "errors"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := strings.TrimSuffix(e.Name(), ".md")
		if name != "README" && !seen[name] {
			t.Errorf("docs/errors/%s has no code in AllCodes", e.Name())
		}
	}
}

func TestWriteProblem(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	r = r.WithContext(WithTraceID(r.Context(), "4bf92f3577b34da6a3ce929d0e0e4736"))
	w := httptest.NewRecorder()
	WriteProblem(w, r, &Error{Code: ErrRateLimited, RetryAfter: 60})
	if w.Code != 429 || w.Header().Get("Retry-After") != "60" || w.Header().Get("Content-Type") != "application/problem+json" {
		t.Fatalf("status %d headers %v", w.Code, w.Header())
	}
	var p Problem
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if p.Code != "rate_limited" || p.Type != ProblemBase+"rate_limited" || p.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("problem %+v", p)
	}
	w = httptest.NewRecorder()
	WriteProblem(w, r, errors.New("secret detail"))
	if w.Code != 500 || strings.Contains(w.Body.String(), "secret detail") {
		t.Fatalf("an internal error must not show its detail: %s", w.Body.String())
	}
}

func TestTraceparent(t *testing.T) {
	h := Trace(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(TraceID(r.Context())))
	}))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Body.String() != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("trace id %q", w.Body.String())
	}
	if !strings.HasPrefix(w.Header().Get("traceparent"), "00-4bf92f3577b34da6a3ce929d0e0e4736-") {
		t.Fatalf("traceparent %q", w.Header().Get("traceparent"))
	}
}

func TestClientIP(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "172.18.0.5:5555"
	r.Header.Set("X-Forwarded-For", "203.0.113.9, 172.18.0.5")
	if got := ClientIP(r); got != "203.0.113.9" {
		t.Fatalf("private peer: %s", got)
	}
	// A client adds a false address on the left: the proxy appends the real one.
	r.Header.Set("X-Forwarded-For", "198.51.100.200, 203.0.113.9")
	if got := ClientIP(r); got != "203.0.113.9" {
		t.Fatalf("spoofed X-Forwarded-For: %s", got)
	}
	r.Header.Set("X-Forwarded-For", "172.18.0.1")
	if got := ClientIP(r); got != "172.18.0.1" {
		t.Fatalf("only private hops: %s", got)
	}
	r.RemoteAddr = "198.51.100.7:5555"
	if got := ClientIP(r); got != "198.51.100.7" {
		t.Fatalf("public peer must not trust X-Forwarded-For: %s", got)
	}
}

// TestFieldErrorJSON makes sure that the members of contrast_too_low occur only
// when they are set. Other field errors keep the form of release 0.1.
func TestFieldErrorJSON(t *testing.T) {
	b, err := json.Marshal(FieldError{Pointer: "/name", Code: "required"})
	if err != nil || string(b) != `{"pointer":"/name","code":"required"}` {
		t.Fatalf("field error %s %v", b, err)
	}
	b, err = json.Marshal(FieldError{Pointer: "/tokens/color-muted", Code: "contrast_too_low", Detail: "d", Scheme: "light",
		Pair: []string{"color-muted", "color-surface"}, Ratio: 3.2, Required: 4.5})
	want := `{"pointer":"/tokens/color-muted","code":"contrast_too_low","detail":"d","scheme":"light",` +
		`"pair":["color-muted","color-surface"],"ratio":3.2,"required":4.5}`
	if err != nil || string(b) != want {
		t.Fatalf("contrast field error %s %v", b, err)
	}
}

func TestWriteProblemMaxAge(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	w := httptest.NewRecorder()
	WriteProblem(w, r, &Error{Code: ErrReauthenticationRequired, MaxAge: 900})
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if w.Code != 403 || m["code"] != "reauthentication_required" || m["max_age"] != float64(900) {
		t.Fatalf("status %d problem %v", w.Code, m)
	}
	w = httptest.NewRecorder()
	WriteProblem(w, r, &Error{Code: ErrForbidden})
	if strings.Contains(w.Body.String(), "max_age") {
		t.Fatalf("a problem without MaxAge has the member max_age: %s", w.Body.String())
	}
}
