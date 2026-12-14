package httpx

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	trusted, err := ParseTrustedProxies(" 172.18.0.0/16, 2001:db8:ff::/48 ,10.0.0.7")
	if err != nil || len(trusted) != 3 || trusted[2].String() != "10.0.0.7/32" {
		t.Fatalf("trusted %v %v", trusted, err)
	}
	// The UI proxies of the sdk-node test stack and of deploy/compose.yaml.
	uiProxies, err := ParseTrustedProxies("172.30.57.10/32,172.30.57.11/32")
	if err != nil {
		t.Fatal(err)
	}
	devProxies, err := ParseTrustedProxies("172.30.58.10/32,172.30.58.11/32")
	if err != nil {
		t.Fatal(err)
	}
	ip := func(trusted []netip.Prefix, peer, xff string) string {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = peer
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		var got string
		ClientAddress(trusted, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = ClientIP(r) })).ServeHTTP(httptest.NewRecorder(), r)
		return got
	}
	for _, c := range []struct {
		name      string
		trusted   []netip.Prefix
		peer, xff string
		want      string
	}{
		{"trusted peer", trusted, "172.18.0.5:5555", "203.0.113.9, 172.18.0.5", "203.0.113.9"},
		// A client adds a false address on the left: the proxy appends the real one.
		{"forged address on the left", trusted, "172.18.0.5:5555", "198.51.100.200, 203.0.113.9", "203.0.113.9"},
		{"only trusted hops", trusted, "172.18.0.5:5555", "172.18.0.1", "172.18.0.1"},
		{"trusted IPv6 peer", trusted, "[2001:db8:ff::2]:5555", "2001:db8:1:2::9", "2001:db8:1:2::9"},
		{"trusted host", trusted, "10.0.0.7:5555", "203.0.113.9", "203.0.113.9"},
		// A peer that is not in the list cannot set the client address, also on a
		// private or loopback address.
		{"public peer", trusted, "198.51.100.7:5555", "203.0.113.9", "198.51.100.7"},
		{"private peer not in the list", trusted, "10.0.0.8:5555", "203.0.113.9", "10.0.0.8"},
		{"empty list", nil, "127.0.0.1:5555", "203.0.113.9", "127.0.0.1"},
		{"no X-Forwarded-For", trusted, "172.18.0.5:5555", "", "172.18.0.5"},
		// The topology of the compose stacks: each UI proxy has a set address and
		// replaces X-Forwarded-For with its peer. A private address that is not a
		// trusted proxy is the client.
		{"UI proxy", uiProxies, "172.30.57.10:5555", "172.30.57.1", "172.30.57.1"},
		{"UI proxy, forged address", uiProxies, "172.30.57.10:5555", "203.0.113.9, 172.30.57.1", "172.30.57.1"},
		{"UI proxy, only trusted hops", uiProxies, "172.30.57.10:5555", "172.30.57.11", "172.30.57.11"},
		{"oathid compose stack", devProxies, "172.30.58.10:5555", "203.0.113.9, 172.30.58.1", "172.30.58.1"},
		// An entry with a port is an address. An entry that is not an address stops
		// the search: the entries on its left can come from the client.
		{"entry with a port", trusted, "172.18.0.5:5555", "198.51.100.200, 203.0.113.9:51234", "203.0.113.9"},
		{"IPv6 entry with a port", trusted, "172.18.0.5:5555", "198.51.100.200, [2001:db8:1::9]:443", "2001:db8:1::9"},
		{"entry that is not an address", trusted, "172.18.0.5:5555", "198.51.100.200, unknown", "172.18.0.5"},
		{"entry that is not an address after a trusted hop", trusted, "172.18.0.5:5555", "198.51.100.200, junk, 172.18.0.9", "172.18.0.9"},
	} {
		if got := ip(c.trusted, c.peer, c.xff); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	// Without the middleware, ClientIP ignores X-Forwarded-For.
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "127.0.0.1:5555"
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	if got := ClientIP(r); got != "127.0.0.1" {
		t.Fatalf("without the middleware: %s", got)
	}
	for _, bad := range []string{"not-an-address", "10.0.0.0/33", "::ffff:10.0.0.0/8"} {
		if _, err := ParseTrustedProxies(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
	if p, err := ParseTrustedProxies(""); err != nil || len(p) != 0 {
		t.Fatalf("empty value: %v %v", p, err)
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
