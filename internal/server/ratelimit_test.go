package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

var rateLimitField = regexp.MustCompile(`^"([a-z]+)";a=([0-9]+);w=([0-9]+)$`)

// expectRateLimit makes sure that the response has the fields of the policy, with
// the available quota a. It returns the effective window w.
func expectRateLimit(t *testing.T, resp *http.Response, policy string, quota, window, a int) int {
	t.Helper()
	if got, want := resp.Header.Get("RateLimit-Policy"), fmt.Sprintf(`"%s";q=%d;w=%d`, policy, quota, window); got != want {
		t.Fatalf("%s %s: RateLimit-Policy %q, want %q", resp.Request.Method, resp.Request.URL.Path, got, want)
	}
	m := rateLimitField.FindStringSubmatch(resp.Header.Get("RateLimit"))
	if m == nil || m[1] != policy || m[2] != strconv.Itoa(a) {
		t.Fatalf("%s %s: RateLimit %q, want policy %s with a=%d", resp.Request.Method, resp.Request.URL.Path, resp.Header.Get("RateLimit"), policy, a)
	}
	w, _ := strconv.Atoi(m[3])
	if w < 1 || w > window {
		t.Fatalf("RateLimit %q: the effective window is not from 1 to %d", resp.Header.Get("RateLimit"), window)
	}
	return w
}

func expectNoRateLimit(t *testing.T, resp *http.Response) {
	t.Helper()
	if resp.Header.Get("RateLimit") != "" || resp.Header.Get("RateLimit-Policy") != "" {
		t.Fatalf("%s %s: RateLimit %q RateLimit-Policy %q, want none", resp.Request.Method, resp.Request.URL.Path,
			resp.Header.Get("RateLimit"), resp.Header.Get("RateLimit-Policy"))
	}
}

// expectRateLimited makes sure that the response is the 429 of the rate limit.
func expectRateLimited(t *testing.T, resp *http.Response, body []byte, policy string, quota, window int) {
	t.Helper()
	var p struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(body, &p)
	if resp.StatusCode != http.StatusTooManyRequests || p.Code != "rate_limited" {
		t.Fatalf("over the quota: status %d body %s", resp.StatusCode, body)
	}
	w := expectRateLimit(t, resp, policy, quota, window, 0)
	if got := resp.Header.Get("Retry-After"); got != strconv.Itoa(w) {
		t.Fatalf("Retry-After %q, want the effective window %d", got, w)
	}
}

// rateLimitConfig is the configuration of a rate limit test. The test server is a
// trusted proxy on the loopback address, thus X-Forwarded-For sets the client.
func rateLimitConfig(rl config.RateLimits) config.Config {
	return config.Config{Role: config.RoleAll, SeedDev: true, RateLimits: rl, TrustedProxies: "127.0.0.1/32"}
}

func (e *e2e) startFlow(hdr map[string]string) (*http.Response, []byte) {
	e.t.Helper()
	if hdr == nil {
		hdr = map[string]string{}
	}
	hdr["Content-Type"] = "application/json"
	return e.do("POST", e.pub.URL+"/v1/flows", strings.NewReader(`{"type":"sign_in","client_id":"`+tenant.DevClientID+`"}`), hdr)
}

// TestRateLimitFlowAPI sends requests to the Flow API up to the quota. The available
// quota goes down to 0, and the next request gets 429 with Retry-After.
func TestRateLimitFlowAPI(t *testing.T) {
	e := newE2EConfig(t, rateLimitConfig(config.RateLimits{Flow: 3, Window: 60}))
	for _, a := range []int{2, 1, 0} {
		resp, body := e.startFlow(nil)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("start: status %d: %s", resp.StatusCode, body)
		}
		expectRateLimit(t, resp, PolicyFlow, 3, 60, a)
	}
	resp, body := e.startFlow(nil)
	expectRateLimited(t, resp, body, PolicyFlow, 3, 60)
	// The limit applies to all routes of the Flow API.
	resp, body = e.do("GET", e.pub.URL+"/v1/session", nil, nil)
	expectRateLimited(t, resp, body, PolicyFlow, 3, 60)

	// A different client address has its own quota.
	resp, body = e.startFlow(map[string]string{"X-Forwarded-For": "203.0.113.9"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("other client: status %d: %s", resp.StatusCode, body)
	}
	expectRateLimit(t, resp, PolicyFlow, 3, 60, 2)

	// The health endpoints and the OAuth endpoints have no Flow API limit.
	resp, _ = e.do("GET", e.pub.URL+"/health/live", nil, nil)
	expectNoRateLimit(t, resp)
	resp, _ = e.do("POST", e.pub.URL+"/oauth2/token", strings.NewReader("grant_type=x"), map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	expectNoRateLimit(t, resp)
}

// TestRateLimitForgedForwardedFor makes sure that the rate limit uses the client
// address of the risk engine: without a trusted proxy, X-Forwarded-For does not give
// a client a new quota.
func TestRateLimitForgedForwardedFor(t *testing.T) {
	e := newE2EConfig(t, config.Config{Role: config.RoleAll, SeedDev: true, RateLimits: config.RateLimits{Flow: 1, Window: 60}})
	resp, body := e.startFlow(nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("start: status %d: %s", resp.StatusCode, body)
	}
	resp, body = e.startFlow(map[string]string{"X-Forwarded-For": "203.0.113.9"})
	expectRateLimited(t, resp, body, PolicyFlow, 1, 60)
}

// TestRateLimitCORS makes sure that a UI on an allowed origin can read the fields.
func TestRateLimitCORS(t *testing.T) {
	e := newE2EConfig(t, rateLimitConfig(config.RateLimits{Flow: 10, Window: 60}))
	resp, _ := e.startFlow(map[string]string{"Origin": tenant.DevSampleOrigin})
	expectRateLimit(t, resp, PolicyFlow, 10, 60, 9)
	exposed := map[string]bool{}
	for _, v := range strings.Split(resp.Header.Get("Access-Control-Expose-Headers"), ",") {
		exposed[strings.ToLower(strings.TrimSpace(v))] = true
	}
	if !exposed["ratelimit"] || !exposed["ratelimit-policy"] || !exposed["retry-after"] {
		t.Fatalf("Access-Control-Expose-Headers %q", resp.Header.Get("Access-Control-Expose-Headers"))
	}
}

// TestRateLimitOAuth sends requests to the token endpoint up to the quota. The
// discovery document and the JWKS have no limit.
func TestRateLimitOAuth(t *testing.T) {
	e := newE2EConfig(t, rateLimitConfig(config.RateLimits{OAuth: 3, Window: 30}))
	form := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	token := func() (*http.Response, []byte) {
		return e.do("POST", e.pub.URL+"/oauth2/token", strings.NewReader(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}, "client_id": {tenant.DevClientID}}.Encode()), form)
	}
	resp, body := token()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("token: status %d: %s", resp.StatusCode, body)
	}
	expectRateLimit(t, resp, PolicyOAuth, 3, 30, 2)
	resp, _ = e.do("POST", e.pub.URL+"/oauth2/revoke", strings.NewReader("token=x&client_id="+tenant.DevClientID), form)
	expectRateLimit(t, resp, PolicyOAuth, 3, 30, 1)
	resp, _ = e.do("GET", e.pub.URL+"/oauth2/userinfo", nil, nil)
	expectRateLimit(t, resp, PolicyOAuth, 3, 30, 0)
	// The OAuth endpoints refuse with an OAuth error (RFC 6749 section 5.2).
	resp, body = token()
	var oe struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(body, &oe)
	if resp.StatusCode != http.StatusTooManyRequests || oe.Error != "rate_limited" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("over the quota: status %d Cache-Control %q body %s", resp.StatusCode, resp.Header.Get("Cache-Control"), body)
	}
	if w := expectRateLimit(t, resp, PolicyOAuth, 3, 30, 0); resp.Header.Get("Retry-After") != strconv.Itoa(w) {
		t.Fatalf("Retry-After %q, want the effective window %d", resp.Header.Get("Retry-After"), w)
	}

	for _, path := range []string{"/.well-known/openid-configuration", "/oauth2/jwks"} {
		resp, _ := e.do("GET", e.pub.URL+path, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d", path, resp.StatusCode)
		}
		expectNoRateLimit(t, resp)
	}
	// The Flow API has no limit in this configuration.
	resp, _ = e.startFlow(nil)
	expectNoRateLimit(t, resp)
}

// TestRateLimitOAuthBrowserEndpoints makes sure that the authorize endpoint (GET and
// POST) and the end session endpoint use the oauth quota: they can make flow rows
// without authentication. Their redirects do not have the fields, and their refusal
// is a problem.
func TestRateLimitOAuthBrowserEndpoints(t *testing.T) {
	e := newE2EConfig(t, rateLimitConfig(config.RateLimits{OAuth: 4, Window: 60}))
	_, challenge := pkce()
	params := url.Values{
		"client_id": {tenant.DevClientID}, "redirect_uri": {tenant.DevSampleRedirct}, "response_type": {"code"},
		"scope": {"openid"}, "state": {"st-1"}, "nonce": {"n-1"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}.Encode()
	form := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	authorize := e.pub.URL + "/oauth2/authorize?" + params
	resp, body := e.do("GET", authorize, nil, nil)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize: status %d: %s", resp.StatusCode, body)
	}
	expectNoRateLimit(t, resp)
	resp, body = e.do("POST", e.pub.URL+"/oauth2/authorize", strings.NewReader(params), form)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("authorize POST: status %d: %s", resp.StatusCode, body)
	}
	expectNoRateLimit(t, resp)
	resp, body = e.do("GET", e.pub.URL+"/oauth2/end_session", nil, nil)
	if resp.StatusCode == http.StatusTooManyRequests {
		t.Fatalf("end_session: status %d: %s", resp.StatusCode, body)
	}
	// The three requests used the quota: the fourth request has a=0.
	resp, _ = e.do("GET", e.pub.URL+"/oauth2/userinfo", nil, nil)
	expectRateLimit(t, resp, PolicyOAuth, 4, 60, 0)
	resp, body = e.do("GET", authorize, nil, nil)
	expectRateLimited(t, resp, body, PolicyOAuth, 4, 60)
	resp, body = e.do("POST", e.pub.URL+"/oauth2/authorize", strings.NewReader(params), form)
	expectRateLimited(t, resp, body, PolicyOAuth, 4, 60)
	resp, body = e.do("POST", e.pub.URL+"/oauth2/end_session", strings.NewReader(""), form)
	expectRateLimited(t, resp, body, PolicyOAuth, 4, 60)
}

// TestRateLimitAdmin sends requests to the Admin API up to the quota of the API key.
// A request without a valid API key does not use the quota.
func TestRateLimitAdmin(t *testing.T) {
	e := newE2EConfig(t, rateLimitConfig(config.RateLimits{Admin: 2, Window: 60}))
	for i := 0; i < 3; i++ {
		resp, _ := e.do("GET", e.adm.URL+"/admin/v1/tenants", nil, map[string]string{"Authorization": "Bearer oak_not_a_key"})
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unknown key: status %d", resp.StatusCode)
		}
		expectNoRateLimit(t, resp)
	}
	auth := map[string]string{"Authorization": "Bearer " + devKey}
	for _, a := range []int{1, 0} {
		resp, body := e.do("GET", e.adm.URL+"/admin/v1/tenants", nil, auth)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("list tenants: status %d: %s", resp.StatusCode, body)
		}
		expectRateLimit(t, resp, PolicyAdmin, 2, 60, a)
	}
	resp, body := e.do("GET", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID, nil, auth)
	expectRateLimited(t, resp, body, PolicyAdmin, 2, 60)

	for _, path := range []string{"/health/live", "/metrics"} {
		resp, _ := e.do("GET", e.adm.URL+path, nil, nil)
		expectNoRateLimit(t, resp)
	}
}

// TestRateLimitRiskBlock makes sure that a block of the risk engine keeps 429
// rate_limited with Retry-After. The RateLimit fields give only the rate limit of
// the Flow API, never a threshold of the risk engine (record 0023).
func TestRateLimitRiskBlock(t *testing.T) {
	e := newE2EConfig(t, rateLimitConfig(config.RateLimits{Flow: 1000, Window: 60}))
	ctx := context.Background()
	pol, err := e.s.Q().GetRiskPolicy(ctx, e.tn.ID)
	if err != nil {
		t.Fatal(err)
	}
	pol.Policy.IPVelocity = store.VelocityRule{WindowSeconds: 300, DelayThreshold: 0, BlockThreshold: 2}
	if err := e.s.Q().PutRiskPolicy(ctx, pol, pol.Version); err != nil {
		t.Fatal(err)
	}
	resp, body := e.startFlow(nil)
	var f flowResp
	if err := json.Unmarshal(body, &f); err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("start: status %d: %s", resp.StatusCode, body)
	}
	expectRateLimit(t, resp, PolicyFlow, 1000, 60, 999)
	submit := func(identifier string) (*http.Response, []byte) {
		b, _ := json.Marshal(map[string]any{"step": "identifier", "values": map[string]any{"identifier": identifier, "method": "email_code"}})
		return e.do("POST", e.pub.URL+"/v1/flows/"+f.ID+"/submit", strings.NewReader(string(b)),
			map[string]string{"Content-Type": "application/json", "X-OathID-CSRF": f.CSRFToken})
	}
	resp, body = submit("bad")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("submit 1: status %d: %s", resp.StatusCode, body)
	}
	expectRateLimit(t, resp, PolicyFlow, 1000, 60, 998)
	resp, body = submit("ada@example.com")
	var p struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(body, &p)
	if resp.StatusCode != http.StatusTooManyRequests || p.Code != "rate_limited" || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("risk block: status %d Retry-After %q body %s", resp.StatusCode, resp.Header.Get("Retry-After"), body)
	}
	// The block has the fields of the rate limit: one policy, the quota and the
	// window of the configuration, and the quota after three requests.
	expectRateLimit(t, resp, PolicyFlow, 1000, 60, 997)
	for _, name := range []string{"RateLimit", "RateLimit-Policy"} {
		if v := resp.Header.Values(name); len(v) != 1 || strings.Contains(v[0], ",") {
			t.Fatalf("%s %q: the block adds a policy", name, v)
		}
	}
	if strings.Contains(string(body), "ip_velocity") {
		t.Fatal("the problem shows the cause code")
	}
}
