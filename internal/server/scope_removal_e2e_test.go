package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/oathid/oathid/internal/id"
)

// TestScopeRemovalLimitsRefreshTokensEndToEnd: a PATCH that removes a scope from a
// client removes it from the stored refresh tokens of the client. The client does
// not use a refresh token while the scope is removed. Then the refresh token gives
// tokens without the scope, also after the client gets the scope again. A removal of
// offline_access revokes the refresh tokens: they stay refused after the client
// gets offline_access again.
func TestScopeRemovalLimitsRefreshTokensEndToEnd(t *testing.T) {
	e := newE2E(t)
	e.signIn("scopes@example.com") // The session of the browser.
	const redirect = "https://app.example.com/cb"
	var c struct {
		ID string `json:"id"`
	}
	clients := e.adm.URL + "/admin/v1/tenants/" + e.tn.ID + "/clients"
	if st := e.jsonDo("POST", clients, map[string]any{
		"name": "App", "first_party": true, "token_endpoint_auth_method": "none",
		"redirect_uris": []string{redirect}, "scopes": []string{"openid", "email", "offline_access"},
	}, map[string]string{"Authorization": "Bearer " + devKey}, &c); st != http.StatusCreated {
		t.Fatalf("create the client: %d %+v", st, c)
	}
	version := 1
	setScopes := func(scopes ...string) {
		t.Helper()
		hdr := map[string]string{"Authorization": "Bearer " + devKey, "If-Match": `"v` + strconv.Itoa(version) + `"`}
		var patched map[string]any
		if st := e.jsonDo("PATCH", clients+"/"+c.ID, map[string]any{"scopes": scopes}, hdr, &patched); st != http.StatusOK {
			t.Fatalf("PATCH the scopes %v: %d %v", scopes, st, patched)
		}
		version++
	}
	token := func(form url.Values) (int, map[string]any) {
		t.Helper()
		form.Set("client_id", c.ID)
		resp, body := e.do("POST", e.pub.URL+"/oauth2/token", strings.NewReader(form.Encode()),
			map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		return resp.StatusCode, m
	}
	verifier, challenge := pkce()
	q := url.Values{
		"client_id": {c.ID}, "redirect_uri": {redirect}, "response_type": {"code"}, "scope": {"openid email offline_access"},
		"state": {"st"}, "nonce": {"n"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	resp, body := e.do("GET", e.pub.URL+"/oauth2/authorize?"+q.Encode(), nil, nil)
	loc, err := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || err != nil || loc.Query().Get("code") == "" {
		t.Fatalf("authorize: %d %s %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	st, tok := token(url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")},
		"redirect_uri": {redirect}, "code_verifier": {verifier}})
	rt, _ := tok["refresh_token"].(string)
	idt, _ := tok["id_token"].(string)
	if st != http.StatusOK || rt == "" || idt == "" || unverifiedClaims(t, idt)["email"] == nil {
		t.Fatalf("code exchange: %d %v", st, tok)
	}

	// The removal of email, and then a new grant of email. The refresh token was not
	// used in that time.
	setScopes("openid", "offline_access")
	stored, err := e.s.Q().GetRefreshTokenByHash(context.Background(), e.tn.ID, id.Hash(rt))
	if err != nil || !slices.Equal(stored.Scopes, []string{"openid", "offline_access"}) {
		t.Fatalf("stored scopes after the removal: %+v %v", stored, err)
	}
	setScopes("openid", "email", "offline_access")
	st, tok = token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}})
	idt, _ = tok["id_token"].(string)
	if st != http.StatusOK || tok["scope"] != "openid offline_access" || idt == "" || unverifiedClaims(t, idt)["email"] != nil {
		t.Fatalf("refresh after a new grant of email: %d %v", st, tok)
	}
	rt, _ = tok["refresh_token"].(string)
	// A first-party client has no consent step: a new authorization request with
	// email immediately gives a code.
	resp, body = e.do("GET", e.pub.URL+"/oauth2/authorize?"+q.Encode(), nil, nil)
	if loc, err := url.Parse(resp.Header.Get("Location")); resp.StatusCode != http.StatusFound || err != nil ||
		!strings.HasPrefix(loc.String(), redirect+"?") || loc.Query().Get("code") == "" {
		t.Fatalf("authorize of the first-party client after a new grant of email: %d %s %s", resp.StatusCode,
			resp.Header.Get("Location"), body)
	}

	// The removal of offline_access revokes the refresh token.
	setScopes("openid", "email")
	setScopes("openid", "email", "offline_access")
	if st, body := token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}); st != http.StatusBadRequest ||
		body["error"] != "invalid_grant" {
		t.Fatalf("refresh after the removal of offline_access: %d %v", st, body)
	}
}

// TestScopeRemovalNeedsConsentAgainEndToEnd: a PATCH that removes a scope from a
// client without the first-party flag also removes it from the consents for the
// client. After the client gets the scope again, the next authorization request
// with that scope shows the consent step. A request without that scope gets no
// consent step: the consent keeps its other scopes.
func TestScopeRemovalNeedsConsentAgainEndToEnd(t *testing.T) {
	e := newE2E(t)
	e.addPartner()
	run, loc := e.partnerAuthorize("openid email offline_access", "st-a")
	if run.flowID == "" {
		t.Fatalf("authorize without a session: location %s", loc)
	}
	f := run.signIn("ada@example.com")
	expectConsentStep(t, f, []string{"openid", "email", "offline_access"})
	st, f := run.submit("consent", map[string]any{"action": "accept"})
	if st != http.StatusOK {
		t.Fatalf("accept: %d %v", st, f)
	}
	run.tokens(run.code(f))
	// The same scopes with the session: no consent step.
	if run, loc = e.partnerAuthorize("openid email", "st-b"); run.flowID != "" {
		t.Fatalf("consent step with a consent for the scopes: location %s", loc)
	}

	version := 1
	setScopes := func(scopes ...string) {
		t.Helper()
		hdr := map[string]string{"Authorization": "Bearer " + devKey, "If-Match": `"v` + strconv.Itoa(version) + `"`}
		var patched map[string]any
		if st := e.jsonDo("PATCH", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID+"/clients/"+partnerClient,
			map[string]any{"scopes": scopes}, hdr, &patched); st != http.StatusOK {
			t.Fatalf("PATCH the scopes %v: %d %v", scopes, st, patched)
		}
		version++
	}
	setScopes("openid", "profile", "offline_access")
	setScopes("openid", "email", "profile", "offline_access")

	run, loc = e.partnerAuthorize("openid email", "st-c")
	if run.flowID == "" {
		t.Fatalf("no consent step after a new grant of email: location %s", loc)
	}
	expectConsentStep(t, run.get(), []string{"openid", "email"})
	st, f = run.submit("consent", map[string]any{"action": "accept"})
	if st != http.StatusOK {
		t.Fatalf("accept after a new grant of email: %d %v", st, f)
	}
	if tok := run.tokens(run.code(f)); tok["scope"] != "openid email" {
		t.Fatalf("tokens after the new consent: %v", tok)
	}
	// The consent kept openid: a request for openid has no consent step.
	if run, loc = e.partnerAuthorize("openid", "st-d"); run.flowID != "" {
		t.Fatalf("consent step for a scope that the consent kept: location %s", loc)
	}
}

// TestScopeRemovalDuringConsentStepEndToEnd: an administrator removes a scope from a
// client without the first-party flag while the consent step is open. The accept
// then stores only the scopes that the client has. After the client gets the scope
// again, the next authorization request with that scope shows the consent step. If
// the client has none of the requested scopes at the accept, no consent is stored,
// and the client gets invalid_scope.
func TestScopeRemovalDuringConsentStepEndToEnd(t *testing.T) {
	e := newE2E(t)
	e.addPartner()
	version := 1
	setScopes := func(scopes ...string) {
		t.Helper()
		hdr := map[string]string{"Authorization": "Bearer " + devKey, "If-Match": `"v` + strconv.Itoa(version) + `"`}
		var patched map[string]any
		if st := e.jsonDo("PATCH", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID+"/clients/"+partnerClient,
			map[string]any{"scopes": scopes}, hdr, &patched); st != http.StatusOK {
			t.Fatalf("PATCH the scopes %v: %d %v", scopes, st, patched)
		}
		version++
	}
	// consentScopes returns the scopes of the consent for the partner client, or nil
	// without a consent. The tenant of the test has one person.
	consentScopes := func() []string {
		t.Helper()
		var scopes []string
		err := e.s.Pool().QueryRow(context.Background(), `SELECT scopes FROM consents WHERE tenant_id = $1 AND client_id = $2`,
			e.tn.ID, partnerClient).Scan(&scopes)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		return scopes
	}

	// All requested scopes are removed while the consent step is open.
	run, loc := e.partnerAuthorize("email", "st-a")
	if run.flowID == "" {
		t.Fatalf("authorize without a session: location %s", loc)
	}
	expectConsentStep(t, run.signIn("ada@example.com"), []string{"email"})
	setScopes("openid", "profile", "offline_access")
	st, f := run.submit("consent", map[string]any{"action": "accept"})
	if st != http.StatusOK {
		t.Fatalf("accept without a remaining scope: %d %v", st, f)
	}
	if got := consentScopes(); got != nil {
		t.Fatalf("consent after an accept without a remaining scope: %v", got)
	}
	resp, body := e.do("GET", e.local(run.redirectOf(f)), nil, nil)
	cb, err := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || err != nil || !strings.HasPrefix(cb.String(), partnerRedirect+"?") ||
		cb.Query().Get("error") != "invalid_scope" || cb.Query().Get("code") != "" {
		t.Fatalf("authorize after an accept without a remaining scope: %d %s %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}

	// One requested scope is removed while the consent step is open.
	setScopes("openid", "email", "profile", "offline_access")
	run, loc = e.partnerAuthorize("openid email", "st-b")
	if run.flowID == "" {
		t.Fatalf("authorize: location %s", loc)
	}
	expectConsentStep(t, run.get(), []string{"openid", "email"})
	setScopes("openid", "profile", "offline_access")
	st, f = run.submit("consent", map[string]any{"action": "accept"})
	if st != http.StatusOK {
		t.Fatalf("accept after the removal of email: %d %v", st, f)
	}
	if got := consentScopes(); !slices.Equal(got, []string{"openid"}) {
		t.Fatalf("consent after the removal of email: %v", got)
	}
	if tok := run.tokens(run.code(f)); tok["scope"] != "openid" {
		t.Fatalf("tokens after the removal of email: %v", tok)
	}
	setScopes("openid", "email", "profile", "offline_access")
	if run, loc = e.partnerAuthorize("openid email", "st-c"); run.flowID == "" {
		t.Fatalf("no consent step after a new grant of email: location %s", loc)
	}
	expectConsentStep(t, run.get(), []string{"openid", "email"})
}
