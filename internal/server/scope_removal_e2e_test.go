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
// and the client gets invalid_scope. The event consent.granted records the stored
// scopes. A removal before the consent step: the step shows only the scopes that the
// client has, or the flow has no consent step.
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
	var audits struct {
		Data []struct {
			Details map[string]any `json:"details"`
		} `json:"data"`
	}
	if st := e.jsonDo("GET", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID+"/audit-events?action=consent.granted", nil,
		map[string]string{"Authorization": "Bearer " + devKey}, &audits); st != http.StatusOK || len(audits.Data) == 0 {
		t.Fatalf("audit events consent.granted: %d %+v", st, audits)
	}
	if got, _ := audits.Data[0].Details["scopes"].([]any); len(got) != 1 || got[0] != "openid" {
		t.Fatalf("scopes of the event consent.granted: %v", audits.Data[0].Details)
	}
	if tok := run.tokens(run.code(f)); tok["scope"] != "openid" {
		t.Fatalf("tokens after the removal of email: %v", tok)
	}
	setScopes("openid", "email", "profile", "offline_access")
	if run, loc = e.partnerAuthorize("openid email", "st-c"); run.flowID == "" {
		t.Fatalf("no consent step after a new grant of email: location %s", loc)
	}
	expectConsentStep(t, run.get(), []string{"openid", "email"})

	// A removal before the consent step, in a sign-in of a different person: the
	// step shows only the scopes that the client has.
	e.newBrowser()
	if run, loc = e.partnerAuthorize("openid email", "st-d"); run.flowID == "" {
		t.Fatalf("authorize without a session: location %s", loc)
	}
	setScopes("openid", "profile", "offline_access")
	expectConsentStep(t, run.signIn("grace@example.com"), []string{"openid"})
	// Without a remaining scope, the flow has no consent step, and the client gets
	// invalid_scope.
	setScopes("openid", "email", "profile", "offline_access")
	e.newBrowser()
	if run, loc = e.partnerAuthorize("email", "st-e"); run.flowID == "" {
		t.Fatalf("authorize without a session: location %s", loc)
	}
	setScopes("openid", "profile", "offline_access")
	f = run.signIn("linus@example.com")
	resp, body = e.do("GET", e.local(run.redirectOf(f)), nil, nil)
	if cb, err := url.Parse(resp.Header.Get("Location")); resp.StatusCode != http.StatusFound || err != nil ||
		!strings.HasPrefix(cb.String(), partnerRedirect+"?") || cb.Query().Get("error") != "invalid_scope" {
		t.Fatalf("authorize without a remaining scope before the consent step: %d %s %s", resp.StatusCode,
			resp.Header.Get("Location"), body)
	}
}

// TestScopeAddBackLimitsEarlierGrantsEndToEnd: a consent and a refresh token hold a
// scope that the client does not have, for example from before this rule. The test
// stores them directly. When the client gets the scope again, they lose it. A
// refresh then gives tokens without the scope. The person sees the consent step for
// the scope.
func TestScopeAddBackLimitsEarlierGrantsEndToEnd(t *testing.T) {
	e := newE2E(t)
	e.addPartner()
	ctx := context.Background()
	hdr := func(v int) map[string]string {
		return map[string]string{"Authorization": "Bearer " + devKey, "If-Match": `"v` + strconv.Itoa(v) + `"`}
	}
	clientURL := e.adm.URL + "/admin/v1/tenants/" + e.tn.ID + "/clients/" + partnerClient
	if st := e.jsonDo("PATCH", clientURL, map[string]any{"scopes": []string{"openid", "profile", "offline_access"}}, hdr(1), nil); st != http.StatusOK {
		t.Fatalf("PATCH without email: %d", st)
	}
	run, loc := e.partnerAuthorize("openid offline_access", "st-a")
	if run.flowID == "" {
		t.Fatalf("authorize without a session: location %s", loc)
	}
	expectConsentStep(t, run.signIn("ada@example.com"), []string{"openid", "offline_access"})
	st, f := run.submit("consent", map[string]any{"action": "accept"})
	if st != http.StatusOK {
		t.Fatalf("accept: %d %v", st, f)
	}
	rt, _ := run.tokens(run.code(f))["refresh_token"].(string)
	if rt == "" {
		t.Fatal("no refresh token")
	}
	// The earlier grants: email in the consent and in the refresh token.
	for _, q := range []string{
		`UPDATE consents SET scopes = '{openid,email,offline_access}' WHERE tenant_id = $1 AND client_id = $2`,
		`UPDATE refresh_tokens SET scopes = '{openid,email,offline_access}' WHERE tenant_id = $1 AND client_id = $2 AND revoked_at IS NULL AND used_at IS NULL`,
	} {
		if tag, err := e.s.Pool().Exec(ctx, q, e.tn.ID, partnerClient); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("store an earlier grant: %v %v", tag, err)
		}
	}

	if st := e.jsonDo("PATCH", clientURL, map[string]any{"scopes": []string{"openid", "email", "profile", "offline_access"}}, hdr(2), nil); st != http.StatusOK {
		t.Fatalf("PATCH with email: %d", st)
	}
	stored, err := e.s.Q().GetRefreshTokenByHash(ctx, e.tn.ID, id.Hash(rt))
	if err != nil || !slices.Equal(stored.Scopes, []string{"openid", "offline_access"}) {
		t.Fatalf("refresh token after the new grant of email: %+v %v", stored, err)
	}
	var tok map[string]any
	if st := e.form(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {partnerClient}}, &tok); st != http.StatusOK ||
		tok["scope"] != "openid offline_access" {
		t.Fatalf("refresh after the new grant of email: %d %v", st, tok)
	}
	if run, loc = e.partnerAuthorize("openid email", "st-b"); run.flowID == "" {
		t.Fatalf("no consent step after the new grant of email: location %s", loc)
	}
	expectConsentStep(t, run.get(), []string{"openid", "email"})
}

// TestConsentStepShowsCurrentScopesEndToEnd: the consent step shows only the
// requested scopes that the client has at each render. This also applies to the
// consent flow of a session, which starts at the consent step. A denial records
// these scopes. A consent
// for the remaining scopes covers a request after a removal: the flow then has no
// consent step. After the deletion of the client, the step shows no scope.
func TestConsentStepShowsCurrentScopesEndToEnd(t *testing.T) {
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
	// A consent for openid.
	run, loc := e.partnerAuthorize("openid", "st-a")
	if run.flowID == "" {
		t.Fatalf("authorize without a session: location %s", loc)
	}
	expectConsentStep(t, run.signIn("ada@example.com"), []string{"openid"})
	st, f := run.submit("consent", map[string]any{"action": "accept"})
	if st != http.StatusOK {
		t.Fatalf("accept: %d %v", st, f)
	}
	run.tokens(run.code(f))

	// With the session, the consent flow starts at the consent step. A removal while
	// the step is open: a new read of the flow shows only openid.
	if run, loc = e.partnerAuthorize("openid email", "st-b"); run.flowID == "" {
		t.Fatalf("authorize with the session: location %s", loc)
	}
	expectConsentStep(t, run.get(), []string{"openid", "email"})
	setScopes("openid", "profile", "offline_access")
	expectConsentStep(t, run.get(), []string{"openid"})
	if st, f = run.submit("consent", map[string]any{"action": "deny"}); st != http.StatusOK {
		t.Fatalf("deny: %d %v", st, f)
	}
	var audits struct {
		Data []struct {
			Details map[string]any `json:"details"`
		} `json:"data"`
	}
	if st := e.jsonDo("GET", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID+"/audit-events?action=consent.denied", nil,
		map[string]string{"Authorization": "Bearer " + devKey}, &audits); st != http.StatusOK || len(audits.Data) == 0 {
		t.Fatalf("audit events consent.denied: %d %+v", st, audits)
	}
	if got, _ := audits.Data[0].Details["scopes"].([]any); len(got) != 1 || got[0] != "openid" {
		t.Fatalf("scopes of the event consent.denied: %v", audits.Data[0].Details)
	}

	// The client loses email before the consent step of a sign-in. The consent for
	// openid covers the remaining scopes: no consent step, and a code for openid.
	setScopes("openid", "email", "profile", "offline_access")
	e.newBrowser()
	if run, loc = e.partnerAuthorize("openid email", "st-c"); run.flowID == "" {
		t.Fatalf("authorize without a session: location %s", loc)
	}
	setScopes("openid", "profile", "offline_access")
	if tok := run.tokens(run.code(run.signIn("ada@example.com"))); tok["scope"] != "openid" {
		t.Fatalf("tokens without a consent step: %v", tok)
	}

	// The client is deleted while the consent step is open: the step shows no scope.
	if run, loc = e.partnerAuthorize("openid profile", "st-d"); run.flowID == "" {
		t.Fatalf("authorize with the session: location %s", loc)
	}
	expectConsentStep(t, run.get(), []string{"openid", "profile"})
	resp, body := e.do("DELETE", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID+"/clients/"+partnerClient, nil,
		map[string]string{"Authorization": "Bearer " + devKey})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete the client: %d %s", resp.StatusCode, body)
	}
	expectConsentStep(t, run.get(), nil)
}
