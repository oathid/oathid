package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

const (
	partnerClient   = "cli_partner"
	partnerRedirect = "http://localhost:4000/cb"
)

// consentRun is one authorization request of the partner client through the browser
// of the e2e client.
type consentRun struct {
	e        *e2e
	t        *testing.T
	verifier string
	state    string
	flowID   string
	csrf     string
}

// newBrowser gives the e2e client a new cookie jar: a browser without a session.
func (e *e2e) newBrowser() {
	jar, _ := cookiejar.New(nil)
	e.client = &http.Client{Jar: jar, CheckRedirect: e.client.CheckRedirect}
}

// addPartner adds the partner client without the first-party flag through the Admin
// API.
func (e *e2e) addPartner() {
	e.t.Helper()
	var out map[string]any
	st := e.jsonDo("POST", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID+"/clients", map[string]any{
		"id": partnerClient, "name": "Partner app", "token_endpoint_auth_method": "none",
		"redirect_uris": []string{partnerRedirect}, "scopes": []string{"openid", "email", "profile", "offline_access"},
	}, map[string]string{"Authorization": "Bearer " + devKey}, &out)
	if st != http.StatusCreated || out["first_party"] != false {
		e.t.Fatalf("create the partner client: %d %v", st, out)
	}
}

// authorize sends the authorize request of the partner client. It returns the run
// and the location of the redirect.
func (e *e2e) partnerAuthorize(scope, state string) (*consentRun, *url.URL) {
	e.t.Helper()
	verifier, challenge := pkce()
	q := url.Values{
		"client_id": {partnerClient}, "redirect_uri": {partnerRedirect}, "response_type": {"code"}, "scope": {scope},
		"state": {state}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	resp, body := e.do("GET", e.pub.URL+"/oauth2/authorize?"+q.Encode(), nil, nil)
	if resp.StatusCode != http.StatusFound {
		e.t.Fatalf("authorize: status %d: %s", resp.StatusCode, body)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		e.t.Fatal(err)
	}
	run := &consentRun{e: e, t: e.t, verifier: verifier, state: state}
	if strings.HasPrefix(loc.String(), tenant.DevUIURL+"/sign-in?flow=") {
		run.flowID = loc.Query().Get("flow")
	}
	return run, loc
}

// get reads the flow of the run.
func (r *consentRun) get() map[string]any {
	r.t.Helper()
	var f map[string]any
	if st := r.e.jsonDo("GET", r.e.pub.URL+"/v1/flows/"+r.flowID, nil, nil, &f); st != http.StatusOK {
		r.t.Fatalf("get flow: %d %v", st, f)
	}
	r.csrf, _ = f["csrf_token"].(string)
	return f
}

// submit sends the values of a step and returns the status and the flow.
func (r *consentRun) submit(step string, values map[string]any) (int, map[string]any) {
	r.t.Helper()
	var f map[string]any
	st := r.e.jsonDo("POST", r.e.pub.URL+"/v1/flows/"+r.flowID+"/submit", map[string]any{"step": step, "values": values},
		map[string]string{"X-OathID-CSRF": r.csrf}, &f)
	return st, f
}

// signIn runs the identifier and code steps (and skips passkey_enroll) and returns the
// flow after the authentication.
func (r *consentRun) signIn(email string) map[string]any {
	r.t.Helper()
	if f := r.get(); stepName(f) != "identifier" {
		r.t.Fatalf("first step: %v", f)
	}
	if st, f := r.submit("identifier", map[string]any{"identifier": email, "method": "email_code"}); st != 200 || stepName(f) != "code" {
		r.t.Fatalf("identifier: %d %v", st, f)
	}
	st, f := r.submit("code", map[string]any{"code": r.e.latestCode()})
	if st != 200 {
		r.t.Fatalf("code: %d %v", st, f)
	}
	if stepName(f) == "passkey_enroll" {
		if st, f = r.submit("passkey_enroll", map[string]any{"action": "skip"}); st != 200 {
			r.t.Fatalf("skip: %d %v", st, f)
		}
	}
	return f
}

// redirectOf returns the redirect_to value of a completed flow.
func (r *consentRun) redirectOf(f map[string]any) string {
	r.t.Helper()
	res, _ := f["result"].(map[string]any)
	to, _ := res["redirect_to"].(string)
	if f["state"] != "completed" || res["type"] != "redirect" || to == "" {
		r.t.Fatalf("flow did not complete with a redirect: %v", f)
	}
	return to
}

// code follows the redirect of a completed flow to the authorize endpoint and returns
// the code of the partner callback.
func (r *consentRun) code(f map[string]any) string {
	r.t.Helper()
	resp, body := r.e.do("GET", r.e.local(r.redirectOf(f)), nil, nil)
	if resp.StatusCode != http.StatusFound {
		r.t.Fatalf("authorize with the session: %d %s", resp.StatusCode, body)
	}
	return r.callbackCode(resp.Header.Get("Location"))
}

// callbackCode returns the code of a redirect to the partner callback.
func (r *consentRun) callbackCode(location string) string {
	r.t.Helper()
	cb, err := url.Parse(location)
	if err != nil || !strings.HasPrefix(cb.String(), partnerRedirect+"?") || cb.Query().Get("state") != r.state ||
		cb.Query().Get("code") == "" {
		r.t.Fatalf("callback %s", location)
	}
	return cb.Query().Get("code")
}

// tokens sends a code of the partner client to the token endpoint and returns the
// tokens.
func (r *consentRun) tokens(code string) map[string]any {
	r.t.Helper()
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {partnerRedirect},
		"client_id": {partnerClient}, "code_verifier": {r.verifier},
	}
	var tok map[string]any
	if st := r.e.form(form, &tok); st != http.StatusOK || tok["access_token"] == nil {
		r.t.Fatalf("token: %d %v", st, tok)
	}
	return tok
}

// form posts a form to the token endpoint.
func (e *e2e) form(form url.Values, out any) int {
	e.t.Helper()
	resp, body := e.do("POST", e.pub.URL+"/oauth2/token", strings.NewReader(form.Encode()),
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	_ = json.Unmarshal(body, out)
	return resp.StatusCode
}

func stepName(f map[string]any) string {
	s, _ := f["step"].(map[string]any)
	n, _ := s["name"].(string)
	return n
}

// nodes returns the nodes of the current step by name.
func nodes(f map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	s, _ := f["step"].(map[string]any)
	list, _ := s["nodes"].([]any)
	for _, n := range list {
		m, _ := n.(map[string]any)
		name, _ := m["name"].(string)
		if m["type"] == "button" {
			name += "=" + m["value"].(string)
		}
		out[name] = m
	}
	return out
}

// textOf returns the text message of a text node.
func textOf(n map[string]any) map[string]any {
	m, _ := n["text"].(map[string]any)
	return m
}

// expectConsentStep makes sure that the flow is at the consent step with a text
// node for each scope of want, in this sequence.
func expectConsentStep(t *testing.T, f map[string]any, want []string) {
	t.Helper()
	if f["state"] != "active" || stepName(f) != "consent" {
		t.Fatalf("flow is not at the consent step: %v", f)
	}
	ns := nodes(f)
	req := textOf(ns["consent_request"])
	ctx, _ := req["context"].(map[string]any)
	if req["key"] != "info.consent_request" || req["text"] != "{client_name} wants access to your account." ||
		ctx["client_name"] != "Partner app" || ctx["client_id"] != partnerClient {
		t.Fatalf("consent_request: %v", ns["consent_request"])
	}
	var got []string
	s, _ := f["step"].(map[string]any)
	for _, n := range s["nodes"].([]any) {
		if name := n.(map[string]any)["name"].(string); strings.HasPrefix(name, "scope.") {
			got = append(got, strings.TrimPrefix(name, "scope."))
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("scope nodes %v, want %v", got, want)
	}
	if m := textOf(ns["scope.email"]); m != nil && (m["key"] != "scope.email" || m["text"] != "Your email address") {
		t.Fatalf("scope.email: %v", m)
	}
	if ns["action=accept"] == nil || ns["action=deny"] == nil {
		t.Fatalf("buttons: %v", ns)
	}
}

// TestConsentEndToEnd runs the consent of a client without the first-party flag
// through the two listeners (issue #24). It makes sure of these results:
//   - The sign-in ends with the consent step.
//   - Accept gives a code and tokens.
//   - Deny returns access_denied to the client.
//   - A second sign-in with the same scopes has no consent step.
//   - A new scope shows the consent step.
//   - A revocation in the settings flow makes the refresh token of the client invalid.
func TestConsentEndToEnd(t *testing.T) {
	e := newE2E(t)
	adm := map[string]string{"Authorization": "Bearer " + devKey}
	e.addPartner()

	// The first sign-in ends with the consent step. The person is signed in, but the
	// client has no code at this time.
	run, loc := e.partnerAuthorize("openid email offline_access", "st-a")
	if run.flowID == "" {
		t.Fatalf("authorize without a session: location %s", loc)
	}
	f := run.signIn("ada@example.com")
	expectConsentStep(t, f, []string{"openid", "email", "offline_access"})
	if st, _ := run.submit("consent", map[string]any{"action": "maybe"}); st != http.StatusBadRequest {
		t.Fatalf("unknown action: %d", st)
	}
	st, f := run.submit("consent", map[string]any{"action": "accept"})
	if st != 200 {
		t.Fatalf("accept: %d %v", st, f)
	}
	tok := run.tokens(run.code(f))
	rt, _ := tok["refresh_token"].(string)
	if rt == "" || tok["id_token"] == nil {
		t.Fatalf("tokens of the partner client: %v", tok)
	}
	var ui map[string]any
	if st := e.jsonDo("GET", e.pub.URL+"/oauth2/userinfo", nil, map[string]string{"Authorization": "Bearer " + tok["access_token"].(string)}, &ui); st != 200 ||
		ui["email"] != "ada@example.com" {
		t.Fatalf("userinfo: %d %v", st, ui)
	}
	// The access token of the partner client does not give the session endpoints:
	// they stay first-party only.
	if st := e.jsonDo("GET", e.pub.URL+"/v1/session", nil, map[string]string{"Authorization": "Bearer " + tok["access_token"].(string)}, nil); st != http.StatusUnauthorized {
		t.Fatalf("session with the token of the partner client: %d", st)
	}

	// The same scopes with the session: a code without the consent step.
	run, loc = e.partnerAuthorize("openid email", "st-b")
	run.tokens(run.callbackCode(loc.String()))

	// A second sign-in in a new browser with the same scopes: no consent step.
	e.newBrowser()
	run, _ = e.partnerAuthorize("openid email offline_access", "st-c")
	f = run.signIn("ada@example.com")
	run.tokens(run.code(f))

	// A new scope: the consent step for the session, with all requested scopes.
	run, loc = e.partnerAuthorize("openid email profile offline_access", "st-d")
	if run.flowID == "" {
		t.Fatalf("new scope: location %s", loc)
	}
	expectConsentStep(t, run.get(), []string{"openid", "email", "profile", "offline_access"})
	st, f = run.submit("consent", map[string]any{"action": "accept"})
	if st != 200 {
		t.Fatalf("accept the new scope: %d %v", st, f)
	}
	run.tokens(run.code(f))

	// Deny: the client gets access_denied with the state and the issuer.
	e.newBrowser()
	run, _ = e.partnerAuthorize("openid email", "st-e")
	expectConsentStep(t, run.signIn("grace@example.com"), []string{"openid", "email"})
	st, f = run.submit("consent", map[string]any{"action": "deny"})
	if st != 200 {
		t.Fatalf("deny: %d %v", st, f)
	}
	denied, err := url.Parse(run.redirectOf(f))
	if err != nil || !strings.HasPrefix(denied.String(), partnerRedirect+"?") || denied.Query().Get("error") != "access_denied" ||
		denied.Query().Get("state") != "st-e" || denied.Query().Get("iss") != tenant.DevIssuer || denied.Query().Get("code") != "" {
		t.Fatalf("deny redirect %s", run.redirectOf(f))
	}
	// The denial stores no consent: the next request shows the consent step again.
	if run, loc = e.partnerAuthorize("openid", "st-f"); run.flowID == "" {
		t.Fatalf("after the denial: location %s", loc)
	}

	// Revocation in the settings flow. The last sign-in of the session is one day
	// before: a recent sign-in is not necessary for a revocation.
	e.newBrowser()
	run, _ = e.partnerAuthorize("openid", "st-g")
	f = run.signIn("ada@example.com")
	run.tokens(run.code(f))
	// A code that the client did not use before the revocation.
	run, loc = e.partnerAuthorize("openid", "st-h")
	pending := run.callbackCode(loc.String())
	if _, err := e.s.Pool().Exec(t.Context(), `UPDATE sessions SET authenticated_at = now() - interval '1 day'
		WHERE tenant_id = $1 AND revoked_at IS NULL`, e.tn.ID); err != nil {
		t.Fatal(err)
	}
	var sf map[string]any
	if st := e.jsonDo("POST", e.pub.URL+"/v1/flows", map[string]any{"type": "settings", "client_id": tenant.DevClientID}, nil, &sf); st != 201 {
		t.Fatalf("start the settings flow: %d %v", st, sf)
	}
	settings := &consentRun{e: e, t: t, flowID: sf["id"].(string), csrf: sf["csrf_token"].(string)}
	ns := nodes(sf)
	text := textOf(ns["consent."+partnerClient])
	ctx, _ := text["context"].(map[string]any)
	scopes, _ := ctx["scopes"].([]any)
	if ns["consent."+partnerClient]["group"] != "consent" || text["key"] != "info.consent" ||
		text["text"] != "{client_name} has access to: {scopes}" || ctx["client_name"] != "Partner app" ||
		ctx["client_id"] != partnerClient || len(scopes) != 4 || ctx["granted_at"] == nil {
		t.Fatalf("consent node: %v", ns["consent."+partnerClient])
	}
	if b := ns["revoke_consent="+partnerClient]; b == nil || b["group"] != "consent" {
		t.Fatalf("revoke button: %v", ns)
	}
	// A client without a consent, and a client with only a consent of a different
	// identity. The request gets 400 and does not take the exclusive lock.
	refuseWithoutLock(t, e, settings, "cli_unknown")
	const otherClient = "cli_other_partner"
	if st := e.jsonDo("POST", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID+"/clients", map[string]any{
		"id": otherClient, "name": "Other app", "token_endpoint_auth_method": "none",
		"redirect_uris": []string{partnerRedirect}, "scopes": []string{"openid"},
	}, adm, nil); st != http.StatusCreated {
		t.Fatalf("create the other client: %d", st)
	}
	other := &store.Identity{TenantID: e.tn.ID, ID: id.New(id.Identity), State: "active", Traits: []byte(`{"email":"bob@example.com"}`)}
	if err := e.s.Pool().QueryRow(t.Context(), `SELECT schema_id FROM identities WHERE tenant_id = $1 LIMIT 1`,
		e.tn.ID).Scan(&other.SchemaID); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Q().CreateIdentity(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Q().GrantConsent(t.Context(), &store.Consent{TenantID: e.tn.ID, IdentityID: other.ID, ClientID: otherClient,
		Purpose: store.ConsentPurposeClientAccess, PolicyVersion: store.DefaultConsentPolicyVersion, Scopes: []string{"openid"}}); err != nil {
		t.Fatal(err)
	}
	refuseWithoutLock(t, e, settings, otherClient)
	// The revocation takes the exclusive lock of the tokens of the client. Thus it
	// waits for a token issue of the client that holds the shared lock, and it
	// revokes the refresh token of that issue.
	locked, release, held := make(chan error, 1), make(chan struct{}), make(chan error, 1)
	go func() {
		held <- e.s.Tx(t.Context(), func(q *store.Q) error {
			err := q.LockClientTokensShared(t.Context(), e.tn.ID, partnerClient)
			locked <- err
			<-release
			return err
		})
	}()
	if err := <-locked; err != nil {
		t.Fatal(err)
	}
	type submitted struct {
		st int
		f  map[string]any
	}
	done := make(chan submitted, 1)
	go func() {
		st, f := settings.submit("settings", map[string]any{"revoke_consent": partnerClient})
		done <- submitted{st, f}
	}()
	for waiting := 0; waiting == 0; {
		if err := e.s.Pool().QueryRow(t.Context(), `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		select {
		case r := <-done:
			close(release)
			<-held
			t.Fatalf("the revocation of the consent did not wait for a token issue: %d %v", r.st, r.f)
		case <-time.After(5 * time.Millisecond):
		}
	}
	close(release)
	if err := <-held; err != nil {
		t.Fatal(err)
	}
	res := <-done
	st, f = res.st, res.f
	if st != 200 || stepName(f) != "settings" || nodes(f)["consent."+partnerClient] != nil {
		t.Fatalf("revoke: %d %v", st, f)
	}
	msgs, _ := f["step"].(map[string]any)["messages"].([]any)
	if len(msgs) != 1 || msgs[0].(map[string]any)["key"] != "success.consent_revoked" {
		t.Fatalf("revoke messages: %v", msgs)
	}
	// A revoked consent: the request gets 400 and does not take the exclusive lock.
	refuseWithoutLock(t, e, settings, partnerClient)
	if _, err := e.s.Q().GetAuthRequestByCode(t.Context(), e.tn.ID, id.Hash(pending)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("code of the client after the revocation: %v", err)
	}
	var refreshed map[string]any
	if st := e.form(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {partnerClient}}, &refreshed); st != 400 ||
		refreshed["error"] != "invalid_grant" {
		t.Fatalf("refresh after the revocation: %d %v", st, refreshed)
	}

	// The audit events of the consent.
	for _, action := range []string{"consent.granted", "consent.denied", "consent.revoked"} {
		var audits struct {
			Data []struct {
				Actor struct {
					Type string `json:"type"`
				} `json:"actor"`
				Target struct {
					Type string `json:"type"`
					ID   string `json:"id"`
				} `json:"target"`
			} `json:"data"`
		}
		u := e.adm.URL + "/admin/v1/tenants/" + e.tn.ID + "/audit-events?action=" + action
		if st := e.jsonDo("GET", u, nil, adm, &audits); st != 200 || len(audits.Data) == 0 ||
			audits.Data[0].Target.ID != partnerClient || audits.Data[0].Actor.Type != "identity" {
			t.Fatalf("audit events %s: %d %+v", action, st, audits)
		}
	}
}

// refuseWithoutLock submits revoke_consent for a client without an active consent of
// the identity, while a token issue holds the shared lock of the client. The request
// must get 400 and must not wait for the lock.
func refuseWithoutLock(t *testing.T, e *e2e, settings *consentRun, clientID string) {
	t.Helper()
	locked, release, held := make(chan error, 1), make(chan struct{}), make(chan error, 1)
	go func() {
		held <- e.s.Tx(t.Context(), func(q *store.Q) error {
			err := q.LockClientTokensShared(t.Context(), e.tn.ID, clientID)
			locked <- err
			<-release
			return err
		})
	}()
	if err := <-locked; err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := <-held; err != nil {
			t.Error(err)
		}
	}()
	done := make(chan int, 1)
	go func() {
		st, _ := settings.submit("settings", map[string]any{"revoke_consent": clientID})
		done <- st
	}()
	for {
		select {
		case st := <-done:
			close(release)
			if st != http.StatusBadRequest {
				t.Fatalf("revoke_consent %s: %d, want 400", clientID, st)
			}
			return
		case <-time.After(5 * time.Millisecond):
			var waiting int
			if err := e.s.Pool().QueryRow(t.Context(), `SELECT count(*) FROM pg_stat_activity
				WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&waiting); err != nil {
				close(release)
				t.Fatal(err)
			}
			if waiting > 0 {
				close(release)
				<-done
				t.Fatalf("revoke_consent %s waits for the lock of the client", clientID)
			}
		}
	}
}
