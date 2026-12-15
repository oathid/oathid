package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/connectors/socialtest"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// devUpstream makes the stack of record 0032, item 70 in the server of the test: the
// tenant "upstream" (issuer {public URL}/t/upstream, plain http) is the OpenID
// Connect provider of a connection of the dev tenant. It returns the harness, the
// connection ID and the ID of the upstream tenant.
func devUpstream(t *testing.T, cfg config.Config) (*socialE2E, string, string) {
	t.Helper()
	e := newE2EConfig(t, cfg)
	s := &socialE2E{e2e: e, key: map[string]string{"Authorization": "Bearer " + devKey}}
	upIssuer := e.pub.URL + "/t/upstream"
	var up map[string]any
	if st := e.jsonDo("POST", e.adm.URL+"/admin/v1/tenants", map[string]any{
		"slug": "upstream", "name": "Upstream", "issuer": upIssuer, "ui_url": "http://upstream-ui.test",
	}, s.key, &up); st != http.StatusCreated {
		t.Fatalf("upstream tenant: %d %v", st, up)
	}
	upID := up["id"].(string)
	// The connection gives the callback URL for the client at the upstream tenant.
	c := s.connection(map[string]any{
		"type": "oidc", "name": "Upstream", "enabled": true, "client_id": "pending", "client_secret": "pending",
		"issuer": upIssuer, "trust_email_verified": true,
	})
	cid := c["id"].(string)
	var cl map[string]any
	if st := e.jsonDo("POST", e.adm.URL+"/admin/v1/tenants/"+upID+"/clients", map[string]any{
		"name": "Downstream", "first_party": true, "redirect_uris": []string{c["callback_url"].(string)},
		"grant_types": []string{"authorization_code"}, "scopes": []string{"openid", "email", "profile"},
		"token_endpoint_auth_method": "client_secret_basic",
	}, s.key, &cl); st != http.StatusCreated {
		t.Fatalf("upstream client: %d %v", st, cl)
	}
	var patched map[string]any
	hdr := map[string]string{"Authorization": s.key["Authorization"], "If-Match": `"v1"`}
	if st := e.jsonDo("PATCH", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID+"/connections/"+cid,
		map[string]any{"client_id": cl["id"], "client_secret": cl["client_secret"]}, hdr, &patched); st != http.StatusOK {
		t.Fatalf("patch connection: %d %v", st, patched)
	}
	return s, cid, upID
}

// upstreamCode returns the code of the last email of the upstream tenant.
func (s *socialE2E) upstreamCode(tenantID string) string {
	s.t.Helper()
	entries, err := s.s.Q().ListOutbox(context.Background(), tenantID, store.OutboxEmail, 1)
	if err != nil || len(entries) == 0 {
		s.t.Fatalf("no email of the upstream tenant: %v", err)
	}
	var m struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(entries[0].Payload, &m)
	return m.Code
}

// upstreamSignIn signs in through the connection to the upstream tenant: the
// browser goes to the upstream tenant, signs in there if it has no session there, and
// returns to the callback. It returns the response of the callback.
func (s *socialE2E) upstreamSignIn(f socialFlow, cid, upID, email string) *http.Response {
	s.t.Helper()
	authURL := s.toProvider(redirectNode(s.t, f, cid))
	if !strings.HasPrefix(authURL, s.pub.URL+"/t/upstream/oauth2/authorize?") {
		s.t.Fatalf("the start sent the browser to %s", authURL)
	}
	resp, body := s.do("GET", authURL, nil, nil)
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound {
		s.t.Fatalf("upstream authorize: status %d, location %q: %s", resp.StatusCode, loc, body)
	}
	if strings.HasPrefix(loc, "http://upstream-ui.test/sign-in?flow=") {
		// The browser has no session at the upstream tenant: the authorize endpoint of
		// the upstream tenant sends it to its UI. The person signs in with an email
		// code.
		upFlow := strings.TrimPrefix(loc, "http://upstream-ui.test/sign-in?flow=")
		flowURL := s.pub.URL + "/t/upstream/v1/flows/" + upFlow
		var uf struct {
			CSRFToken string `json:"csrf_token"`
			State     string `json:"state"`
			Step      *struct {
				Name string `json:"name"`
			} `json:"step"`
			Result *struct {
				RedirectTo string `json:"redirect_to"`
			} `json:"result"`
		}
		if st := s.jsonDo("GET", flowURL, nil, nil, &uf); st != 200 {
			s.t.Fatalf("upstream flow: %d", st)
		}
		csrf := uf.CSRFToken
		submit := func(step string, values map[string]any) {
			s.t.Helper()
			if st := s.jsonDo("POST", flowURL+"/submit", map[string]any{"step": step, "values": values},
				map[string]string{"X-OathID-CSRF": csrf}, &uf); st != 200 {
				s.t.Fatalf("upstream %s: status %d", step, st)
			}
		}
		submit("identifier", map[string]any{"identifier": email, "method": "email_code"})
		submit("code", map[string]any{"code": s.upstreamCode(upID)})
		if uf.Step != nil && uf.Step.Name == "passkey_enroll" {
			submit("passkey_enroll", map[string]any{"action": "skip"})
		}
		if uf.State != "completed" || uf.Result == nil {
			s.t.Fatalf("upstream flow did not complete: %+v", uf)
		}
		// The authorize endpoint with the session sends the browser to the callback.
		resp, body = s.do("GET", uf.Result.RedirectTo, nil, nil)
		loc = resp.Header.Get("Location")
		if resp.StatusCode != http.StatusFound {
			s.t.Fatalf("upstream authorize with the session: status %d, location %q: %s", resp.StatusCode, loc, body)
		}
	}
	if !strings.HasPrefix(loc, tenant.DevIssuer+"/v1/connections/"+cid+"/callback?") {
		s.t.Fatalf("the upstream tenant sent the browser to %q", loc)
	}
	return s.callback(s.local(loc))
}

// Record 0032, item 70: in the dev role, a connection can use a plain http provider
// in an allowed network: here a second tenant of OathID. The first sign-in makes an
// identity with a verified identifier, and the second sign-in uses the same
// identity.
func TestSocialDevRoleUpstreamTenant(t *testing.T) {
	s, cid, upID := devUpstream(t, config.Config{Role: config.RoleAll, SeedDev: true, Dev: true, UpstreamAllowedNetworks: "127.0.0.1/32"})
	f := s.start("sign_in")
	resp := s.upstreamSignIn(f, cid, upID, "ada.upstream@example.com")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != tenant.DevUIURL+"/sign-in?flow="+f.ID {
		t.Fatalf("callback: status %d, location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if got := s.skipEnroll(s.flow(f.ID)); got.State != "completed" {
		t.Fatalf("flow %+v", got)
	}
	ids := s.identitiesWith("ada.upstream@example.com")
	if len(ids) != 1 {
		t.Fatalf("identities of the dev tenant: %v", ids)
	}
	cs, err := s.s.Q().ListCredentials(context.Background(), s.tn.ID, ids[0])
	if err != nil || len(cs) != 1 || cs[0].Type != store.CredentialConnection {
		t.Fatalf("credentials %+v %v", cs, err)
	}
	// The upstream tenant marks the address as verified, and the connection trusts
	// it.
	if row, ok := s.identifierRow("ada.upstream@example.com"); !ok || row.identityID != ids[0] || !row.verified ||
		row.source != store.IdentifierSourceConnection {
		t.Fatalf("identifier %+v %v", row, ok)
	}

	// The second sign-in in a new flow of the dev tenant uses the session at the
	// upstream tenant and the same identity.
	second := s.start("sign_in")
	resp = s.upstreamSignIn(second, cid, upID, "ada.upstream@example.com")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != tenant.DevUIURL+"/sign-in?flow="+second.ID {
		t.Fatalf("second callback: status %d, location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	got := s.flow(second.ID)
	if got.State != "completed" || got.Result == nil {
		t.Fatalf("second flow %+v", got)
	}
	sess, err := s.s.Q().GetSession(context.Background(), s.tn.ID, got.Result.SessionID)
	if err != nil || sess.IdentityID != ids[0] {
		t.Fatalf("the second sign-in gave %+v %v, want the identity %s", sess, err, ids[0])
	}
}

// In the dev role, the dialer still refuses a private address that is not in
// OATHID_UPSTREAM_ALLOWED_NETWORKS.
func TestSocialDevRoleRefusesPrivateNetwork(t *testing.T) {
	s, cid, _ := devUpstream(t, config.Config{Role: config.RoleAll, SeedDev: true, Dev: true})
	f := s.start("sign_in")
	resp, _ := s.do("GET", s.local(redirectNode(t, f, cid).URL), nil, nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != tenant.DevUIURL+"/sign-in?flow="+f.ID {
		t.Fatalf("start: status %d, location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if got := s.flow(f.ID); stepMessage(got, "error.connection_failed") == nil {
		t.Fatalf("flow %+v", got)
	}
}

// Outside the dev role, OathID uses https only: the Admin API refuses an http
// issuer, and the upstream client refuses an http connection that the store has.
func TestSocialHTTPOnlyInDevRole(t *testing.T) {
	cfg := config.Config{Role: config.RoleAll, SeedDev: true, UpstreamAllowedNetworks: "127.0.0.1/32"}
	e := newE2EConfig(t, cfg)
	s := &socialE2E{e2e: e, key: map[string]string{"Authorization": "Bearer " + devKey}}
	var prob map[string]any
	if st := e.jsonDo("POST", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID+"/connections", map[string]any{
		"type": "oidc", "name": "HTTP", "enabled": true, "client_id": socialtest.ClientID, "client_secret": socialtest.ClientSecret,
		"issuer": e.pub.URL + "/t/upstream", "trust_email_verified": true,
	}, s.key, &prob); st != http.StatusBadRequest {
		t.Fatalf("http issuer outside the dev role: %d %v", st, prob)
	}
	c := &store.Connection{TenantID: e.tn.ID, ID: id.New(id.Connection), Type: "oidc", Name: "HTTP", Enabled: true,
		TrustEmailVerified: true, Config: store.ConnectionConfig{ClientID: socialtest.ClientID, Issuer: e.pub.URL + "/t/upstream"}}
	if err := e.s.Q().CreateConnection(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	f := s.start("sign_in")
	resp, _ := s.do("GET", s.local(redirectNode(t, f, c.ID).URL), nil, nil)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("start: status %d", resp.StatusCode)
	}
	if got := s.flow(f.ID); stepMessage(got, "error.connection_failed") == nil {
		t.Fatalf("flow %+v", got)
	}
}
