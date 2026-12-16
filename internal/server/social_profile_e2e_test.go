package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/oathid/oathid/internal/connectors/socialtest"
	"github.com/oathid/oathid/internal/store"
)

// socialProfileSchema is an identity schema with the necessary trait company. The
// test provider does not give it.
const socialProfileSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "properties": {
    "email": {"type": "string", "format": "email", "maxLength": 320, "x-oathid": {"identifier": "email", "verifiable": true}},
    "name": {"type": "string", "maxLength": 200},
    "company": {"type": "string", "title": "Company", "minLength": 2}
  },
  "required": ["email", "company"],
  "additionalProperties": false
}`

// useSchema adds the identity schema and sets it on the flow definitions of the
// types. It writes to the store directly, thus it can also set a schema that the
// Admin API refuses.
func (s *socialE2E) useSchema(id, schema string, types ...string) {
	s.t.Helper()
	ctx := context.Background()
	if err := s.s.Q().CreateSchema(ctx, &store.IdentitySchema{TenantID: s.tn.ID, ID: id, Name: id, Schema: json.RawMessage(schema)}); err != nil &&
		!errors.Is(err, store.ErrDuplicate) {
		s.t.Fatal(err)
	}
	for _, typ := range types {
		def, err := s.s.Q().GetFlowDefinition(ctx, s.tn.ID, typ)
		if err != nil {
			s.t.Fatal(err)
		}
		def.Definition.SchemaID = id
		if err := s.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
			s.t.Fatal(err)
		}
	}
}

// submitProfile submits the values at the profile step of the flow.
func (s *socialE2E) submitProfile(f socialFlow, values map[string]any) (socialFlow, *http.Response) {
	s.t.Helper()
	b, _ := json.Marshal(map[string]any{"step": "profile", "values": values})
	resp, body := s.do("POST", s.pub.URL+"/v1/flows/"+f.ID+"/submit", strings.NewReader(string(b)),
		map[string]string{"Content-Type": "application/json", "X-OathID-CSRF": f.CSRFToken})
	var out socialFlow
	if err := json.Unmarshal(body, &out); err != nil {
		s.t.Fatalf("profile submit: status %d: %s", resp.StatusCode, body)
	}
	return out, resp
}

// hasSession tells if the response sets the session cookie.
func hasSession(resp *http.Response) bool {
	return slices.ContainsFunc(resp.Cookies(), func(c *http.Cookie) bool { return c.Name == "oathid_session" && c.Value != "" })
}

// expectProfileInputs makes sure that the flow is at the profile step with the
// inputs of the traits.
func expectProfileInputs(t *testing.T, f socialFlow, traits ...string) {
	t.Helper()
	if f.State != "active" || f.Step == nil || f.Step.Name != "profile" {
		t.Fatalf("the flow is not at the profile step: %+v", f)
	}
	var inputs []string
	for _, n := range f.Step.Nodes {
		if n.Type == "input" {
			inputs = append(inputs, n.Name)
		}
	}
	want := make([]string, 0, len(traits))
	for _, tr := range traits {
		want = append(want, "traits."+tr)
	}
	if !slices.Equal(inputs, want) {
		t.Fatalf("profile inputs %v, want %v", inputs, want)
	}
}

// identifierState returns the verified state and the source of an identifier.
func (s *socialE2E) identifierState(value string) (verified bool, source string) {
	s.t.Helper()
	if err := s.s.Pool().QueryRow(context.Background(), `SELECT verified, COALESCE(source, '') FROM identifiers WHERE tenant_id = $1 AND value = $2`,
		s.tn.ID, value).Scan(&verified, &source); err != nil {
		s.t.Fatalf("identifier %s: %v", value, err)
	}
	return verified, source
}

// An upstream registration without a necessary trait gets the profile step before
// OathID makes the identity (record 0032, items 28 and 74). The before_registration
// hook runs one time, before the step. After the step, the identity has the traits
// of the provider and of the step. The identifier of the account has the source
// connection, and the identity has the credential of the connection. The session
// comes after the step. Its amr has the RFC 8176 values of the provider except mfa,
// and acr stays urn:oathid:aal1.
func TestSocialRegistrationProfileStep(t *testing.T) {
	s := newSocialE2E(t, true)
	cid := s.oidcConnection()
	s.useSchema("sch_company", socialProfileSchema, "sign_in")
	var calls atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"action":"allow"}`))
	}))
	t.Cleanup(hook.Close)
	ctx := context.Background()
	tn, err := s.s.Q().GetTenant(ctx, s.tn.ID)
	if err != nil {
		t.Fatal(err)
	}
	tn.Settings.Hooks.BeforeRegistration = &store.HookConfig{URL: hook.URL, TimeoutMS: 2000, FailurePolicy: "fail_closed"}
	if err := s.s.Q().UpdateTenant(ctx, tn, tn.Version); err != nil {
		t.Fatal(err)
	}
	s.app.Tenants.Invalidate()
	s.p.SetAccount(socialtest.Account{Subject: "sub-profile", Claims: map[string]any{
		"email": "Grace@example.com", "email_verified": true, "name": "Grace", "amr": []string{"mfa", "pwd", "hwk"}}})

	f, resp := s.signInWith("sign_in", cid)
	expectProfileInputs(t, f, "company")
	if hasSession(resp) || calls.Load() != 1 {
		t.Fatalf("a session cookie before the step, or %d hook calls", calls.Load())
	}
	if ids := s.identitiesWith("grace@example.com"); len(ids) != 0 {
		t.Fatalf("an identity before the step: %v", ids)
	}
	if st := s.jsonDo("GET", s.pub.URL+"/v1/session", nil, nil, nil); st != http.StatusUnauthorized {
		t.Fatalf("session before the step: status %d", st)
	}
	// A value that the schema refuses makes no identity.
	got, resp := s.submitProfile(f, map[string]any{"traits.company": "A"})
	if resp.StatusCode != http.StatusBadRequest || got.Step == nil || got.Step.Name != "profile" || len(s.identitiesWith("grace@example.com")) != 0 {
		t.Fatalf("refused value: status %d, flow %+v", resp.StatusCode, got)
	}

	got, resp = s.submitProfile(f, map[string]any{"traits.company": "Acme"})
	if resp.StatusCode != http.StatusOK || !hasSession(resp) {
		t.Fatalf("profile submit: status %d, cookies %v", resp.StatusCode, resp.Header.Values("Set-Cookie"))
	}
	got = s.skipEnroll(got)
	if got.State != "completed" || got.Result == nil || got.Result.Type != "session" || calls.Load() != 1 {
		t.Fatalf("flow after the step %+v, %d hook calls", got, calls.Load())
	}
	ids := s.identitiesWith("grace@example.com")
	if len(ids) != 1 {
		t.Fatalf("identities %v", ids)
	}
	ident, err := s.s.Q().GetIdentity(ctx, s.tn.ID, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	var traits map[string]any
	_ = json.Unmarshal(ident.Traits, &traits)
	if want := map[string]any{"email": "grace@example.com", "name": "Grace", "company": "Acme"}; !reflect.DeepEqual(traits, want) || ident.SchemaID != "sch_company" {
		t.Fatalf("identity %+v, traits %v", ident, traits)
	}
	if verified, source := s.identifierState("grace@example.com"); !verified || source != store.IdentifierSourceConnection {
		t.Fatalf("identifier: verified %v, source %q", verified, source)
	}
	cs, err := s.s.Q().ListCredentials(ctx, s.tn.ID, ids[0])
	if err != nil || len(cs) != 1 || cs[0].Type != store.CredentialConnection {
		t.Fatalf("credentials %+v: %v", cs, err)
	}
	if c, err := s.s.Q().GetConnectionCredential(ctx, s.tn.ID, cid, "sub-profile"); err != nil || c.IdentityID != ids[0] {
		t.Fatalf("the account has no link to the identity: %+v %v", c, err)
	}
	sess, err := s.s.Q().GetSession(ctx, s.tn.ID, got.Result.SessionID)
	if err != nil || sess.IdentityID != ids[0] || !slices.Equal(sess.AMR, []string{"pwd", "hwk"}) || sess.ACR != "urn:oathid:aal1" ||
		!slices.Equal(sess.Methods, []string{"connection"}) {
		t.Fatalf("session %+v: %v", sess, err)
	}
	// The flow keeps no copy of the account or the traits.
	fl, err := s.s.Q().GetFlow(ctx, s.tn.ID, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	if data := string(fl.Data); strings.Contains(data, "sub-profile") || strings.Contains(data, "Acme") {
		t.Fatalf("the flow data keeps the account: %s", data)
	}
	// The next sign-in through the connection uses the identity, without the step.
	s.newBrowser()
	next, _ := s.signInWith("sign_in", cid)
	if next.State != "completed" || next.Result == nil || calls.Load() != 1 {
		t.Fatalf("next sign-in %+v", next)
	}
}

// An upstream sign-in of an identity without a necessary trait gets the profile step
// before the session, as each sign-in does.
func TestSocialSignInProfileStep(t *testing.T) {
	s := newSocialE2E(t, true)
	cid := s.oidcConnection()
	s.p.SetAccount(socialtest.Account{Subject: "sub-known", Claims: map[string]any{"email": "known@example.com", "email_verified": true, "name": "Known"}})
	first, _ := s.signInWith("sign_in", cid)
	if first = s.skipEnroll(first); first.State != "completed" {
		t.Fatalf("first sign-in %+v", first)
	}
	ids := s.identitiesWith("known@example.com")
	if len(ids) != 1 {
		t.Fatalf("identities %v", ids)
	}

	// The tenant adds the necessary trait company.
	s.useSchema("sch_company", socialProfileSchema, "sign_in")
	s.newBrowser()
	f, resp := s.signInWith("sign_in", cid)
	expectProfileInputs(t, f, "company")
	if hasSession(resp) {
		t.Fatalf("the callback set the session cookie: %v", resp.Header.Values("Set-Cookie"))
	}
	if st := s.jsonDo("GET", s.pub.URL+"/v1/session", nil, nil, nil); st != http.StatusUnauthorized {
		t.Fatalf("session before the step: status %d", st)
	}
	got, resp := s.submitProfile(f, map[string]any{"traits.company": "Known Ltd"})
	if resp.StatusCode != http.StatusOK || !hasSession(resp) || got.State != "completed" || got.Result == nil || got.Result.Type != "session" {
		t.Fatalf("profile submit: status %d, flow %+v", resp.StatusCode, got)
	}
	ctx := context.Background()
	sess, err := s.s.Q().GetSession(ctx, s.tn.ID, got.Result.SessionID)
	if err != nil || sess.IdentityID != ids[0] || !slices.Equal(sess.Methods, []string{"connection"}) {
		t.Fatalf("session %+v: %v", sess, err)
	}
	ident, err := s.s.Q().GetIdentity(ctx, s.tn.ID, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	var traits map[string]any
	_ = json.Unmarshal(ident.Traits, &traits)
	if traits["company"] != "Known Ltd" || ident.SchemaID != "sch_company" {
		t.Fatalf("identity %+v, traits %v", ident, traits)
	}
	if st := s.jsonDo("GET", s.pub.URL+"/v1/session", nil, nil, nil); st != http.StatusOK {
		t.Fatalf("session after the step: status %d", st)
	}
}

// A pending upstream registration stops when the connection is not enabled at the
// submit of the profile step. The flow goes back to the identifier step with
// error.connection_failed, keeps no account, and OathID makes no identity.
func TestSocialProfileStepConnectionDisabled(t *testing.T) {
	s := newSocialE2E(t, true)
	cid := s.oidcConnection()
	s.useSchema("sch_company", socialProfileSchema, "sign_in")
	s.p.SetAccount(socialtest.Account{Subject: "sub-disabled", Claims: map[string]any{"email": "late@example.com", "email_verified": true}})
	f, _ := s.signInWith("sign_in", cid)
	expectProfileInputs(t, f, "company")
	ctx := context.Background()
	c, err := s.s.Q().GetConnection(ctx, s.tn.ID, cid)
	if err != nil {
		t.Fatal(err)
	}
	c.Enabled = false
	if err := s.s.Q().UpdateConnection(ctx, c, c.Version); err != nil {
		t.Fatal(err)
	}
	got, resp := s.submitProfile(f, map[string]any{"traits.company": "Acme"})
	if resp.StatusCode != http.StatusOK || hasSession(resp) || got.State != "active" || got.Step == nil || got.Step.Name != "identifier" ||
		stepMessage(got, "error.connection_failed") == nil {
		t.Fatalf("submit after the connection stopped: status %d, flow %+v", resp.StatusCode, got)
	}
	if ids := s.identitiesWith("late@example.com"); len(ids) != 0 {
		t.Fatalf("an identity: %v", ids)
	}
	fl, err := s.s.Q().GetFlow(ctx, s.tn.ID, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	if data := string(fl.Data); strings.Contains(data, "sub-disabled") || strings.Contains(data, "late@example.com") {
		t.Fatalf("the flow keeps the account: %s", data)
	}
}
