package flow

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/ext/social"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// sessionCount returns the number of sessions of the identity.
func (h *harness) sessionCount(identityID string) int {
	h.t.Helper()
	var n int
	if err := h.s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM sessions WHERE tenant_id = $1 AND identity_id = $2`,
		h.ten.ID, identityID).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

// sessionOf returns the stored session.
func (h *harness) sessionOf(sessionID string) *store.Session {
	h.t.Helper()
	s, err := h.s.Q().GetSession(context.Background(), h.ten.ID, sessionID)
	if err != nil {
		h.t.Fatal(err)
	}
	return s
}

// emailCodeSession makes a session of the identity with an email code at AAL1.
func (h *harness) emailCodeSession(identityID string) *store.Session {
	h.t.Helper()
	ctx := context.Background()
	var s *store.Session
	if err := h.s.Tx(ctx, func(q *store.Q) error {
		var err error
		s, _, err = session.New(h.s).Create(ctx, q, h.ten, session.CreateParams{
			IdentityID: identityID, AMR: []string{"otp"}, ACR: session.AAL1, Methods: []string{methodEmailCode},
		})
		return err
	}); err != nil {
		h.t.Fatal(err)
	}
	return s
}

// runOp runs fn with the operation of the stored flow in a transaction, as a submit
// does. If fn returns an error, the transaction rolls back.
func (h *harness) runOp(flowID string, fn func(o *op) error) error {
	h.t.Helper()
	ctx := context.Background()
	r := httptest.NewRequest("POST", "/v1/flows/"+flowID+"/submit", nil)
	return h.s.Tx(ctx, func(q *store.Q) error {
		f, err := q.GetFlowForUpdate(ctx, h.ten.ID, flowID)
		if err != nil {
			return err
		}
		d, err := decodeData(f)
		if err != nil {
			return err
		}
		o := &op{e: h.eng, r: r, ctx: ctx, q: q, t: h.ten, f: f, d: d, now: time.Now().UTC(), ip: "192.0.2.1", status: http.StatusOK}
		if err := fn(o); err != nil {
			return err
		}
		if f.Data, err = json.Marshal(o.d); err != nil {
			return err
		}
		return q.UpdateFlow(ctx, f)
	})
}

// expectFlowNotActive makes sure that err is the error flow_not_active.
func expectFlowNotActive(t *testing.T, what string, err error) {
	t.Helper()
	var he *httpx.Error
	if !errors.As(err, &he) || he.Code != httpx.ErrFlowNotActive {
		t.Fatalf("%s: error %v, want flow_not_active", what, err)
	}
}

// factorOf is an email code factor of the identity.
func factorOf(identityID string) factor {
	return factor{Method: methodEmailCode, AMR: []string{"otp"}, At: time.Now().UTC(), IdentityID: identityID}
}

// TestAuthStateOf: only the factors of the identity count. A factor of a different
// identity and a factor of an earlier release (no identity) do not count.
func TestAuthStateOf(t *testing.T) {
	const ada, bob = "idn_ada", "idn_bob"
	a := authState{TargetACR: session.AAL2, Factors: []factor{
		{Method: methodTOTP, AMR: []string{"otp"}, IdentityID: ada},
		{Method: methodPasskey, AMR: []string{"hwk", "user"}, UserVerified: true},
		{Method: methodEmailCode, AMR: []string{"otp"}, IdentityID: bob},
	}}
	for _, c := range []struct {
		id      string
		methods string
		acr     string
	}{
		{ada, methodTOTP, session.AAL1},
		{bob, methodEmailCode, session.AAL1},
		{"", "", session.AAL1},
		{"idn_other", "", session.AAL1},
	} {
		got := a.of(c.id)
		if strings.Join(got.methods(), " ") != c.methods || got.acr() != c.acr || got.TargetACR != session.AAL2 {
			t.Errorf("of(%q): methods %v, acr %s, target %s", c.id, got.methods(), got.acr(), got.TargetACR)
		}
		if a.authenticatedAs(c.id) != (c.methods != "") {
			t.Errorf("authenticatedAs(%q) = %v", c.id, a.authenticatedAs(c.id))
		}
	}
	// All factors together give AAL2: the check can find a fault.
	if a.acr() != session.AAL2 || len(a.Factors) != 3 {
		t.Fatalf("all factors: acr %s, %d factors", a.acr(), len(a.Factors))
	}
}

// TestSessionGuardAuthenticate: a flow with a factor of one identity makes no
// session for a different identity. A factor of an earlier release also makes no
// session. A factor of the identity makes the session, with the level and the
// methods of the factors of that identity only.
func TestSessionGuardAuthenticate(t *testing.T) {
	h := newHarness(t)
	ada := h.createIdentity("ada@example.com")
	bob := h.createIdentity("bob@example.com")
	b := h.browser()
	flowID := identifierOnly(t, b, "ada@example.com")

	for _, c := range []struct {
		name     string
		identity string
		factors  []factor
	}{
		{"factor of a different identity", bob.ID, []factor{factorOf(ada.ID)}},
		{"factor of an earlier release", bob.ID, []factor{factorOf("")}},
		// The rule of the flow uses the factors of the identity of the flow.
		{"identity of the flow is different", ada.ID, []factor{factorOf(bob.ID), factorOf(ada.ID)}},
	} {
		err := h.runOp(flowID, func(o *op) error {
			o.d.IdentityID, o.d.Auth.Factors = c.identity, c.factors
			return o.authenticate(bob.ID)
		})
		expectFlowNotActive(t, c.name, err)
		if n := h.sessionCount(bob.ID); n != 0 {
			t.Fatalf("%s: %d sessions of the other identity", c.name, n)
		}
	}

	// The factor of the identity: the session has only its method and its level. The
	// passkey of the different identity gives AAL2.
	strong := factor{Method: methodPasskey, AMR: []string{"hwk", "user"}, UserVerified: true, At: time.Now().UTC(), IdentityID: ada.ID}
	var sid string
	if err := h.runOp(flowID, func(o *op) error {
		o.d.IdentityID, o.d.Auth.Factors = bob.ID, []factor{strong, factorOf(bob.ID)}
		if err := o.authenticate(bob.ID); err != nil {
			return err
		}
		sid = o.d.SessionID
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s := h.sessionOf(sid)
	if s.IdentityID != bob.ID || s.ACR != session.AAL1 || strings.Join(s.Methods, " ") != methodEmailCode ||
		strings.Join(s.AMR, " ") != "otp" {
		t.Fatalf("session: identity %s, acr %s, methods %v, amr %v", s.IdentityID, s.ACR, s.Methods, s.AMR)
	}
}

// TestSessionGuardReauthenticate: a factor of a different identity, or a factor of
// an earlier release, does not raise a session. A factor of the identity of the
// session raises it with the values of the factors of that identity only.
func TestSessionGuardReauthenticate(t *testing.T) {
	h := newHarness(t)
	ada := h.createIdentity("ada@example.com")
	bob := h.createIdentity("bob@example.com")
	bobSession := h.emailCodeSession(bob.ID)
	b := h.browser()
	flowID := identifierOnly(t, b, "ada@example.com")
	strong := factor{Method: methodPasskey, AMR: []string{"hwk", "user"}, UserVerified: true, At: time.Now().UTC(), IdentityID: ada.ID}

	totp := factor{Method: methodTOTP, AMR: []string{"otp"}, At: time.Now().UTC(), IdentityID: bob.ID}
	for _, c := range []struct {
		name     string
		identity string
		factors  []factor
	}{
		{"factor of a different identity", bob.ID, []factor{strong}},
		{"factor of an earlier release", bob.ID, []factor{{Method: methodPasskey, AMR: []string{"hwk", "user"}, UserVerified: true}}},
		// The rule of the flow uses the factors of the identity of the flow.
		{"identity of the flow is different", ada.ID, []factor{totp, strong}},
	} {
		for _, keepLevel := range []bool{false, true} {
			err := h.runOp(flowID, func(o *op) error {
				o.d.IdentityID, o.d.Auth.Factors = c.identity, c.factors
				return o.reauthenticate(h.sessionOf(bobSession.ID), keepLevel)
			})
			expectFlowNotActive(t, c.name, err)
			s := h.sessionOf(bobSession.ID)
			if !s.AuthenticatedAt.Equal(bobSession.AuthenticatedAt) || s.ACR != session.AAL1 ||
				strings.Join(s.Methods, " ") != methodEmailCode {
				t.Fatalf("%s: the session changed: acr %s, methods %v", c.name, s.ACR, s.Methods)
			}
		}
	}

	// A factor of the identity: the passkey of the different identity does not count.
	if err := h.runOp(flowID, func(o *op) error {
		o.d.IdentityID, o.d.Auth.Factors = bob.ID, []factor{strong, totp}
		return o.reauthenticate(h.sessionOf(bobSession.ID), false)
	}); err != nil {
		t.Fatal(err)
	}
	s := h.sessionOf(bobSession.ID)
	if s.ACR != session.AAL1 || strings.Join(s.Methods, " ") != methodEmailCode+" "+methodTOTP || s.AuthenticatedAt.Equal(bobSession.AuthenticatedAt) {
		t.Fatalf("the raised session: acr %s, methods %v, amr %v", s.ACR, s.Methods, s.AMR)
	}
}

// TestSessionGuardSignInRule: the rule of a sign-in counts only the factors of the
// identity of the flow. The flow has the email code of one identity, and then the
// identity of the flow changes. The TOTP code of the new identity is one factor of
// that identity: the identity has a second factor, thus the flow makes no session.
func TestSessionGuardSignInRule(t *testing.T) {
	h := newHarness(t)
	ada := h.createIdentity("ada@example.com")
	bob := h.createIdentity("bob@example.com")
	h.addTOTP(ada.ID)
	bobSecret := h.addTOTP(bob.ID)
	b := h.browser()
	flowID, res := signInEmail(t, h, b, "ada@example.com")
	if name, _ := stepOf(t, res); name != stepSecondFactor {
		t.Fatalf("after the email code: %s", res.raw)
	}
	h.editFlow(flowID, func(_ *store.Flow, d *flowData) { d.IdentityID = bob.ID })
	res = b.submit(flowID, stepSecondFactor, map[string]any{"method": "totp", "totp_code": totpCode(t, bobSecret, time.Now())})
	if res.body["state"] == "completed" || h.sessionCount(bob.ID) != 0 {
		t.Fatalf("the flow made a session of the other identity: %s", res.raw)
	}
}

// TestSessionGuardConnectionSignIn: a sign-in through a connection changes the
// identity of the flow to the identity of the account. A factor of the earlier
// identity does not count for the new identity. The same sign-in without that
// factor makes the session of an identity without a second factor.
func TestSessionGuardConnectionSignIn(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	ada := h.createIdentity("ada@example.com")
	bob := h.createIdentity("bob@example.com")
	carol := h.createIdentity("carol@example.com")
	h.addTOTP(bob.ID)
	c := &store.Connection{TenantID: h.ten.ID, ID: "con_guard", Type: "oidc", Name: "Example", Enabled: true}
	if err := h.s.Q().CreateConnection(ctx, c); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(store.ConnectionData{ConnectionID: c.ID})
	if err != nil {
		t.Fatal(err)
	}
	for subject, identityID := range map[string]string{"subject-bob": bob.ID, "subject-carol": carol.ID} {
		cred := &store.Credential{TenantID: h.ten.ID, ID: id.New(id.Credential), IdentityID: identityID,
			Type: store.CredentialConnection, Data: data}
		if err := h.s.Q().CreateCredential(ctx, cred); err != nil {
			t.Fatal(err)
		}
		if err := h.s.Q().CreateConnectionAccount(ctx, h.ten.ID, c.ID, subject, cred.ID); err != nil {
			t.Fatal(err)
		}
	}

	// Together, the TOTP code of the earlier identity and the account of bob give AAL2.
	b := h.browser()
	flowID := identifierOnly(t, b, "ada@example.com")
	h.editFlow(flowID, func(_ *store.Flow, d *flowData) {
		d.Auth.Factors = []factor{{Method: methodTOTP, AMR: []string{"otp"}, At: time.Now().UTC(), IdentityID: ada.ID}}
	})
	if err := h.runOp(flowID, func(o *op) error {
		return o.upstreamSignIn(c, social.Account{Subject: "subject-bob"})
	}); err != nil {
		t.Fatal(err)
	}
	f, d := h.readFlow(flowID)
	if f.State != stateActive || f.Step == nil || *f.Step != stepSecondFactor || h.sessionCount(bob.ID) != 0 {
		t.Fatalf("the sign-in through the connection made a session or completed: %s %v", f.State, f.Step)
	}
	// The TOTP code of the earlier identity does not remove the TOTP code of bob from
	// the offer.
	if !slices.Contains(d.Offer, methodTOTP) {
		t.Fatalf("the offer after the sign-in through the connection: %v", d.Offer)
	}

	b = h.browser()
	flowID = identifierOnly(t, b, "ada@example.com")
	if err := h.runOp(flowID, func(o *op) error {
		return o.upstreamSignIn(c, social.Account{Subject: "subject-carol"})
	}); err != nil {
		t.Fatal(err)
	}
	if f, _ := h.readFlow(flowID); f.State != stateCompleted || h.sessionCount(carol.ID) != 1 {
		t.Fatalf("the sign-in through the connection: %s, %d sessions", f.State, h.sessionCount(carol.ID))
	}
}

// TestSessionGuardStepUp: a step_up flow raises its session only with a factor of
// the identity of the session. The flow state has a different identity, and the
// email code goes to that identity. The session does not change.
func TestSessionGuardStepUp(t *testing.T) {
	for _, typ := range []string{typeStepUp, typeSettings} {
		t.Run(typ, func(t *testing.T) {
			h := newHarness(t)
			ada := h.createIdentity("ada@example.com")
			h.createIdentity("bob@example.com")
			b := h.browser()
			signInEmail(t, h, b, "bob@example.com")
			if typ == typeStepUp {
				makeStale(t, h, b)
			}
			flowID, _ := toStepUpStep(t, h, b, typ)
			sid := b.do("GET", "/v1/session", nil, nil).body["id"].(string)
			before := h.sessionOf(sid)

			h.editFlow(flowID, func(_ *store.Flow, d *flowData) { d.IdentityID = ada.ID })
			expectStatus(t, b.submit(flowID, stepStepUp, map[string]any{"method": "email_code"}), http.StatusOK, "")
			res := b.submit(flowID, stepCode, map[string]any{"code": h.lastCode()})
			expectStatus(t, res, http.StatusConflict, "flow_not_active")
			s := h.sessionOf(sid)
			if !s.AuthenticatedAt.Equal(before.AuthenticatedAt) || strings.Join(s.Methods, " ") != strings.Join(before.Methods, " ") ||
				s.ACR != before.ACR {
				t.Fatalf("the session changed: %v %v %s", s.AuthenticatedAt, s.Methods, s.ACR)
			}
		})
	}
}

// TestSessionGuardNativeCode: a native flow gives no authorization code for a
// session of a different identity. The flow made the session of the new identity,
// and its state then has the session of a different identity.
func TestSessionGuardNativeCode(t *testing.T) {
	h := newHarness(t)
	bob := h.createIdentity("bob@example.com")
	bobSession := h.emailCodeSession(bob.ID)
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "mode": "native", "client_id": "cli_app",
		"code_challenge": strings.Repeat("b", 43), "state": "xyz", "scope": "openid email"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "new@example.com", "method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	if name, _ := stepOf(t, res); name != stepPasskeyEnroll {
		t.Fatalf("no step passkey_enroll: %s", res.raw)
	}
	_, before := h.readFlow(flowID)
	for _, c := range []struct {
		name     string
		identity string
		factors  []factor
	}{
		{"factors of a different identity", bob.ID, before.Auth.Factors},
		// The rule of the flow used the factors of the identity of the flow.
		{"identity of the flow is different", before.IdentityID, append(slices.Clone(before.Auth.Factors), factorOf(bob.ID))},
	} {
		h.editFlow(flowID, func(_ *store.Flow, d *flowData) {
			d.SessionID, d.IdentityID, d.Auth.Factors = bobSession.ID, c.identity, c.factors
		})
		res = b.submit(flowID, stepPasskeyEnroll, map[string]any{"action": "skip"})
		expectStatus(t, res, http.StatusConflict, "flow_not_active")
		if strings.Contains(string(res.raw), bobSession.ID) {
			t.Fatalf("%s: the response has the session of the other identity: %s", c.name, res.raw)
		}
	}
}

// TestSessionGuardProfileStep: the profile step counts only the factors of the
// identity of the flow. After the step link_connection, a flow state with a
// different identity gets no profile step of that identity and no session. At the
// profile step, a flow state with a different identity and a session changes no
// traits of that identity.
func TestSessionGuardProfileStep(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	ada := h.createIdentity("ada@example.com")
	bob := h.createIdentity("bob@example.com")
	h.useSchema("sch_v2", profileSchemaV2, "", typeSignIn)
	if err := h.s.Q().CreateConnection(ctx, &store.Connection{TenantID: h.ten.ID, ID: "con_guard", Type: "oidc",
		Name: "Example", Enabled: true}); err != nil {
		t.Fatal(err)
	}

	// After the step link_connection: askProfile.
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	h.editFlow(flowID, func(_ *store.Flow, d *flowData) {
		d.Linkable = &linkableAccount{ConnectionID: "con_guard", Name: "Example", Subject: "subject-1",
			Account: "ada@example.com", IdentityID: ada.ID}
	})
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	if name, _ := stepOf(t, res); name != stepLinkConnection {
		t.Fatalf("no step link_connection: %s", res.raw)
	}
	h.editFlow(flowID, func(_ *store.Flow, d *flowData) { d.IdentityID = bob.ID })
	res = b.submit(flowID, stepLinkConnection, map[string]any{"action": "skip"})
	expectStatus(t, res, http.StatusConflict, "flow_not_active")
	if n := h.sessionCount(bob.ID); n != 0 {
		t.Fatalf("sessions of the other identity: %d", n)
	}

	// At the profile step: the submit of the traits.
	b = h.browser()
	flowID, res = signInEmail(t, h, b, "ada@example.com")
	expectProfileStep(t, res, "company", "customer_number")
	adaSession := h.emailCodeSession(ada.ID)
	h.editFlow(flowID, func(_ *store.Flow, d *flowData) { d.IdentityID, d.SessionID = bob.ID, adaSession.ID })
	res = b.submit(flowID, stepProfile, map[string]any{"traits.company": "Acme", "traits.customer_number": "5"})
	expectStatus(t, res, http.StatusConflict, "flow_not_active")
	if got := h.identityOf("bob@example.com"); strings.Contains(string(got.Traits), "Acme") {
		t.Fatalf("the traits of the other identity changed: %s", got.Traits)
	}
}

// TestSessionGuardHeldCode: after a held code, the choice step offers only first
// factors until the person completes a factor of the identity. A factor of a
// different identity does not count.
func TestSessionGuardHeldCode(t *testing.T) {
	h := newHarness(t)
	ada := h.createIdentity("ada@example.com")
	bob := h.createIdentity("bob@example.com")
	h.addTOTP(bob.ID)
	b := h.browser()
	flowID := identifierOnly(t, b, "bob@example.com")
	var offer []string
	if err := h.runOp(flowID, func(o *op) error {
		o.d.IdentityID = bob.ID
		o.d.HeldProof = &heldProof{Type: "email", Value: "bob@example.com"}
		o.d.Auth.Factors = []factor{factorOf(ada.ID)}
		m, err := o.loadMethods()
		if err != nil {
			return err
		}
		if err := o.enterChoice(stepSecondFactor, m); err != nil {
			return err
		}
		offer = o.d.Offer
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(offer, " ") != methodEmailCode {
		t.Fatalf("the offer after a held code: %v", offer)
	}
}

// TestSessionGuardRecoveryCodeStep: the recovery_code step counts only the factors of
// the identity of the flow. With only a factor of a different identity, a recovery
// code is a first factor. Thus it counts as a guess, and the back action goes to the
// identifier step.
func TestSessionGuardRecoveryCodeStep(t *testing.T) {
	const ada, bob = "idn_ada", "idn_bob"
	step := stepRecoveryCode
	f := &store.Flow{Type: typeRecovery, Step: &step}
	values := map[string]json.RawMessage{"recovery_code": json.RawMessage(`"aaaa-bbbb-cccc-dddd"`)}
	if !recoveryCodeGuess(f, &flowData{IdentityID: bob, Auth: authState{Factors: []factor{factorOf(ada)}}}, values) {
		t.Fatal("a factor of a different identity: the recovery code is not a guess")
	}
	if recoveryCodeGuess(f, &flowData{IdentityID: bob, Auth: authState{Factors: []factor{factorOf(bob)}}}, values) {
		t.Fatal("a factor of the identity: the recovery code is a guess")
	}

	h := newHarness(t)
	adaIdent := h.createIdentity("ada@example.com")
	bobIdent := h.createIdentity("bob@example.com")
	b := h.browser()
	flowID := identifierOnly(t, b, "bob@example.com")
	var next string
	if err := h.runOp(flowID, func(o *op) error {
		o.f.Type, o.f.Step = typeRecovery, &step
		o.d.IdentityID, o.d.Auth.Factors = bobIdent.ID, []factor{factorOf(adaIdent.ID)}
		if err := handleRecoveryCodeStep(o, map[string]json.RawMessage{"action": json.RawMessage(`"back"`)}); err != nil {
			return err
		}
		next = *o.f.Step
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if next != stepIdentifier {
		t.Fatalf("the back action goes to the step %s", next)
	}
}

// TestSessionGuardEventMethods: the methods of the events and of the audit record of
// a recovery come only from the factors of the identity of the flow.
func TestSessionGuardEventMethods(t *testing.T) {
	const ada, bob = "idn_ada", "idn_bob"
	passkey := factor{Method: methodPasskey, AMR: []string{"hwk"}, IdentityID: ada}
	d := &flowData{IdentityID: bob, Auth: authState{Factors: []factor{passkey, factorOf(bob)}}}
	if got := flowEventData(&store.Flow{}, d, "")["methods"]; !slices.Equal(got.([]string), []string{methodEmailCode}) {
		t.Fatalf("the methods of the event: %v", got)
	}
	// The methods of the last factors apply only to a flow without factors.
	for _, c := range []struct {
		factors []factor
		want    []string
	}{
		{[]factor{{Method: methodEmailCode}}, []string{}},
		{[]factor{passkey}, []string{}},
		{nil, []string{methodTOTP}},
	} {
		d := &flowData{IdentityID: bob, Methods: []string{methodTOTP}, Auth: authState{Factors: c.factors}}
		if got := flowEventData(&store.Flow{}, d, "")["methods"]; !slices.Equal(got.([]string), c.want) {
			t.Fatalf("factors %v: the methods of the event: %v, want %v", c.factors, got, c.want)
		}
	}
	o := &op{d: &flowData{IdentityID: bob, Auth: authState{Factors: []factor{passkey}}}, now: time.Now().UTC()}
	o.addFactor(methodEmailCode, []string{"otp"}, false)
	if !slices.Equal(o.d.Methods, []string{methodEmailCode}) {
		t.Fatalf("the methods of the flow: %v", o.d.Methods)
	}

	h := newHarness(t)
	adaIdent := h.createIdentity("ada@example.com")
	bobIdent := h.createIdentity("bob@example.com")
	b := h.browser()
	flowID := startCode(t, b, typeRecovery, "bob@example.com")
	h.editFlow(flowID, func(_ *store.Flow, d *flowData) {
		d.Auth.Factors = []factor{{Method: methodPasskey, AMR: []string{"hwk"}, At: time.Now().UTC(), IdentityID: adaIdent.ID}}
	})
	expectStatus(t, b.submit(flowID, stepCode, map[string]any{"code": h.lastCode()}), http.StatusOK, "")
	var details string
	if err := h.s.Pool().QueryRow(context.Background(), `SELECT details::text FROM audit_events WHERE tenant_id = $1
		AND action = 'identity.recovered' AND target_id = $2`, h.ten.ID, bobIdent.ID).Scan(&details); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(details, `"methods": ["email_code"]`) {
		t.Fatalf("the audit record of the recovery: %s", details)
	}
}

// TestSessionGuardRuleOfOtherIdentity: the rule of a step_up flow passes only for
// the identity of the flow. The flow has an email code of the identity of the
// session. It also has an email code of a different identity: the identity of the
// flow. The identity of the session has a second factor, thus its email code alone
// does not pass the rule. The rule passes for the other identity, but the session
// does not change.
func TestSessionGuardRuleOfOtherIdentity(t *testing.T) {
	h := newHarness(t)
	ada := h.createIdentity("ada@example.com")
	bob := h.createIdentity("bob@example.com")
	b := h.browser()
	signInEmail(t, h, b, "bob@example.com")
	res := b.start(map[string]any{"type": typeStepUp, "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	h.addTOTP(bob.ID)
	sid := b.do("GET", "/v1/session", nil, nil).body["id"].(string)
	before := h.sessionOf(sid)

	err := h.runOp(flowID, func(o *op) error {
		o.d.Auth.Factors = []factor{factorOf(bob.ID), factorOf(ada.ID)}
		m, err := o.loadMethods()
		if err != nil {
			return err
		}
		if o.satisfied(m) {
			t.Error("the email code of the identity of the session passes the rule: the test cannot find a fault")
		}
		o.d.IdentityID = ada.ID
		return o.factorDone()
	})
	expectFlowNotActive(t, "rule of a different identity", err)
	s := h.sessionOf(sid)
	if !s.AuthenticatedAt.Equal(before.AuthenticatedAt) || strings.Join(s.Methods, " ") != strings.Join(before.Methods, " ") {
		t.Fatalf("the session changed: %v %v", s.AuthenticatedAt, s.Methods)
	}
}

// TestSessionGuardStepUpTarget: the target of a step_up flow is the first requested
// value that the factors of the identity of the flow can get. A passkey of a
// different identity does not give AAL2. Only the email code of the identity is
// possible, thus the target is AAL1.
func TestSessionGuardStepUpTarget(t *testing.T) {
	const ada, bob = "idn_ada", "idn_bob"
	o := &op{f: &store.Flow{Type: typeStepUp, Mode: modeBrowser},
		d: &flowData{IdentityID: bob, Def: store.FlowDefinitionDoc{Methods: []string{methodEmailCode}}}}
	o.d.setACRValues([]string{session.AAL2, session.AAL1})
	o.d.Auth.Factors = []factor{{Method: methodPasskey, AMR: []string{"hwk", "user"}, UserVerified: true, IdentityID: ada}}
	if err := o.resolveTarget(&identityMethods{ident: &store.Identity{}, email: true}); err != nil {
		t.Fatal(err)
	}
	if o.d.Auth.TargetACR != session.AAL1 {
		t.Fatalf("target %q, want %q", o.d.Auth.TargetACR, session.AAL1)
	}
}

// TestSessionGuardStepUpOffer: the step step_up offers the password and the
// connections of the identity. A password or a sign-in through a connection of a
// different identity does not remove them.
func TestSessionGuardStepUpOffer(t *testing.T) {
	const ada, bob = "idn_ada", "idn_bob"
	o := &op{f: &store.Flow{Type: typeStepUp, Mode: modeBrowser},
		d: &flowData{IdentityID: bob, Def: store.FlowDefinitionDoc{Methods: []string{methodEmailCode, methodPassword}}}}
	o.d.Auth.Factors = []factor{{Method: methodPassword, AMR: []string{"pwd"}, IdentityID: ada},
		{Method: methodConnection, IdentityID: ada}}
	offer, _, err := o.offerFor(&identityMethods{ident: &store.Identity{}, password: true, connections: []string{"con_bob"}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(offer, methodPassword) || !slices.Contains(offer, methodConnection) {
		t.Fatalf("the offer: %v", offer)
	}
}
