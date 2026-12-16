package flow

import (
	"encoding/json"
	"net/url"
	"strings"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// The authentication level of a flow: the target ACR value, the rule of each flow
// type, and the record of a new authentication in a session.

// acrOf returns the values of the OIDC parameter acr_values of the authorize URL raw
// that OathID knows, in the sequence of preference.
func acrOf(raw string) []string {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	return session.KnownACR(strings.Fields(u.Query().Get("acr_values")))
}

// setACRValues sets the requested ACR values of a new flow. The first value is the
// target until resolveTarget selects the target.
func (d *flowData) setACRValues(values []string) {
	d.Auth.ACRValues, d.Auth.TargetACR = values, ""
	if len(values) > 0 {
		d.Auth.TargetACR = values[0]
	}
}

// resolveTarget sets the target ACR value of the flow one time: the first requested
// value that the person can get, but not lower than MinACR. The factors of the flow
// can satisfy the rule of the flow type with that value, or the methods that the
// flow can offer can satisfy it. If MinACR is out of reach, for example after the
// removal of a method, the flow tries the values without MinACR. Then MinACR is
// empty, and the session gets the lower level of the new factors (reauthenticate).
// If the person can get no value, the target is the first value. The choice step
// then shows that the person cannot continue. After that, the target stays. Thus a
// flow that ends at a lower value cannot make the authorize endpoint start the same
// flow again.
func (o *op) resolveTarget(m *identityMethods) error {
	a := &o.d.Auth
	if a.Resolved {
		return nil
	}
	a.Resolved = true
	if len(a.ACRValues) == 0 && a.MinACR == "" {
		a.TargetACR = ""
		return nil
	}
	values := a.ACRValues
	if len(values) == 0 {
		values = []string{""}
	}
	// The offer depends on the target: a target above AAL1 stops the password
	// (passwordStepUp).
	try := func(floor string) (bool, error) {
		for _, v := range values {
			a.TargetACR = higherACR(v, floor)
			offer, _, err := o.offerFor(m)
			if err != nil {
				return false, err
			}
			if o.satisfied(m) || o.canReach(m, offer) {
				return true, nil
			}
		}
		return false, nil
	}
	if ok, err := try(a.MinACR); ok || err != nil {
		return err
	}
	if a.MinACR != "" {
		ok, err := try("")
		if err != nil {
			return err
		}
		if ok {
			a.MinACR = ""
			return nil
		}
	}
	a.TargetACR = higherACR(values[0], a.MinACR)
	return nil
}

// higherACR returns the higher ACR value of a and b. An empty value is the lowest.
func higherACR(a, b string) string {
	if a == session.AAL2 || b == session.AAL2 {
		return session.AAL2
	}
	if a != "" {
		return a
	}
	return b
}

// canVerify tells if a WebAuthn credential of the identity did user verification
// one time. The stored flag stays true after one verification. A security key
// without a PIN never sets it.
func canVerify(m *identityMethods) bool {
	for _, c := range m.webauthn {
		var wc webauthn.Credential
		if json.Unmarshal(c.Data, &wc) == nil && wc.Flags.UserVerified {
			return true
		}
	}
	return false
}

// rule returns the rule that tells if the factors of a flow are sufficient: the
// rule of the flow type, else the rule of a sign-in.
func (k flowKind) rule() func(a *authState, m *identityMethods) bool {
	if k.satisfied != nil {
		return k.satisfied
	}
	return signInSatisfied
}

// canReach tells if the methods of offer can satisfy the rule of the flow type,
// with the factors of the flow. The test adds one factor of each offered method. A
// passkey or a security key counts with user verification if a WebAuthn credential
// of the identity did user verification before (canVerify). A rule never gets
// weaker with more factors. Thus the test with all offered methods is sufficient.
func (o *op) canReach(m *identityMethods, offer []string) bool {
	if len(offer) == 0 {
		return false
	}
	// The trial has only the factors of the identity of the flow (authState.of).
	trial := o.own()
	uv := canVerify(m)
	for _, method := range offer {
		f := factor{Method: method, AMR: []string{"otp"}, At: o.now, IdentityID: o.d.IdentityID}
		if isWebAuthn(method) {
			f.AMR, f.UserVerified = webAuthnAMR(uv), uv
		}
		trial.add(f)
	}
	return flowKinds[o.f.Type].rule()(&trial, m)
}

// satisfied tells if the factors of the identity of the flow satisfy the rule of the
// flow type (flowKind.rule). A factor of a different identity, or a factor of an
// earlier release without an identity, does not count (authState.of).
func (o *op) satisfied(m *identityMethods) bool {
	own := o.own()
	return flowKinds[o.f.Type].rule()(&own, m)
}

// reauthenticate records the factors of the flow as a new authentication of the
// session s: the time, the methods, the AMR values and the ACR value. Only the
// factors of the flow can raise the ACR value. The person possibly used the earlier
// factors of the session a long time before. If keepLevel is true, the ACR value
// never goes down. Else the session gets the ACR value and the AMR values of the new
// factors only. The AMR value "mfa" comes from the session, or from factors of the
// flow that give AAL2 when the session then has two or more methods. The session
// must belong to the identity of the flow, and only the factors of that identity
// count (authState.of). Else the session does not change (sessionRefused). The
// rule of the flow (op.satisfied) uses the same factors.
func (o *op) reauthenticate(s *store.Session, keepLevel bool) error {
	if s.IdentityID != o.d.IdentityID {
		return o.sessionRefused("reauthenticate")
	}
	auth := o.d.Auth.of(s.IdentityID)
	if !auth.authenticated() {
		return o.sessionRefused("reauthenticate")
	}
	methods := append([]string{}, s.Methods...)
	for _, m := range auth.methods() {
		methods = appendNew(methods, m)
	}
	var amr []string
	if keepLevel {
		amr = append(amr, s.AMR...)
	}
	for _, v := range auth.amr() {
		amr = appendNew(amr, v)
	}
	acr := auth.acr()
	if acr == session.AAL2 && len(methods) >= 2 {
		amr = appendNew(amr, "mfa")
	}
	if keepLevel && s.ACR == session.AAL2 {
		acr = session.AAL2
	}
	return o.e.d.Sessions.Reauthenticate(o.ctx, o.q, o.t, s, amr, acr, methods)
}
