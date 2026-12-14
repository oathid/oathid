package flow

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/session"
)

// factor is one authentication factor that the person completed in the flow.
type factor struct {
	// Method is the OathID method: email_code or passkey.
	Method string `json:"method"`
	// AMR are the RFC 8176 values of the factor.
	AMR []string `json:"amr"`
	// UserVerified tells that a WebAuthn authenticator did user verification.
	UserVerified bool `json:"user_verified,omitempty"`
	// At is the time of the factor.
	At time.Time `json:"at"`
}

// authState is the authentication state of a flow: the factors that the person
// completed and the level that the flow must get.
type authState struct {
	Factors []factor `json:"factors,omitempty"`
	// TargetACR is the ACR value that the flow must get, for example from the
	// acr_values parameter. An empty value means no requirement.
	TargetACR string `json:"target_acr,omitempty"`
}

// add records a completed factor.
func (a *authState) add(f factor) { a.Factors = append(a.Factors, f) }

// methods returns the methods of the factors in the sequence of the factors.
func (a *authState) methods() []string {
	out := make([]string, 0, len(a.Factors))
	for _, f := range a.Factors {
		out = append(out, f.Method)
	}
	return out
}

// amr returns the AMR values of the factors, each value one time, in the sequence of
// the factors.
func (a *authState) amr() []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range a.Factors {
		for _, v := range f.AMR {
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	return out
}

// acr returns the ACR value that the factors give: AAL2 for a passkey with user
// verification, else AAL1.
func (a *authState) acr() string {
	for _, f := range a.Factors {
		if f.Method == methodPasskey && f.UserVerified {
			return session.AAL2
		}
	}
	return session.AAL1
}

// authenticated tells if the person completed at least one factor.
func (a *authState) authenticated() bool { return len(a.Factors) > 0 }

// addFactor records a completed factor of the flow.
func (o *op) addFactor(method string, amr []string, userVerified bool) {
	o.d.Auth.add(factor{Method: method, AMR: amr, UserVerified: userVerified, At: o.now})
	o.d.Methods = o.d.Auth.methods()
	o.dirty = true
}

// authenticate makes the session of the flow from its authentication state.
func (o *op) authenticate(identityID string) error {
	if !o.d.Auth.authenticated() {
		return errors.New("flow: no authentication factor")
	}
	s, token, err := o.e.d.Sessions.Create(o.ctx, o.q, o.t, session.CreateParams{
		IdentityID: identityID, AMR: o.d.Auth.amr(), ACR: o.d.Auth.acr(), ClientID: o.f.ClientID, IP: o.ip, UserAgent: o.r.UserAgent(),
	})
	if err != nil {
		return err
	}
	o.d.SessionID = s.ID
	o.sess = s
	if o.f.Mode == modeBrowser {
		o.token = token
	}
	o.dirty = true
	return nil
}

// defaultResult returns the result of a completed sign-in: an authorization code in
// native mode, a redirect for the authorize endpoint, else the session.
func defaultResult(o *op) (any, error) {
	f, d := o.f, o.d
	switch {
	case f.Mode == modeNative:
		if o.e.codes == nil {
			return nil, errors.New("flow: no code issuer")
		}
		if d.Native == nil {
			return nil, errors.New("flow: native flow without OAuth values")
		}
		s := o.sess
		if s == nil {
			var err error
			if s, err = o.q.GetSession(o.ctx, o.t.ID, d.SessionID); err != nil {
				return nil, err
			}
		}
		c, err := o.q.GetClient(o.ctx, o.t.ID, f.ClientID)
		if err != nil {
			return nil, err
		}
		code, err := o.e.codes.IssueNativeCode(o.ctx, o.q, o.t, c, s, *d.Native)
		if err != nil {
			return nil, err
		}
		return map[string]any{"type": "authorization_code", "code": code, "state": nilIfEmpty(d.Native.State)}, nil
	case d.Authorize:
		return map[string]any{"type": "redirect", "redirect_to": f.ReturnTo}, nil
	default:
		return map[string]any{"type": "session", "session_id": d.SessionID, "redirect_to": f.ReturnTo}, nil
	}
}

// complete sets the result of the flow and writes the audit event and the
// oathid.flow.completed event.
func (o *op) complete() error {
	f, d := o.f, o.d
	resultOf := defaultResult
	if k, ok := flowKinds[f.Type]; ok && k.result != nil {
		resultOf = k.result
	}
	result, err := resultOf(o)
	if err != nil {
		return err
	}
	b, err := json.Marshal(result)
	if err != nil {
		return err
	}
	f.Result = b
	f.State, f.Step = stateCompleted, nil
	d.CodeHash, d.PasskeyGet, d.PasskeyCreate = nil, nil, nil
	o.dirty = true
	if err := audit.Write(o.ctx, o.q, o.t.ID, audit.Entry{
		Action: "flow.completed", TargetType: "flow", TargetID: f.ID,
		Details: map[string]any{
			"flow_type": f.Type, "mode": f.Mode, "identity_id": nilIfEmpty(d.IdentityID),
			"registered": d.Registered, "methods": flowEventData(f, d, "")["methods"],
		},
	}); err != nil {
		return err
	}
	return events.Emit(o.ctx, o.q, o.t.ID, events.FlowCompleted, d.IdentityID, flowEventData(f, d, ""))
}
