package flow

import (
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/device"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/session"
)

// factor is one authentication factor that the person completed in the flow.
type factor struct {
	// Method is the OathID method: email_code, passkey, security_key, totp,
	// recovery_code or password.
	Method string `json:"method"`
	// AMR are the RFC 8176 values of the factor.
	AMR []string `json:"amr"`
	// UserVerified tells that a WebAuthn authenticator did user verification.
	UserVerified bool `json:"user_verified,omitempty"`
	// At is the time of the factor.
	At time.Time `json:"at"`
	// IdentityID is the identity of the flow at the time of the factor. A factor of
	// an earlier release has no identity.
	IdentityID string `json:"identity_id,omitempty"`
}

// authState is the authentication state of a flow: the factors that the person
// completed and the level that the flow must get.
type authState struct {
	Factors []factor `json:"factors,omitempty"`
	// TargetACR is the ACR value that the flow must get, for example from the
	// acr_values parameter. An empty value means no requirement.
	TargetACR string `json:"target_acr,omitempty"`
	// ACRValues are the requested ACR values that OathID knows, in the sequence of
	// preference. The target is the first value that the person can get
	// (resolveTarget).
	ACRValues []string `json:"acr_values,omitempty"`
	// MinACR is the lowest target: the ACR value of the session of a step_up flow.
	MinACR string `json:"min_acr,omitempty"`
	// Resolved tells that resolveTarget set the target. The target then stays.
	Resolved bool `json:"resolved,omitempty"`
}

// add records a completed factor.
func (a *authState) add(f factor) { a.Factors = append(a.Factors, f) }

// methods returns the methods of the factors, each method one time, in the
// sequence of the factors.
func (a *authState) methods() []string {
	out := make([]string, 0, len(a.Factors))
	for _, f := range a.Factors {
		out = appendNew(out, f.Method)
	}
	return out
}

// did tells if the person completed a factor with the method.
func (a *authState) did(method string) bool {
	for _, f := range a.Factors {
		if f.Method == method {
			return true
		}
	}
	return false
}

// isEmail tells if the method proves the email address: an email code, or the
// sign-in link of an email code. The code and the link are one credential.
func isEmail(method string) bool { return method == methodEmailCode || method == methodMagicLink }

// didEmail tells if the person completed a factor that proves the email address.
func (a *authState) didEmail() bool { return a.did(methodEmailCode) || a.did(methodMagicLink) }

// multiFactor tells if the factors are two factors. Two different methods are two
// factors, with these exceptions. NIST SP 800-63B-4 does not accept email as an
// out-of-band authenticator. Thus a password or an SMS code with an email code is one
// factor level: AAL1, without "mfa" (record 0032). A sign-in link counts as an email
// code. An upstream sign-in gives AAL1 (record 0032, item 12), and the account at the
// provider often is the email account. Thus an upstream sign-in with a password, an
// email code or an SMS code is also one factor level. A password and an SMS code are
// two factors.
func (a *authState) multiFactor() bool {
	methods := a.methods()
	if len(methods) < 2 {
		return false
	}
	for _, m := range methods {
		if m != methodPassword && !isEmail(m) && m != methodSMSCode && m != methodConnection {
			return true
		}
	}
	return slices.Contains(methods, methodPassword) && slices.Contains(methods, methodSMSCode)
}

// amr returns the AMR values of the factors, each value one time, in the sequence of
// the factors. Two factors (multiFactor) add "mfa".
func (a *authState) amr() []string {
	var out []string
	for _, f := range a.Factors {
		for _, v := range f.AMR {
			out = appendNew(out, v)
		}
	}
	if a.multiFactor() {
		out = appendNew(out, "mfa")
	}
	return out
}

// acr returns the ACR value that the factors give: AAL2 for a passkey or a security
// key with user verification, or for two factors (multiFactor), else AAL1.
func (a *authState) acr() string {
	if a.multiFactor() {
		return session.AAL2
	}
	for _, f := range a.Factors {
		if isWebAuthn(f.Method) && f.UserVerified {
			return session.AAL2
		}
	}
	return session.AAL1
}

// meets tells if the factors give the ACR value want, or a higher value.
func (a *authState) meets(want string) bool {
	return want != session.AAL2 || a.acr() == session.AAL2
}

// appendNew appends v to list if list does not contain v.
func appendNew(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// webAuthnAMR returns the AMR values of a passkey or a security key.
func webAuthnAMR(userVerified bool) []string {
	if userVerified {
		return []string{"hwk", "user"}
	}
	return []string{"hwk"}
}

// authenticated tells if the person completed at least one factor.
func (a *authState) authenticated() bool { return len(a.Factors) > 0 }

// authenticatedAs tells if the person completed a factor of the identity identityID.
func (a *authState) authenticatedAs(identityID string) bool {
	of := a.of(identityID)
	return of.authenticated()
}

// of returns the authentication state with only the factors of the identity
// identityID. A factor of a different identity does not count. A factor of an
// earlier release has no identity, thus it also does not count. Each decision about
// a session and each value of a session use only the factors of its identity.
func (a *authState) of(identityID string) authState {
	out := *a
	out.Factors = nil
	if identityID == "" {
		return out
	}
	for _, f := range a.Factors {
		if f.IdentityID == identityID {
			out.Factors = append(out.Factors, f)
		}
	}
	return out
}

// errNoFactorOfIdentity is the cause of a refused session (sessionRefused).
var errNoFactorOfIdentity = errors.New("flow: no factor of the identity of the session")

// sessionRefused logs a refused session at info level and returns the error
// flow_not_active. The flow has no factor of the identity of the session. The log
// has no identity data and no credential data. The error rolls back the
// transaction of the submit, thus no session is made or changed.
func (o *op) sessionRefused(operation string) error {
	step := ""
	if o.f.Step != nil {
		step = *o.f.Step
	}
	slog.InfoContext(o.ctx, "session refused", "tenant", o.t.ID, "flow", o.f.ID, "flow_type", o.f.Type, "step", step,
		"operation", operation, "err", errNoFactorOfIdentity)
	return httpx.E(httpx.ErrFlowNotActive, "")
}

// own returns the authentication state with only the factors of the identity of the
// flow (authState.of).
func (o *op) own() authState { return o.d.Auth.of(o.d.IdentityID) }

// withFactorsOf calls fn with only the factors of the identity identityID in the
// state of the flow (authState.of). After fn, the state has all factors again.
func (o *op) withFactorsOf(identityID string, fn func() bool) bool {
	saved := o.d.Auth.Factors
	defer func() { o.d.Auth.Factors = saved }()
	o.d.Auth.Factors = o.d.Auth.of(identityID).Factors
	return fn()
}

// addFactor records a completed factor of the flow.
func (o *op) addFactor(method string, amr []string, userVerified bool) {
	o.d.Auth.add(factor{Method: method, AMR: amr, UserVerified: userVerified, At: o.now, IdentityID: o.d.IdentityID})
	own := o.own()
	o.d.Methods = own.methods()
	o.dirty = true
}

// authenticate makes the session of the identity identityID from the factors of
// that identity (authState.of). Without a factor of the identity, it makes no
// session (sessionRefused).
func (o *op) authenticate(identityID string) error {
	auth := o.d.Auth.of(identityID)
	if !auth.authenticated() {
		return o.sessionRefused("create")
	}
	s, token, err := o.e.d.Sessions.Create(o.ctx, o.q, o.t, session.CreateParams{
		IdentityID: identityID, AMR: auth.amr(), ACR: auth.acr(), Methods: auth.methods(),
		ClientID: o.f.ClientID, IP: o.ip, UserAgent: o.r.UserAgent(),
	})
	if err != nil {
		return err
	}
	o.d.SessionID = s.ID
	o.sess = s
	if o.f.Mode == modeBrowser {
		o.token = token
		// Each sign-in in browser mode gives the browser a device cookie of the
		// identity (issue #142).
		dev, value, err := device.Issue(o.ctx, o.q, o.r, o.t, identityID, o.now)
		if err != nil {
			return err
		}
		o.deviceCookie, o.deviceExpires = value, dev.ExpiresAt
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
		// The code gives the session to the app. The flow must have a factor of the
		// identity of the session.
		if !d.Auth.authenticatedAs(s.IdentityID) {
			return nil, o.sessionRefused("native code")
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
	// A flow of the authorize endpoint for a client without the first-party flag
	// shows the consent step before it completes.
	if asked, err := o.askConsent(); asked || err != nil {
		return err
	}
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
	d.CodeHash, d.PasskeyGet, d.PasskeyCreate, d.Pending, d.TOTPEnroll = nil, nil, nil, nil, nil
	d.SecurityKeyCreate, d.Upstream, d.UpstreamAccount, d.Notice, d.Linkable = nil, nil, nil, nil, nil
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
