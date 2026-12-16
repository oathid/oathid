package flow

// The flow objects of the contract test vectors (api/vectors/flows.json). The
// program scripts/vectors writes them. They come from the builders of the steps and
// from render, thus they show the nodes that the server sends. The values are fixed:
// two runs give the same result. The server does not use this file.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/store"
)

// ContractSample is one flow object of the contract test vectors.
type ContractSample struct {
	// ID is the ID of the vector, for example "sign_in.native.identifier".
	ID string
	// Description tells what the vector shows.
	Description string
	// Status is the HTTP status of the response.
	Status int
	// Flow is the response body, in the Flow schema of api/openapi/flow.yaml.
	Flow json.RawMessage
}

// The fixed values of the samples.
const (
	sampleIdentityID = "idn_01KCQ0Z4G8V6M3T9R2B7N5W1XE"
	sampleClientID   = "cli_sample"
	sampleEmail      = "ada@example.com"
	samplePhone      = "+442079460000"
	sampleFlowToken  = "c2FtcGxlLWZsb3ctdG9rZW4tMDAwMDAwMDAwMDAwMDA"
	sampleCSRFToken  = "c2FtcGxlLWNzcmYtdG9rZW4tMDAx"
	sampleSessionID  = "ses_01KCQ0Z4G8V6M3T9R2B7N5W1XF"
	sampleReturnTo   = "http://localhost:3000/account"
	// sampleNativeReturn is the return URI of a native flow with connections: a
	// redirect URI of the client with a private-use scheme.
	sampleNativeReturn = "dev.oathid.sample:/callback"
	// sampleStart is the start value of the redirect nodes of a native flow.
	sampleStart = "c2FtcGxlLXN0YXJ0LXZhbHVlLTAwMDAwMDAwMDAwMDA"
)

// sampleConnections are the connections of the samples: a preset and a SAML 2.0
// connection.
var sampleConnections = []*store.Connection{
	{ID: "con_01KCQ0Z4G8V6M3T9R2B7N5W1XN", Type: "oidc", Preset: func() *string { p := "google"; return &p }(), Name: "Google"},
	{ID: "con_01KCQ0Z4G8V6M3T9R2B7N5W1XP", Type: "saml", Name: "Example Corp"},
}

// sampleCreated is the creation time of each sample flow.
var sampleCreated = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

// sampleTenant is the tenant of the samples: the development tenant of --seed-dev.
var sampleTenant = &store.Tenant{
	ID: "ten_01KCQ0Z4G8V6M3T9R2B7N5W1XA", Slug: "default", Name: "OathID",
	Issuer: "http://localhost:8000", UIURL: "http://localhost:3000",
}

// sampleBytes returns n fixed bytes that start with the value seed.
func sampleBytes(seed byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return b
}

// sampleOptions are the passkey options of the samples, from the functions of the
// server. Only the challenges are fixed.
type sampleOptions struct {
	get, getFor, create, createKey json.RawMessage
}

// fixRequestChallenge replaces the challenge of the request options with a fixed
// value.
func fixRequestChallenge(raw json.RawMessage, seed byte) (json.RawMessage, error) {
	var o protocol.PublicKeyCredentialRequestOptions
	if err := json.Unmarshal(raw, &o); err != nil {
		return nil, err
	}
	o.Challenge = sampleBytes(seed, 32)
	return json.Marshal(o)
}

// fixCreationChallenge replaces the challenge of the creation options with a fixed
// value.
func fixCreationChallenge(raw json.RawMessage, seed byte) (json.RawMessage, error) {
	var o protocol.PublicKeyCredentialCreationOptions
	if err := json.Unmarshal(raw, &o); err != nil {
		return nil, err
	}
	o.Challenge = sampleBytes(seed, 32)
	return json.Marshal(o)
}

// sampleCredentials returns the WebAuthn credentials of the sample identity: one
// passkey and one security key.
func sampleCredentials() ([]*store.Credential, error) {
	var out []*store.Credential
	for i, c := range []struct {
		id, typ    string
		transports []protocol.AuthenticatorTransport
	}{
		{"crd_01KCQ0Z4G8V6M3T9R2B7N5W1XG", store.CredentialPasskey, []protocol.AuthenticatorTransport{protocol.Internal, protocol.Hybrid}},
		{"crd_01KCQ0Z4G8V6M3T9R2B7N5W1XH", store.CredentialSecurityKey, []protocol.AuthenticatorTransport{protocol.USB, protocol.NFC}},
	} {
		wc := webauthn.Credential{ID: sampleBytes(byte(0x40+16*i), 16), Transport: c.transports}
		data, err := json.Marshal(wc)
		if err != nil {
			return nil, err
		}
		used := sampleCreated.Add(-time.Hour)
		out = append(out, &store.Credential{
			TenantID: sampleTenant.ID, ID: c.id, IdentityID: sampleIdentityID, Type: c.typ,
			WebAuthnID: wc.ID, Data: data, CreatedAt: sampleCreated.AddDate(0, -1, 0), LastUsedAt: &used,
		})
	}
	return out, nil
}

// newSampleOptions makes the passkey options with the functions of the server.
func newSampleOptions(e *Engine, creds []*store.Credential) (*sampleOptions, error) {
	o := &sampleOptions{}
	d := &flowData{IdentityID: sampleIdentityID, Identifier: sampleEmail, Def: store.FlowDefinitionDoc{Methods: allMethods}}
	if err := e.beginLogin(sampleTenant, d); err != nil {
		return nil, err
	}
	get, err := fixRequestChallenge(d.PasskeyGetOptions, 0x10)
	if err != nil {
		return nil, err
	}
	o.get = get
	if err := e.beginLoginFor(sampleTenant, d, creds); err != nil {
		return nil, err
	}
	if o.getFor, err = fixRequestChallenge(d.PasskeyGetOptions, 0x20); err != nil {
		return nil, err
	}
	if err := e.beginSettingsRegistration(sampleTenant, d, creds); err != nil {
		return nil, err
	}
	if o.create, err = fixCreationChallenge(d.PasskeyCreateOptions, 0x30); err != nil {
		return nil, err
	}
	if o.createKey, err = fixCreationChallenge(d.SecurityKeyCreateOptions, 0x50); err != nil {
		return nil, err
	}
	return o, nil
}

// sampleSpec gives one sample.
type sampleSpec struct {
	id, desc  string
	typ, mode string
	// step is the current step. An empty step gives a flow without a step.
	step string
	// state is the state of the flow. The default is active.
	state string
	// status is the HTTP status. The default is 200.
	status int
	// start tells that the sample is the response of startFlow: the status 201
	// and, in native mode, the flow token.
	start bool
	// returnTo is the return_to of a native flow, or empty.
	returnTo string
	// data changes the flow data before the render.
	data func(d *flowData)
	// view sets the data of the view functions, after data.
	view func(f *store.Flow, d *flowData)
	// fb holds the messages of the response.
	fb *feedback
	// result is the result of a completed flow.
	result map[string]any
}

// render makes the sample of the spec.
func (s sampleSpec) render() (ContractSample, error) {
	f := &store.Flow{
		TenantID: sampleTenant.ID, ID: "flw_01KCQ0Z4G8V6M3T9R2B7N5W1XC", Type: s.typ, Mode: s.mode,
		State: stateActive, ClientID: sampleClientID, CreatedAt: sampleCreated,
		ExpiresAt: sampleCreated.Add(15 * time.Minute),
	}
	if s.state != "" {
		f.State = s.state
	}
	if s.step != "" {
		step := s.step
		f.Step = &step
	}
	if s.mode == modeBrowser {
		csrf, to := sampleCSRFToken, sampleReturnTo
		f.CSRFToken, f.ReturnTo = &csrf, &to
	}
	if s.returnTo != "" {
		to := s.returnTo
		f.ReturnTo = &to
	}
	if s.result != nil {
		raw, err := json.Marshal(s.result)
		if err != nil {
			return ContractSample{}, err
		}
		f.Result = raw
	}
	d := &flowData{
		Def:        store.FlowDefinitionDoc{Enabled: true, Methods: []string{methodPasskey, methodEmailCode}},
		Locale:     "en",
		Identifier: sampleEmail, IdentityID: sampleIdentityID,
	}
	if s.data != nil {
		s.data(d)
	}
	if s.view != nil {
		s.view(f, d)
	}
	resp := render(f, d, s.fb)
	status := http.StatusOK
	if s.start {
		status = http.StatusCreated
		if s.mode == modeNative {
			resp.FlowToken = sampleFlowToken
		}
	}
	if s.status != 0 {
		status = s.status
	}
	// The vectors keep the characters <, > and & as they are.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(resp); err != nil {
		return ContractSample{}, err
	}
	raw := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	return ContractSample{ID: s.id, Description: s.desc, Status: status, Flow: raw}, nil
}

// allMethods are the methods of a flow definition with all second factors.
var allMethods = []string{methodPasskey, methodEmailCode, methodSecurityKey, methodTOTP, methodRecoveryCode}

// ContractSamples returns the flow objects of the contract test vectors: each step
// of each flow type, and the completed and ended flows.
func ContractSamples() ([]ContractSample, error) {
	e := New(Deps{})
	creds, err := sampleCredentials()
	if err != nil {
		return nil, err
	}
	opts, err := newSampleOptions(e, creds)
	if err != nil {
		return nil, fmt.Errorf("flow: passkey options of the samples: %w", err)
	}
	totpSrc, totpKey, err := totpImage(sampleTenant, sampleEmail, sampleBytes(0x60, totpSecretSize))
	if err != nil {
		return nil, err
	}
	recovery, err := json.Marshal(recoveryData{Codes: []recoveryEntry{
		{Hash: sampleBytes(0x70, 32)}, {Hash: sampleBytes(0x90, 32)}, {Hash: sampleBytes(0xb0, 32), UsedAt: &sampleCreated},
	}})
	if err != nil {
		return nil, err
	}
	totpName := "Phone"
	settingsCreds := append([]*store.Credential{}, creds...)
	settingsCreds = append(settingsCreds,
		&store.Credential{ID: "crd_01KCQ0Z4G8V6M3T9R2B7N5W1XJ", Type: store.CredentialTOTP, Name: &totpName, CreatedAt: sampleCreated.AddDate(0, 0, -7)},
		&store.Credential{ID: "crd_01KCQ0Z4G8V6M3T9R2B7N5W1XK", Type: store.CredentialRecoveryCodes, Data: recovery, CreatedAt: sampleCreated.AddDate(0, 0, -7)},
	)
	consents := []*store.Consent{{
		ClientID: "cli_partner", ClientName: "Partner shop", Scopes: []string{"openid", "email"},
		GrantedAt: sampleCreated.AddDate(0, 0, -3),
	}}

	signInGet := func(d *flowData) { d.PasskeyGetOptions = opts.get }
	enroll := func(d *flowData) { d.PasskeyCreateOptions = opts.create }
	choice := func(d *flowData) {
		d.Def.Methods = allMethods
		d.Offer = []string{methodPasskey, methodTOTP, methodEmailCode, methodRecoveryCode}
		d.MFA = true
		d.PasskeyGetOptions = opts.getFor
	}
	settings := func(d *flowData) {
		d.Def.Methods = allMethods
		d.PasskeyCreateOptions, d.SecurityKeyCreateOptions = opts.create, opts.createKey
		d.settings = &settingsView{creds: settingsCreds, consents: consents, account: &accountView{
			profile:    []profileField{{prop: identity.Property{Name: "name", Type: "string"}, value: "Ada Lovelace"}},
			emailGroup: true, email: sampleEmail,
		}}
	}
	// heldChoice is the step second_factor after a code to an unverified identifier
	// (proof.go): the first factors of the identity, also the password.
	heldChoice := func(d *flowData) {
		d.Def.Methods = []string{methodPasskey, methodEmailCode, methodPassword}
		d.Offer = []string{methodPasskey, methodEmailCode, methodPassword}
		d.PasskeyGetOptions = opts.getFor
		d.HeldProof = &heldProof{Type: identity.TypeEmail, Value: sampleEmail}
	}
	recoveryMethods := func(d *flowData) { d.Def.Methods = []string{methodEmailCode, methodRecoveryCode} }
	withPassword := func(d *flowData) {
		d.Def.Methods = []string{methodPasskey, methodEmailCode, methodPassword}
		d.PasskeyGetOptions = opts.get
	}
	registrationWithPassword := func(d *flowData) {
		d.Def.Methods = []string{methodEmailCode, methodPassword}
		d.IdentityID = ""
	}
	settingsWithPassword := func(d *flowData) {
		settings(d)
		pw := &store.Credential{ID: "crd_01KCQ0Z4G8V6M3T9R2B7N5W1XN", Type: store.CredentialPassword, CreatedAt: sampleCreated.AddDate(0, 0, -10)}
		d.settings.creds = append([]*store.Credential{pw}, d.settings.creds...)
		d.settings.password = true
	}
	withLinks := func(d *flowData) {
		d.Def.Methods = []string{methodPasskey, methodEmailCode, methodMagicLink}
		d.PasskeyGetOptions = opts.get
	}
	linkSent := func(d *flowData) {
		withLinks(d)
		d.PasskeyGetOptions, d.LinkChosen = nil, true
	}
	codeResult := map[string]any{"type": "authorization_code", "code": "Y29kZS1zYW1wbGUtMDAx", "state": "af0ifjsldkj"}
	// The redirect nodes of the connections (issue #36).
	native := func(d *flowData) {
		signInGet(d)
		d.Native = &NativeAuth{CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", CodeChallengeMethod: "S256", Scope: "openid"}
		d.NativeStart = sampleStart
	}
	connectionNodes := func(cs ...*store.Connection) func(f *store.Flow, d *flowData) {
		return func(f *store.Flow, d *flowData) {
			for _, c := range cs {
				d.connections = append(d.connections, nodeOf(sampleTenant, f, d, c))
			}
		}
	}
	withSMS := func(d *flowData) {
		d.Def.Methods = []string{methodPasskey, methodEmailCode, methodSMSCode}
		d.PasskeyGetOptions = opts.get
	}
	smsOnly := func(d *flowData) {
		d.Def.Methods = []string{methodSMSCode}
		d.IdentityID = ""
	}
	smsCode := func(d *flowData) {
		d.Def.Methods = []string{methodPasskey, methodEmailCode, methodSMSCode}
		d.setIdentifier(identity.TypePhone, samplePhone)
	}
	// The account linking (issue #39).
	linkable := func(d *flowData) {
		d.Linkable = &linkableAccount{ConnectionID: sampleConnections[0].ID, Name: sampleConnections[0].Name,
			Subject: "sample-subject", Account: sampleEmail, IdentityID: sampleIdentityID}
	}
	linkCred := &store.Credential{ID: "crd_01KCQ0Z4G8V6M3T9R2B7N5W1XQ", Type: store.CredentialConnection,
		Data: json.RawMessage(`{"connection_id":"` + sampleConnections[0].ID + `"}`), CreatedAt: sampleCreated.AddDate(0, 0, -2)}

	specs := []sampleSpec{
		// sign_in
		{id: "sign_in.native.identifier", desc: "The start response of a native sign-in: the identifier, a passkey with conditional mediation and the email code. It has the flow token.",
			typ: typeSignIn, mode: modeNative, step: stepIdentifier, start: true, data: signInGet},
		{id: "sign_in.browser.identifier", desc: "The start response of a browser sign-in. It has the CSRF token and no flow token.",
			typ: typeSignIn, mode: modeBrowser, step: stepIdentifier, start: true, data: signInGet},
		{id: "sign_in.native.code", desc: "The email code step, with the masked address in the context of the text node.",
			typ: typeSignIn, mode: modeNative, step: stepCode},
		{id: "sign_in.native.code.invalid", desc: "A submit with an incorrect code: status 400 with the flow, and the message on the node code.",
			typ: typeSignIn, mode: modeNative, step: stepCode, status: http.StatusBadRequest,
			fb: &feedback{nodes: map[string][]message{"code": {msgCodeInvalid}}}},
		{id: "sign_in.native.code.resend_wait", desc: "A resend during the wait for the identifier: a step message with the minutes in its context.",
			typ: typeSignIn, mode: modeNative, step: stepCode, status: http.StatusBadRequest,
			fb: &feedback{step: []message{msgResendWait(4)}}},
		{id: "sign_in.native.passkey_enroll", desc: "The offer of a new passkey after the sign-in, with the creation options.",
			typ: typeSignIn, mode: modeNative, step: stepPasskeyEnroll, data: enroll},
		{id: "sign_in.native.second_factor", desc: "The second factor: four methods, each in its own group.",
			typ: typeSignIn, mode: modeNative, step: stepSecondFactor, data: choice},
		{id: "sign_in.native.second_factor.held", desc: "The step second_factor after a code to an unverified identifier from an import: the code is not a factor, and the step offers the first factors of the identity, also the password.",
			typ: typeSignIn, mode: modeNative, step: stepSecondFactor, data: heldChoice},
		{id: "sign_in.native.second_factor.unavailable", desc: "No method gives the requested acr value: only the text node and the cancel button.",
			typ: typeSignIn, mode: modeNative, step: stepSecondFactor, data: func(d *flowData) { d.Def.Methods = allMethods }},
		{id: "sign_in.native.recovery_code", desc: "The input of a recovery code.",
			typ: typeSignIn, mode: modeNative, step: stepRecoveryCode, data: choice},
		{id: "sign_in.browser.consent", desc: "The consent of a client without the first-party flag: one text node for each scope.",
			typ: typeSignIn, mode: modeBrowser, step: stepConsent, data: func(d *flowData) {
				d.Consent = &ConsentRequest{ClientName: "Partner shop", Scopes: []string{"openid", "email", "offline_access"}}
			}},
		{id: "sign_in.native.profile", desc: "The profile step: one input for each necessary trait of the identity schema that the identity does not have. A string trait gives text, and an integer trait gives text with inputmode numeric.",
			typ: typeSignIn, mode: modeNative, step: stepProfile, data: func(d *flowData) {
				d.profileView = &profileView{fields: []identity.Property{
					{Name: "name", Type: "string", Required: true},
					{Name: "customer_number", Type: "integer", Title: "Customer number", Required: true},
				}}
			}},
		{id: "sign_in.native.completed", desc: "A completed native sign-in: the result authorization_code.",
			typ: typeSignIn, mode: modeNative, state: stateCompleted, result: codeResult},
		{id: "sign_in.browser.completed", desc: "A completed browser sign-in: the result session.",
			typ: typeSignIn, mode: modeBrowser, state: stateCompleted,
			result: map[string]any{"type": "session", "session_id": sampleSessionID, "redirect_to": sampleReturnTo}},
		{id: "sign_in.browser.completed.authorize", desc: "A completed sign-in of the authorize endpoint: the result redirect.",
			typ: typeSignIn, mode: modeBrowser, state: stateCompleted,
			result: map[string]any{"type": "redirect", "redirect_to": "http://localhost:8000/oauth2/authorize?request_id=arq_01KCQ0Z4G8V6M3T9R2B7N5W1XM"}},
		{id: "sign_in.native.failed", desc: "A failed flow, for example after a cancel: no step and no result.",
			typ: typeSignIn, mode: modeNative, state: stateFailed},
		{id: "sign_in.native.expired", desc: "An expired flow: no step and no result.",
			typ: typeSignIn, mode: modeNative, state: stateExpired},

		// registration
		{id: "registration.native.identifier", desc: "The start response of a registration: the identifier and the optional name.",
			typ: typeRegistration, mode: modeNative, step: stepIdentifier, start: true},
		{id: "registration.native.code", desc: "The email code step of a registration.",
			typ: typeRegistration, mode: modeNative, step: stepCode},
		{id: "registration.native.passkey_enroll", desc: "The offer of a passkey after a registration.",
			typ: typeRegistration, mode: modeNative, step: stepPasskeyEnroll, data: enroll},

		// verification
		{id: "verification.native.identifier", desc: "The start response of a verification of an email address.",
			typ: typeVerification, mode: modeNative, step: stepIdentifier, start: true},
		{id: "verification.native.code", desc: "The email code step of a verification.",
			typ: typeVerification, mode: modeNative, step: stepCode},
		{id: "verification.native.completed", desc: "A completed verification in native mode: the result redirect with redirect_to null.",
			typ: typeVerification, mode: modeNative, state: stateCompleted, result: map[string]any{"type": "redirect", "redirect_to": nil}},

		// recovery
		{id: "recovery.native.identifier", desc: "The start response of a recovery: the email code and the recovery code.",
			typ: typeRecovery, mode: modeNative, step: stepIdentifier, start: true, data: recoveryMethods},
		{id: "recovery.native.code", desc: "The email code step of a recovery.",
			typ: typeRecovery, mode: modeNative, step: stepCode, data: recoveryMethods},
		{id: "recovery.native.recovery_code", desc: "The input of a recovery code in a recovery.",
			typ: typeRecovery, mode: modeNative, step: stepRecoveryCode, data: recoveryMethods},
		{id: "recovery.native.second_factor", desc: "The second factor after the email code of a recovery.",
			typ: typeRecovery, mode: modeNative, step: stepSecondFactor, data: choice},
		{id: "recovery.native.passkey_enroll", desc: "The offer of a new passkey after a recovery.",
			typ: typeRecovery, mode: modeNative, step: stepPasskeyEnroll, data: enroll},

		// settings
		{id: "settings.native.settings", desc: "The start response of a settings flow: all groups, with the credentials, the consents and the creation options.",
			typ: typeSettings, mode: modeNative, step: stepSettings, start: true, data: settings},
		{id: "settings.native.settings.saved", desc: "The settings step after a change: a step message of the type success.",
			typ: typeSettings, mode: modeNative, step: stepSettings, data: settings,
			fb: &feedback{step: []message{msgProfileSaved}}},
		{id: "settings.native.step_up", desc: "A recent authentication before a change of a credential.",
			typ: typeSettings, mode: modeNative, step: stepStepUp, data: choice},
		{id: "settings.native.totp_enroll", desc: "The new authenticator app: an image node with the QR code and the key as text.",
			typ: typeSettings, mode: modeNative, step: stepTOTPEnroll, data: func(d *flowData) {
				d.totpView = &totpView{src: totpSrc, secret: totpKey}
			}},
		{id: "settings.native.recovery_codes", desc: "The new recovery codes: a text node with the codes in values.",
			typ: typeSettings, mode: modeNative, step: stepRecoveryCodes, data: func(d *flowData) {
				d.newCodes = []string{"4F7K-2M9Q", "8XRT-6WBN", "J3HD-5PZC", "N2VL-7GQS", "R6YE-4TKA", "W9CM-3FUD"}
			}},
		{id: "settings.native.delete_account", desc: "The confirmation of the account deletion: a required checkbox.",
			typ: typeSettings, mode: modeNative, step: stepDeleteAccount},
		{id: "settings.native.code", desc: "The code to a new email address, with the cancel button.",
			typ: typeSettings, mode: modeNative, step: stepCode, data: func(d *flowData) {
				d.EmailChange = &emailChange{Email: "ada.lovelace@example.org", Sends: 1}
			}},
		{id: "settings.native.completed", desc: "A completed settings flow in native mode: the result redirect with redirect_to null.",
			typ: typeSettings, mode: modeNative, state: stateCompleted, result: map[string]any{"type": "redirect", "redirect_to": nil}},
		{id: "settings.native.deleted", desc: "The account deletion: the result signed_out.",
			typ: typeSettings, mode: modeNative, state: stateCompleted, result: map[string]any{"type": "signed_out", "redirect_to": nil}},

		// step_up
		{id: "step_up.native.step_up", desc: "The start response of a step-up flow: the methods of the identity and the cancel button.",
			typ: typeStepUp, mode: modeNative, step: stepStepUp, start: true, data: choice},
		{id: "step_up.native.code", desc: "The email code step of a step-up flow, with the cancel button.",
			typ: typeStepUp, mode: modeNative, step: stepCode},
		{id: "step_up.native.recovery_code", desc: "The input of a recovery code in a step-up flow.",
			typ: typeStepUp, mode: modeNative, step: stepRecoveryCode, data: choice},
		{id: "step_up.native.completed", desc: "A completed step-up flow: the result authorization_code with the new tokens.",
			typ: typeStepUp, mode: modeNative, state: stateCompleted, result: codeResult},

		// logout
		{id: "logout.browser.logout", desc: "The confirmation of a sign-out that the end session endpoint started. Browser mode only.",
			typ: typeLogout, mode: modeBrowser, step: stepLogout, start: true, data: func(d *flowData) {
				d.Logout = &logoutData{ClientName: "Partner shop"}
			}},
		{id: "logout.browser.completed", desc: "A confirmed sign-out: the result signed_out.",
			typ: typeLogout, mode: modeBrowser, state: stateCompleted,
			result: map[string]any{"type": "signed_out", "redirect_to": "http://localhost:3000/signed-out"}},
		{id: "logout.browser.cancelled", desc: "A cancelled sign-out: the result redirect with redirect_to null. The session stays.",
			typ: typeLogout, mode: modeBrowser, state: stateCompleted, result: map[string]any{"type": "redirect", "redirect_to": nil}},

		// passwords
		{id: "sign_in.native.identifier.password", desc: "The identifier step of a tenant with passwords: the password button after the email code.",
			typ: typeSignIn, mode: modeNative, step: stepIdentifier, start: true, data: withPassword},
		{id: "sign_in.native.password", desc: "The password step: the identifier as a hidden input for password managers, and the password.",
			typ: typeSignIn, mode: modeNative, step: stepPassword},
		{id: "sign_in.native.password.invalid", desc: "An incorrect password: status 400 with the flow and a step message. An unknown identifier gets the same response.",
			typ: typeSignIn, mode: modeNative, step: stepPassword, status: http.StatusBadRequest,
			fb: &feedback{step: []message{msgPasswordInvalid}}},
		{id: "sign_in.native.password_create", desc: "The new password of a registration in the sign_in flow, after the code. The input has the length hint.",
			typ: typeSignIn, mode: modeNative, step: stepPasswordCreate, data: registrationWithPassword},
		{id: "sign_in.native.password_create.length", desc: "A new password with a length out of the range: the message on the node password, with min and max in its context.",
			typ: typeSignIn, mode: modeNative, step: stepPasswordCreate, data: registrationWithPassword, status: http.StatusBadRequest,
			fb: &feedback{nodes: map[string][]message{"password": {msgPasswordLength(store.DefaultPasswordMinLength)}}}},
		{id: "sign_in.native.password_create.breached", desc: "A new password from the list of breached passwords: the message on the node password.",
			typ: typeSignIn, mode: modeNative, step: stepPasswordCreate, data: registrationWithPassword, status: http.StatusBadRequest,
			fb: &feedback{nodes: map[string][]message{"password": {msgPasswordBreached}}}},
		{id: "registration.native.identifier.password", desc: "The start response of a registration with passwords: the button that registers with a password.",
			typ: typeRegistration, mode: modeNative, step: stepIdentifier, start: true, data: registrationWithPassword},
		{id: "registration.native.password_create", desc: "The new password of a registration, after the code to the new address.",
			typ: typeRegistration, mode: modeNative, step: stepPasswordCreate, data: registrationWithPassword},
		{id: "recovery.native.password_create", desc: "The password reset of a recovery, with the skip button.",
			typ: typeRecovery, mode: modeNative, step: stepPasswordCreate, data: recoveryMethods},
		{id: "settings.native.settings.password", desc: "The settings step of a tenant with passwords: the password group with the change and remove buttons.",
			typ: typeSettings, mode: modeNative, step: stepSettings, data: settingsWithPassword},
		{id: "settings.native.password_create", desc: "A new password after set_password or change_password, with the cancel button.",
			typ: typeSettings, mode: modeNative, step: stepPasswordCreate},
		{id: "settings.native.settings.password_saved", desc: "The settings step after a new password: the success message.",
			typ: typeSettings, mode: modeNative, step: stepSettings, data: settingsWithPassword,
			fb: &feedback{step: []message{msgPasswordSaved}}},

		// SMS codes
		{id: "sign_in.native.identifier.sms", desc: "The identifier step of a tenant with email codes and SMS codes: the input accepts an email address or a phone number, with a hint, and the SMS button follows the email button.",
			typ: typeSignIn, mode: modeNative, step: stepIdentifier, start: true, data: withSMS},
		{id: "sign_in.native.identifier.phone_country", desc: "A phone number of a region that is not in the tenant setting sms_countries: status 400 with the message on the node identifier.",
			typ: typeSignIn, mode: modeNative, step: stepIdentifier, data: withSMS, status: http.StatusBadRequest,
			fb: &feedback{nodes: map[string][]message{"identifier": {msgPhoneCountry}}}},
		{id: "sign_in.native.code.sms", desc: "The code step of an SMS code: the masked phone number in the context of the text node, with the country code and the last two digits only.",
			typ: typeSignIn, mode: modeNative, step: stepCode, data: smsCode},
		{id: "registration.native.identifier.sms", desc: "The start response of a registration with SMS codes only: an input of the type tel with the hint, and the SMS button.",
			typ: typeRegistration, mode: modeNative, step: stepIdentifier, start: true, data: smsOnly},

		// magic links
		{id: "sign_in.browser.identifier.magic_link", desc: "The identifier step of a tenant with sign-in links: the button magic_link after the email code. A native flow has the same button.",
			typ: typeSignIn, mode: modeBrowser, step: stepIdentifier, start: true, data: withLinks},
		{id: "sign_in.browser.code.magic_link", desc: "The code step after the button magic_link in browser mode: the email has a sign-in link and the code, and the text node uses info.link_sent. In native mode, the email has the code only, and the text node uses info.code_sent.",
			typ: typeSignIn, mode: modeBrowser, step: stepCode, data: linkSent},

		// connections
		{id: "sign_in.browser.identifier.connections", desc: "A browser sign-in with the method password and two connections: the password button, and a redirect node for each connection with its start URL.",
			typ: typeSignIn, mode: modeBrowser, step: stepIdentifier, start: true, data: withPassword, view: connectionNodes(sampleConnections...)},
		{id: "sign_in.native.identifier.connections", desc: "A native sign-in with return_to and two connections: the start URL of each redirect node has the query parameter start, with one value for the flow. The app opens the URL in the system browser.",
			typ: typeSignIn, mode: modeNative, step: stepIdentifier, start: true, returnTo: sampleNativeReturn, data: native,
			view: connectionNodes(sampleConnections...)},
		{id: "sign_in.native.connection_return", desc: "The step after the start URL in native mode: the app sends the one-time code of the return URI and the PKCE verifier in the hidden inputs.",
			typ: typeSignIn, mode: modeNative, step: stepConnectionReturn, returnTo: sampleNativeReturn, data: func(d *flowData) {
				d.Upstream = &upstreamState{ConnectionID: sampleConnections[0].ID, Name: sampleConnections[0].Name}
			}},
		{id: "sign_in.browser.connection", desc: "The domain routing: the email address has a domain of a connection. The UI opens the start URL of the redirect node without a click only in the response of the submit.",
			typ: typeSignIn, mode: modeBrowser, step: stepConnection, data: func(d *flowData) {
				d.PasskeyGetOptions = opts.get
				d.Routed = &routedConnection{ConnectionID: sampleConnections[1].ID, Name: sampleConnections[1].Name}
			}, view: connectionNodes(sampleConnections[1])},

		// account linking
		{id: "sign_in.browser.identifier.connection_link_hint", desc: "The identifier step after an upstream sign-in with the email address of an identity: the step message error.connection_account_exists and the text node connection_link_hint. After a sign-in with a method of the identity, the step link_connection follows.",
			typ: typeSignIn, mode: modeBrowser, step: stepIdentifier, data: func(d *flowData) {
				signInGet(d)
				linkable(d)
				d.Notice = []message{msgConnectionAccountExists(sampleConnections[0].Name)}
			}, view: connectionNodes(sampleConnections...)},
		{id: "sign_in.browser.link_connection", desc: "The link of a connection after a sign-in with a method of the identity: the text with the provider account, and the buttons link and skip.",
			typ: typeSignIn, mode: modeBrowser, step: stepLinkConnection, data: linkable},
		{id: "settings.browser.settings.connection_linked", desc: "The settings step after the callback of a link: the step message success.connection_linked. The group connection has the text and the remove button of the linked connection, and a redirect node link_connection for each other connection. A native settings flow has no redirect node link_connection.",
			typ: typeSettings, mode: modeBrowser, step: stepSettings, data: func(d *flowData) {
				settings(d)
				d.settings.creds = append(d.settings.creds, linkCred)
				d.settings.connectionNames = map[string]string{linkCred.ID: sampleConnections[0].Name}
				d.Notice = []message{msgConnectionLinked(sampleConnections[0].Name)}
			}, view: func(f *store.Flow, d *flowData) {
				d.connections = append(d.connections, nodeOf(sampleTenant, f, d, sampleConnections[1]))
			}},
	}
	out := make([]ContractSample, 0, len(specs))
	for _, s := range specs {
		cs, err := s.render()
		if err != nil {
			return nil, fmt.Errorf("flow: sample %s: %w", s.id, err)
		}
		out = append(out, cs)
	}
	return out, nil
}

// SessionFlowTypes returns the flow types that belong to the session that started
// them, in sorted sequence. Each request of such a flow must also send that
// session. The contract test vectors check their requests against this list.
func SessionFlowTypes() []string {
	var out []string
	for name, k := range flowKinds {
		if k.session {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}
