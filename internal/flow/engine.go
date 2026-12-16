// Package flow runs each flow as a state machine of steps. It keeps the flow state
// in PostgreSQL and returns the current step as UI nodes.
package flow

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/connectors"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/i18n"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/password"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
	"github.com/oathid/oathid/internal/upstream"
)

// NativeAuth holds the OAuth values of a native flow.
type NativeAuth struct {
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
	Scope               string `json:"scope"`
	State               string `json:"state,omitempty"`
	Nonce               string `json:"nonce,omitempty"`
	RedirectURI         string `json:"redirect_uri,omitempty"`
}

// CodeIssuer issues an authorization code at the end of a native flow. The oidc
// module implements it.
type CodeIssuer interface {
	IssueNativeCode(ctx context.Context, q *store.Q, t *store.Tenant, c *store.Client, s *store.Session, a NativeAuth) (string, error)
}

// Deps are the dependencies of the engine.
type Deps struct {
	Store    *store.Store
	Tenants  *tenant.Resolver
	Sessions *session.Manager
	Keys     *keys.Manager
	Risk     *risk.Engine
	Hooks    *hooks.Client
	// Breached is the check of new passwords against a list of breached passwords.
	// Nil: no list (password.NoList).
	Breached password.BreachedChecker
	// Connectors keeps the instances of the social provider modules of the
	// connections. Nil: a new set.
	Connectors *connectors.Set
	// Upstream is the HTTP client for the calls to the providers of the
	// connections (upstream.NewClient). Nil: a client without allowed networks.
	Upstream *http.Client
	// Dev is the dev role. Only the dev role accepts an http authorization URL of a
	// connection, for a local test stack (record 0032, item 70).
	Dev bool
}

// Engine runs the flows.
type Engine struct {
	d     Deps
	codes CodeIssuer
	// wait waits for the delay of a submit. Only a test replaces it.
	wait func(ctx context.Context, d time.Duration) bool
	// now is the clock of the submits. Only a test replaces it.
	now func() time.Time

	mu sync.Mutex
	wa map[string]cachedWebAuthn
}

// New makes an engine.
func New(d Deps) *Engine {
	if d.Breached == nil {
		d.Breached = password.NoList{}
	}
	if d.Connectors == nil {
		d.Connectors = connectors.NewSet(connectors.Config{})
	}
	if d.Upstream == nil {
		d.Upstream = upstream.NewClient(upstream.Config{})
	}
	// Make the dummy hash now. Else the first password check of an unknown
	// identifier makes it, and takes more time than a check of a known identifier.
	password.Dummy()
	return &Engine{d: d, wait: sleep, now: time.Now, wa: map[string]cachedWebAuthn{}}
}

// sleep waits for the duration d. It returns false if ctx stops before the end of d.
func sleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// SetUpstreamClient sets the HTTP client for the calls to the providers of the
// connections. Tests use it for a test provider with a test certificate.
func (e *Engine) SetUpstreamClient(c *http.Client) { e.d.Upstream = c }

// SetCodeIssuer sets the issuer of authorization codes for native flows.
func (e *Engine) SetCodeIssuer(c CodeIssuer) { e.codes = c }

// The flow types, modes, states and steps.
const (
	typeSignIn       = "sign_in"
	typeRegistration = "registration"
	typeVerification = "verification"
	typeSettings     = "settings"
	typeStepUp       = "step_up"

	modeBrowser = "browser"
	modeNative  = "native"

	stateActive    = "active"
	stateCompleted = "completed"
	stateFailed    = "failed"
	stateExpired   = "expired"

	stepIdentifier    = "identifier"
	stepCode          = "code"
	stepPasskeyEnroll = "passkey_enroll"
	stepSecondFactor  = "second_factor"
	stepStepUp        = "step_up"
	stepSettings      = "settings"
	stepTOTPEnroll    = "totp_enroll"
	stepRecoveryCodes = "recovery_codes"
	stepRecoveryCode  = "recovery_code"
	// stepPassword gets the password of an identifier, and stepPasswordCreate
	// gets a new password.
	stepPassword       = "password"
	stepPasswordCreate = "password_create"

	methodPasskey      = "passkey"
	methodEmailCode    = "email_code"
	methodSecurityKey  = "security_key"
	methodTOTP         = "totp"
	methodRecoveryCode = "recovery_code"
	methodPassword     = "password"
	// methodSMSCode sends a code to a phone number (issue #33).
	methodSMSCode = "sms_code"
	// methodMagicLink sends an email with a sign-in link and a code (link.go).
	methodMagicLink = "magic_link"

	flowCookieBase = "oathid_flow"
	csrfHeader     = "X-OathID-CSRF"
	tokenHeader    = "X-OathID-Flow-Token"

	// maxFlowBody is the maximum size of a Flow API request body.
	maxFlowBody = 64 << 10
)

// flowData is the private state of a flow in the "data" column. The API never
// returns it.
type flowData struct {
	Def       store.FlowDefinitionDoc `json:"def"`
	Authorize bool                    `json:"authorize,omitempty"`
	Native    *NativeAuth             `json:"native,omitempty"`
	// Locale is the locale of the flow (BCP 47). The flow selects it at the start.
	Locale string `json:"locale,omitempty"`

	// EmailChange is the state of a change of the email address in the settings
	// flow.
	EmailChange *emailChange `json:"email_change,omitempty"`

	Identifier   string `json:"identifier,omitempty"`
	IdentityID   string `json:"identity_id,omitempty"`
	Name         string `json:"name,omitempty"`
	Registration bool   `json:"registration,omitempty"`
	// IdentifierType is the type of Identifier: "email" or "phone". A flow of an
	// earlier release has no type: its identifier is an email address.
	IdentifierType string `json:"identifier_type,omitempty"`
	// PasswordChosen tells that the person selected the password method at the
	// identifier step. A registration then shows the password_create step after the
	// code.
	PasswordChosen bool `json:"password_chosen,omitempty"`
	// CodeVerified tells that the person gave the correct code of a registration. The
	// password_create step of the registration must have it.
	CodeVerified bool `json:"code_verified,omitempty"`
	// NoCode tells that no code was sent and that no code is correct.
	NoCode bool `json:"no_code,omitempty"`
	// HeldProof is a correct code to an unverified identifier that proves the
	// identifier after the factors of the identity (proof.go).
	HeldProof *heldProof `json:"held_proof,omitempty"`
	// AccountExists is the identity of a known address in the registration flow of
	// the sign-in form uniform. The flow sends the email account_exists in place of
	// each code, and no code is correct (NoCode).
	AccountExists string     `json:"account_exists,omitempty"`
	CodeHash      []byte     `json:"code_hash,omitempty"`
	CodeExpires   *time.Time `json:"code_expires_at,omitempty"`
	CodeSentAt    *time.Time `json:"code_sent_at,omitempty"`
	Resends       int        `json:"resends,omitempty"`
	Attempts      int        `json:"attempts,omitempty"`
	// LinkChosen tells that the person selected the method magic_link in browser
	// mode: each email of the code step also has a sign-in link (link.go).
	// LinkHashes are the hashes of the link tokens of the flow. The last hash is the
	// token of the current code.
	LinkChosen bool     `json:"link_chosen,omitempty"`
	LinkHashes [][]byte `json:"link_hashes,omitempty"`
	// LinkFeedback holds the messages of a sign-in link that the flow accepted but
	// could not continue, for example a refused registration. Each read of the flow
	// shows them until the next submit.
	LinkFeedback *keptFeedback `json:"link_feedback,omitempty"`

	PasskeyGet           *webauthn.SessionData `json:"passkey_get,omitempty"`
	PasskeyGetOptions    json.RawMessage       `json:"passkey_get_options,omitempty"`
	PasskeyCreate        *webauthn.SessionData `json:"passkey_create,omitempty"`
	PasskeyCreateOptions json.RawMessage       `json:"passkey_create_options,omitempty"`
	// SecurityKeyCreate holds the options of a new security key (settings flow).
	SecurityKeyCreate        *webauthn.SessionData `json:"security_key_create,omitempty"`
	SecurityKeyCreateOptions json.RawMessage       `json:"security_key_create_options,omitempty"`

	SessionID  string `json:"session_id,omitempty"`
	Registered bool   `json:"registered,omitempty"`

	// Auth is the authentication state of the flow.
	Auth authState `json:"auth"`
	// Methods is a copy of the methods of Auth. A flow of an earlier release has
	// only this field. Remove it in a release after Preview 2.
	Methods []string `json:"methods,omitempty"`

	// Offer are the methods that the choice step (second_factor or step_up)
	// offers. MFA tells that the identity has a second factor.
	Offer []string `json:"offer,omitempty"`
	MFA   bool     `json:"mfa,omitempty"`

	// Pending holds the values of a settings change that waits for a recent
	// authentication (record 0023).
	Pending json.RawMessage `json:"pending,omitempty"`
	// TOTPEnroll is the new TOTP secret of the totp_enroll step, encrypted with the
	// master key.
	TOTPEnroll []byte `json:"totp_enroll,omitempty"`

	// Consent is the consent request of a flow of the authorize endpoint for a
	// client without the first-party flag.
	Consent *ConsentRequest `json:"consent,omitempty"`

	// The data of the view functions. The flow does not store them.
	settings *settingsView
	totpView *totpView
	// passwordMin is the minimum length of a new password of the tenant.
	passwordMin int
	// newCodes are the recovery codes that the submit made. Only the response of
	// that submit shows them: the flow never stores them.
	newCodes []string
	// start is the first step of a new flow, if it is not the first step of the
	// flow type. The flow does not store it.
	start string

	// Logout holds the values of a logout flow.
	Logout *logoutData `json:"logout,omitempty"`

	// Profile is the state of the profile step (issue #40).
	Profile *profileState `json:"profile,omitempty"`
	// profileView is the data of the view function of the profile step. The flow
	// does not store it.
	profileView *profileView

	// Upstream is the state of a sign-in through a connection, from the start to
	// the callback (record 0032, item 10).
	Upstream *upstreamState `json:"upstream,omitempty"`
	// UpstreamAccount is the account of an upstream registration that waits for
	// the profile step (record 0032, item 74).
	UpstreamAccount *upstreamAccount `json:"upstream_account,omitempty"`
	// Notice holds the step messages of the identifier step after an upstream
	// sign-in that did not complete. The flow shows them until the next submit or
	// start.
	Notice []message `json:"notice,omitempty"`
	// connections are the enabled connections of the redirect nodes. The flow does
	// not store them.
	connections []connectionNode
	// Routed is the connection of the email domain of the step connection (record
	// 0032, item 32).
	Routed *routedConnection `json:"routed,omitempty"`
	// Unrouted are the connections whose domains the flow does not route: the
	// upstream sign-in through the connection gave error.connection_account_exists
	// (item 30).
	Unrouted []string `json:"unrouted,omitempty"`
	// NativeStart is the value of the query parameter start of the redirect nodes of
	// a native flow with return_to (items 26 and 55). The first start uses it: an
	// empty value has no redirect nodes.
	NativeStart string `json:"native_start,omitempty"`
	// Linkable is the account at a provider that the sign_in flow keeps after
	// error.connection_account_exists. A sign-in to the identity of the address can
	// link it (item 30, connection_link.go).
	Linkable *linkableAccount `json:"linkable,omitempty"`
}

func (d *flowData) has(method string) bool {
	for _, m := range d.Def.Methods {
		if m == method {
			return true
		}
	}
	return false
}

func decodeData(f *store.Flow) (*flowData, error) {
	d := &flowData{}
	if len(f.Data) > 0 {
		if err := json.Unmarshal(f.Data, d); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// Routes mounts the Flow API on r. r is the "/v1" route.
func (e *Engine) Routes(r chi.Router) {
	r.Post("/flows", e.handleStart)
	r.Get("/flows/{flow_id}", e.handleGet)
	r.Delete("/flows/{flow_id}", e.handleCancel)
	r.Post("/flows/{flow_id}/submit", withStepMetric(e.handleSubmit))
	r.Get("/session", e.handleGetSession)
	r.Get("/session/export", e.handleExport)
	r.Delete("/session", e.handleDeleteSession)
	r.Get("/sessions", e.handleListSessions)
	r.Delete("/sessions/{session_id}", e.handleRevokeSession)
	r.Get("/devices", e.handleListDevices)
	r.Delete("/devices/{device_id}", e.handleRevokeDevice)
	r.Get("/theme", e.handleTheme)
	// Some mail security gateways send HEAD to each link of an email.
	r.Get("/links/{token}", e.handleOpenLink)
	r.Head("/links/{token}", e.handleOpenLink)
	r.Post("/links", e.handleLink)
	r.Get("/flows/{flow_id}/connections/{connection_id}", e.handleConnectionStart)
	r.Get("/connections/{connection_id}/callback", e.handleConnectionCallback)
	r.Post("/connections/{connection_id}/callback", e.handleConnectionCallbackPost)
	r.Get("/connections/{connection_id}/saml/metadata", e.handleSAMLMetadata)
}

// StartAuthorizeFlow starts a browser sign_in flow for the authorize endpoint. It sets
// the flow cookie on w. At the end of the flow, the result is a redirect to
// returnTo. consent is the consent request for a client without the first-party
// flag, else nil. It returns the flow ID.
func (e *Engine) StartAuthorizeFlow(w http.ResponseWriter, r *http.Request, t *store.Tenant, c *store.Client, returnTo string, consent *ConsentRequest) (string, error) {
	ctx := r.Context()
	def, err := e.d.Store.Q().GetFlowDefinition(ctx, t.ID, typeSignIn)
	if err != nil {
		return "", err
	}
	if !def.Definition.Enabled {
		return "", httpx.E(httpx.ErrFlowDisabled, "")
	}
	rt := returnTo
	d := &flowData{Def: def.Definition, Authorize: true, Locale: localeOf(r, t, i18n.Hints{UILocales: uiLocalesOf(returnTo)}),
		Consent: consent}
	d.setACRValues(acrOf(returnTo))
	f, _, err := e.create(w, r, t, c, typeSignIn, modeBrowser, &rt, d)
	if err != nil {
		return "", err
	}
	return f.ID, nil
}

// startRequest is the body of POST /v1/flows.
type startRequest struct {
	Type                string  `json:"type"`
	Mode                string  `json:"mode"`
	ClientID            string  `json:"client_id"`
	ReturnTo            *string `json:"return_to"`
	CodeChallenge       string  `json:"code_challenge"`
	CodeChallengeMethod string  `json:"code_challenge_method"`
	Scope               string  `json:"scope"`
	State               string  `json:"state"`
	Nonce               string  `json:"nonce"`
	RedirectURI         string  `json:"redirect_uri"`
	Locale              string  `json:"locale"`
	ACRValues           string  `json:"acr_values"`
	MaxAge              *int64  `json:"max_age"`
}

// pkceChallenge is the syntax of a S256 code challenge (RFC 7636).
var pkceChallenge = regexp.MustCompile(`^[A-Za-z0-9\-._~]{43,128}$`)

// flowIDPattern is the syntax of a flow ID.
var flowIDPattern = regexp.MustCompile(`^flw_[0-9A-Za-z]+$`)

func (e *Engine) handleStart(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t := tenant.FromContext(ctx)
	if t == nil {
		httpx.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFlowBody)
	var req startRequest
	if err := httpx.DecodeJSON(r, &req); err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	if k, ok := flowKinds[req.Type]; !ok || k.internal {
		httpx.WriteProblem(w, r, httpx.Invalid(httpx.FieldError{Pointer: "/type", Code: "invalid", Detail: "use " + flowKindList()}))
		return
	}
	if req.Mode == "" {
		req.Mode = modeBrowser
	}
	if req.Mode != modeBrowser && req.Mode != modeNative {
		httpx.WriteProblem(w, r, httpx.Invalid(httpx.FieldError{Pointer: "/mode", Code: "invalid", Detail: "use browser or native"}))
		return
	}
	if req.ClientID == "" || len(req.ClientID) > 200 {
		httpx.WriteProblem(w, r, httpx.Invalid(httpx.FieldError{Pointer: "/client_id", Code: "required"}))
		return
	}
	if req.Locale != "" && !i18n.Valid(req.Locale) {
		httpx.WriteProblem(w, r, httpx.Invalid(httpx.FieldError{Pointer: "/locale", Code: "invalid", Detail: "use a BCP 47 tag of 35 characters or fewer"}))
		return
	}
	if len(req.State) > 1024 || len(req.Nonce) > 1024 || len(req.Scope) > 1024 || len(req.RedirectURI) > 2048 ||
		len(req.ACRValues) > 1024 {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "a value is too long"))
		return
	}
	// A step_up flow always gets a new factor. Thus a new authentication satisfies
	// each max_age value, and the flow keeps no max_age value.
	if req.MaxAge != nil && *req.MaxAge < 0 {
		httpx.WriteProblem(w, r, httpx.Invalid(httpx.FieldError{Pointer: "/max_age", Code: "invalid", Detail: "use 0 or more seconds"}))
		return
	}
	q := e.d.Store.Q()
	c, err := q.GetClient(ctx, t.ID, req.ClientID)
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidClient, ""))
		return
	}
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	def, err := q.GetFlowDefinition(ctx, t.ID, req.Type)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	if !def.Definition.Enabled {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrFlowDisabled, ""))
		return
	}
	d := &flowData{Def: def.Definition, Locale: localeOf(r, t, i18n.Hints{Requested: req.Locale})}
	if req.Type == typeSignIn || req.Type == typeStepUp {
		d.setACRValues(session.KnownACR(strings.Fields(req.ACRValues)))
	}
	kind := flowKinds[req.Type]
	if kind.session {
		// Only a first-party client can start a flow of the current session, in
		// the two modes. Else a different client could change the credentials.
		if !c.FirstParty {
			httpx.WriteProblem(w, r, httpx.E(httpx.ErrFirstPartyRequired, ""))
			return
		}
		// The flow belongs to the current session of the request.
		s, err := e.flowSession(r, t, req.Mode)
		if errors.Is(err, session.ErrNoSession) {
			httpx.WriteProblem(w, r, httpx.E(httpx.ErrUnauthenticated, ""))
			return
		}
		if err != nil {
			httpx.WriteProblem(w, r, err)
			return
		}
		ident, err := q.GetIdentity(ctx, t.ID, s.IdentityID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && ident.State != "active") {
			httpx.WriteProblem(w, r, httpx.E(httpx.ErrUnauthenticated, ""))
			return
		}
		if err != nil {
			httpx.WriteProblem(w, r, err)
			return
		}
		d.SessionID, d.IdentityID = s.ID, ident.ID
		d.setIdentifier(identifierOf(ident))
	}
	var returnTo *string
	if req.Mode == modeBrowser {
		if req.ReturnTo != nil && *req.ReturnTo != "" {
			if !returnToAllowed(c, *req.ReturnTo) {
				httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidReturnTo, ""))
				return
			}
			rt := *req.ReturnTo
			returnTo = &rt
		}
	} else {
		if !c.FirstParty {
			httpx.WriteProblem(w, r, httpx.E(httpx.ErrFirstPartyRequired, ""))
			return
		}
		// The return URI of an upstream sign-in (record 0032, item 26): one of the
		// redirect URIs of the client, exactly. Only the flow types with redirect
		// nodes use it. The other native flows ignore it, as before.
		if req.ReturnTo != nil && *req.ReturnTo != "" && (signInOrRegistration(req.Type) || req.Type == typeStepUp) {
			if len(*req.ReturnTo) > 2048 || !slices.Contains(c.RedirectURIs, *req.ReturnTo) {
				httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidReturnTo, ""))
				return
			}
			rt := *req.ReturnTo
			returnTo = &rt
		}
	}
	// In native mode, a flow of the current session does not use the PKCE values,
	// unless it gives an authorization code (flowKind.code).
	if req.Mode == modeNative && (!kind.session || kind.code) {
		if req.CodeChallengeMethod == "" {
			req.CodeChallengeMethod = "S256"
		}
		if req.CodeChallengeMethod != "S256" || !pkceChallenge.MatchString(req.CodeChallenge) {
			httpx.WriteProblem(w, r, httpx.E(httpx.ErrPKCERequired, ""))
			return
		}
		if req.Scope == "" {
			req.Scope = "openid"
		}
		d.Native = &NativeAuth{
			CodeChallenge: req.CodeChallenge, CodeChallengeMethod: req.CodeChallengeMethod, Scope: req.Scope,
			State: req.State, Nonce: req.Nonce, RedirectURI: req.RedirectURI,
		}
	}
	f, flowToken, err := e.create(w, r, t, c, req.Type, req.Mode, returnTo, d)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	if err := e.view(ctx, t, f, d); err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	resp := render(f, d, nil)
	resp.FlowToken = flowToken
	httpx.WriteJSON(w, http.StatusCreated, resp)
}

// localeOf selects the locale of a new flow from the hints h and the
// Accept-Language header of r. The locales of the tenant limit the selection.
func localeOf(r *http.Request, t *store.Tenant, h i18n.Hints) string {
	h.AcceptLanguage = strings.Join(r.Header.Values("Accept-Language"), ",")
	return i18n.Select(t.Settings.Locales, t.Settings.DefaultLocale, h)
}

// uiLocalesOf returns the OIDC parameter ui_locales of the authorize URL raw, or an
// empty string.
func uiLocalesOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Query().Get("ui_locales")
}

// returnToAllowed tells if the origin of raw is an allowed origin of the client or
// the origin of a redirect URI of the client.
func returnToAllowed(c *store.Client, raw string) bool {
	if len(raw) > 2048 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	origin := strings.ToLower(u.Scheme + "://" + u.Host)
	for _, o := range c.AllowedOrigins {
		if strings.ToLower(strings.TrimRight(o, "/")) == origin {
			return true
		}
	}
	for _, ru := range c.RedirectURIs {
		if o := tenant.OriginOf(ru); o != "" && strings.ToLower(o) == origin {
			return true
		}
	}
	return false
}

// create adds a new flow at its first step. In browser mode, it sets the
// flow cookie on w. In native mode, it returns the flow token.
func (e *Engine) create(w http.ResponseWriter, r *http.Request, t *store.Tenant, c *store.Client, typ, mode string, returnTo *string, d *flowData) (*store.Flow, string, error) {
	ctx := r.Context()
	now := time.Now().UTC()
	step := stepIdentifier
	if k := flowKinds[typ]; k.firstStep != "" {
		step = k.firstStep
	}
	if d.start != "" {
		step = d.start
	}
	f := &store.Flow{
		TenantID: t.ID, ID: id.New(id.Flow), Type: typ, Mode: mode, State: stateActive, ClientID: c.ID,
		Step: &step, ReturnTo: returnTo, ExpiresAt: now.Add(t.Settings.FlowTTL()),
	}
	var browserSecret, flowToken string
	// A native flow with return_to can have redirect nodes: they share one start
	// value (record 0032, item 55).
	if mode == modeNative && returnTo != nil {
		d.NativeStart = id.Secret(32)
	}
	if mode == modeBrowser {
		browserSecret = browserSecretFrom(r, t)
		f.BrowserHash = id.Hash(browserSecret)
		csrf := id.Secret(24)
		f.CSRFToken = &csrf
	} else {
		flowToken = id.Secret(32)
		f.FlowTokenHash = id.Hash(flowToken)
	}
	if k := flowKinds[typ]; k.prepare != nil && d.start == "" {
		k.prepare(ctx, e, t, d)
	}
	if k := flowKinds[typ]; k.start != nil {
		if err := k.start(ctx, e, t, f, d); err != nil {
			return nil, "", err
		}
	}
	data, err := json.Marshal(d)
	if err != nil {
		return nil, "", err
	}
	f.Data = data
	if err := e.d.Store.Q().CreateFlow(ctx, f); err != nil {
		return nil, "", err
	}
	if mode == modeBrowser {
		setFlowCookie(w, t, browserSecret)
	}
	return f, flowToken, nil
}

// browserSecretFrom returns the browser secret of the flow cookie of the request, or a
// new secret.
func browserSecretFrom(r *http.Request, t *store.Tenant) string {
	if ck, err := r.Cookie(tenant.CookieName(t, flowCookieBase)); err == nil && len(ck.Value) >= 32 && len(ck.Value) <= 128 {
		return ck.Value
	}
	return id.Secret(32)
}

// checkBinding makes sure that the request is from the browser or the app that
// started the flow. If csrf is true, a browser request must also send the CSRF
// token of the flow.
func checkBinding(r *http.Request, t *store.Tenant, f *store.Flow, csrf bool) error {
	switch f.Mode {
	case modeBrowser:
		ck, err := r.Cookie(tenant.CookieName(t, flowCookieBase))
		if err != nil || ck.Value == "" || len(f.BrowserHash) == 0 ||
			subtle.ConstantTimeCompare(id.Hash(ck.Value), f.BrowserHash) != 1 {
			return httpx.E(httpx.ErrForbidden, "the request is not bound to the flow")
		}
		if csrf {
			got := r.Header.Get(csrfHeader)
			if got == "" || f.CSRFToken == nil || !id.Equal(got, *f.CSRFToken) {
				return httpx.E(httpx.ErrCSRFInvalid, "")
			}
		}
	case modeNative:
		tok := r.Header.Get(tokenHeader)
		if tok == "" || len(f.FlowTokenHash) == 0 || subtle.ConstantTimeCompare(id.Hash(tok), f.FlowTokenHash) != 1 {
			return httpx.E(httpx.ErrForbidden, "the request is not bound to the flow")
		}
	default:
		return httpx.E(httpx.ErrForbidden, "")
	}
	return nil
}

// load reads the flow of the request and makes sure that the request belongs to the flow.
func (e *Engine) load(r *http.Request, t *store.Tenant, csrf bool) (*store.Flow, error) {
	flowID := chi.URLParam(r, "flow_id")
	if !flowIDPattern.MatchString(flowID) || len(flowID) > 64 {
		return nil, httpx.E(httpx.ErrNotFound, "")
	}
	f, err := e.d.Store.Q().GetFlow(r.Context(), t.ID, flowID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, httpx.E(httpx.ErrNotFound, "")
	}
	if err != nil {
		return nil, err
	}
	if err := checkBinding(r, t, f, csrf); err != nil {
		return nil, err
	}
	if err := e.checkSession(r, t, f); err != nil {
		return nil, err
	}
	return f, nil
}

// flowSession returns the current session of a request for a flow of the current
// session. In native mode, only the bearer access token gives the session.
func (e *Engine) flowSession(r *http.Request, t *store.Tenant, mode string) (*store.Session, error) {
	if mode == modeNative && r.Header.Get("Authorization") == "" {
		return nil, session.ErrNoSession
	}
	return e.currentSession(r, t)
}

// checkSession makes sure that a request for a flow of the current session comes
// with that session. Without an active session, the problem is unauthenticated. With
// a different session, the problem is forbidden.
func (e *Engine) checkSession(r *http.Request, t *store.Tenant, f *store.Flow) error {
	if !flowKinds[f.Type].session || f.State != stateActive {
		return nil
	}
	d, err := decodeData(f)
	if err != nil {
		return err
	}
	s, err := e.flowSession(r, t, f.Mode)
	if errors.Is(err, session.ErrNoSession) {
		return httpx.E(httpx.ErrUnauthenticated, "")
	}
	if err != nil {
		return err
	}
	if d.SessionID == "" || subtle.ConstantTimeCompare([]byte(s.ID), []byte(d.SessionID)) != 1 {
		return httpx.E(httpx.ErrForbidden, "the flow belongs to a different session")
	}
	return nil
}

// expire sets the state of an active flow to expired.
func (e *Engine) expire(ctx context.Context, t *store.Tenant, flowID string) error {
	return e.d.Store.Tx(ctx, func(q *store.Q) error {
		f, err := q.GetFlowForUpdate(ctx, t.ID, flowID)
		if err != nil {
			return err
		}
		if f.State != stateActive {
			return nil
		}
		f.State, f.Step = stateExpired, nil
		return q.UpdateFlow(ctx, f)
	})
}

func (e *Engine) handleGet(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t := tenant.FromContext(ctx)
	if t == nil {
		httpx.NotFound(w, r)
		return
	}
	f, err := e.load(r, t, false)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	if time.Now().After(f.ExpiresAt) {
		if err := e.expire(ctx, t, f.ID); err != nil {
			httpx.WriteProblem(w, r, err)
			return
		}
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrFlowExpired, ""))
		return
	}
	d, err := decodeData(f)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	if err := e.view(ctx, t, f, d); err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, render(f, d, nil))
}

func (e *Engine) handleCancel(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t := tenant.FromContext(ctx)
	if t == nil {
		httpx.NotFound(w, r)
		return
	}
	f, err := e.load(r, t, true)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	err = e.d.Store.Tx(ctx, func(q *store.Q) error {
		f, err := q.GetFlowForUpdate(ctx, t.ID, f.ID)
		if err != nil {
			return err
		}
		if f.State != stateActive {
			return nil
		}
		d, err := decodeData(f)
		if err != nil {
			return err
		}
		if err := failFlow(ctx, q, t, f, d, "flow_cancelled"); err != nil {
			return err
		}
		return q.UpdateFlow(ctx, f)
	})
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// failFlow sets the state of the flow to failed and writes the audit event and the
// oathid.flow.failed event. The caller writes the flow.
func failFlow(ctx context.Context, q *store.Q, t *store.Tenant, f *store.Flow, d *flowData, failure string) error {
	f.State, f.Step, f.Result = stateFailed, nil, nil
	d.CodeHash, d.PasskeyGet, d.PasskeyCreate, d.Pending, d.TOTPEnroll = nil, nil, nil, nil, nil
	d.SecurityKeyCreate, d.Upstream, d.UpstreamAccount, d.Linkable = nil, nil, nil, nil
	// A failed flow keeps no traits of a pending registration.
	if d.Profile.pending() {
		d.Profile.Traits, d.Profile.Result = nil, nil
	}
	data, err := json.Marshal(d)
	if err != nil {
		return err
	}
	f.Data = data
	if err := audit.Write(ctx, q, t.ID, audit.Entry{
		Action: "flow.failed", TargetType: "flow", TargetID: f.ID,
		Details: map[string]any{"flow_type": f.Type, "mode": f.Mode, "failure": failure, "identity_id": nilIfEmpty(d.IdentityID)},
	}); err != nil {
		return err
	}
	return events.Emit(ctx, q, t.ID, events.FlowFailed, d.IdentityID, flowEventData(f, d, failure))
}

// flowEventData returns the data of an oathid.flow.* event. The methods are the
// methods of the factors of the identity of the flow (authState.of). A flow without
// factors, for example a settings flow after a step-up, gives the methods of its last
// factors (d.Methods).
func flowEventData(f *store.Flow, d *flowData, failure string) map[string]any {
	own := d.Auth.of(d.IdentityID)
	methods := own.methods()
	if len(d.Auth.Factors) == 0 && len(d.Methods) > 0 {
		methods = d.Methods
	}
	m := map[string]any{
		"flow_id": f.ID, "flow_type": f.Type, "mode": f.Mode, "client_id": nilIfEmpty(f.ClientID),
		"identity_id": nilIfEmpty(d.IdentityID), "registered": d.Registered, "methods": methods,
	}
	if failure != "" {
		m["failure"] = failure
	}
	return m
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}
