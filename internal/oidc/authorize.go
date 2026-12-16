package oidc

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// codeParams are the values of an authorization code.
type codeParams struct {
	RedirectURI  string
	Scopes       []string
	State        string
	Nonce        string
	Challenge    string
	ResponseMode string
	// FirstParty tells that the client must have the first-party flag (a native
	// code).
	FirstParty bool
}

// codeClientError tells that the client changed before the issue of a code. The
// field cause has one of the values below.
type codeClientError struct{ cause string }

// The values of codeClientError.cause.
const (
	codeClientGone     = "client"       // The client does not exist, or it is a new client.
	codeFirstParty     = "first_party"  // The client does not have the first-party flag.
	codeRedirectGone   = "redirect_uri" // The client does not have the redirect URI.
	codeGrantGone      = "grant"        // The client does not have the grant.
	codeScopesNotKnown = "scope"        // The client has none of the scopes.
)

func (e *codeClientError) Error() string {
	return "oidc: the client changed before the issue of the code: " + e.cause
}

// issueCode stores an auth request that is done for the session, with the hash of
// a new code, and returns the code. The code is valid for 60 seconds. Call it in a
// transaction.
//
// It takes the shared lock of the tokens of the client and then reads the client
// again. The code gets the scopes that the client has with the lock. Thus a change of
// the client (the exclusive lock) cannot occur between the read of the client and the
// write of the code.
func (p *Provider) issueCode(ctx context.Context, q *store.Q, t *store.Tenant, c *store.Client, s *store.Session, cp codeParams) (string, error) {
	if err := q.LockClientTokensShared(ctx, t.ID, c.ID); err != nil {
		return "", err
	}
	lc, err := q.GetClient(ctx, t.ID, c.ID)
	if errors.Is(err, store.ErrNotFound) {
		return "", &codeClientError{codeClientGone}
	}
	if err != nil {
		return "", err
	}
	cp.Scopes = clientScopes(lc, cp.Scopes)
	switch {
	case !lc.CreatedAt.Equal(c.CreatedAt):
		// An administrator deleted the client and made a new client with the same ID.
		return "", &codeClientError{codeClientGone}
	case cp.FirstParty && !lc.FirstParty:
		return "", &codeClientError{codeFirstParty}
	case cp.RedirectURI != "" && !slices.Contains(lc.RedirectURIs, cp.RedirectURI):
		return "", &codeClientError{codeRedirectGone}
	case !lc.HasGrant(string(oidc.GrantTypeCode)):
		return "", &codeClientError{codeGrantGone}
	case len(cp.Scopes) == 0:
		return "", &codeClientError{codeScopesNotKnown}
	}
	code := id.Secret(32)
	now := p.now().UTC()
	subject, sid, authTime := s.IdentityID, s.ID, s.AuthenticatedAt
	a := &store.AuthRequest{
		TenantID:            t.ID,
		ID:                  id.New(id.AuthRequest),
		ClientID:            c.ID,
		RedirectURI:         cp.RedirectURI,
		Scopes:              cp.Scopes,
		State:               cp.State,
		Nonce:               cp.Nonce,
		ResponseType:        string(oidc.ResponseTypeCode),
		ResponseMode:        cp.ResponseMode,
		CodeChallenge:       cp.Challenge,
		CodeChallengeMethod: string(oidc.CodeChallengeMethodS256),
		Subject:             &subject,
		SessionID:           &sid,
		AuthTime:            &authTime,
		AMR:                 s.AMR,
		ACR:                 s.ACR,
		Done:                true,
		ExpiresAt:           now.Add(codeTTL),
	}
	if err := q.CreateAuthRequest(ctx, a); err != nil {
		return "", err
	}
	if err := q.SetAuthRequestCode(ctx, t.ID, a.ID, id.Hash(code)); err != nil {
		return "", err
	}
	return code, nil
}

// authorize is the authorization endpoint: the authorization code grant with PKCE
// S256 only. Errors before the redirect URI is known give a problem. Errors after
// that go to the redirect URI.
func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	t := tenantOf(w, r)
	if t == nil {
		return
	}
	ctx := r.Context()
	if e := singleValues(r.URL.Query()); e != nil {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "%s", e.Description))
		return
	}
	req, err := op.ParseAuthorizeRequest(r, p.decoder)
	if err != nil {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "the authorization request is not valid"))
		return
	}
	if req.ClientID == "" {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "client_id is missing"))
		return
	}
	c, err := p.d.Store.Q().GetClient(ctx, t.ID, req.ClientID)
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidClient, "the client is not known"))
		return
	}
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	if req.RedirectURI == "" {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "redirect_uri is missing"))
		return
	}
	if !slices.Contains(c.RedirectURIs, req.RedirectURI) {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "redirect_uri is not a redirect URI of the client"))
		return
	}

	// From here, the redirect URI is trusted.
	fail := func(e *oidc.Error) {
		redirectWith(w, r, req.RedirectURI, url.Values{
			"error": {string(e.ErrorType)}, "error_description": {e.Description}, "state": {req.State},
			"iss": {t.Issuer},
		})
	}
	switch {
	case req.RequestParam != "":
		fail(oidc.ErrRequestNotSupported())
		return
	case r.Form.Get("request_uri") != "":
		fail(oidc.ErrInvalidRequest().WithDescription("request_uri is not supported"))
		return
	case !c.HasGrant(string(oidc.GrantTypeCode)):
		fail(oidc.ErrUnauthorizedClient().WithDescription("the client cannot use the authorization code grant"))
		return
	case req.ResponseType != oidc.ResponseTypeCode:
		fail(&oidc.Error{ErrorType: "unsupported_response_type", Description: "only response_type code is supported"})
		return
	case req.ResponseMode != "" && req.ResponseMode != oidc.ResponseModeQuery:
		fail(oidc.ErrInvalidRequest().WithDescription("only response_mode query is supported"))
		return
	case req.CodeChallenge == "":
		fail(oidc.ErrInvalidRequest().WithDescription("code_challenge is required"))
		return
	case req.CodeChallengeMethod != oidc.CodeChallengeMethodS256:
		fail(oidc.ErrInvalidRequest().WithDescription("code_challenge_method must be S256"))
		return
	case !validChallenge(req.CodeChallenge):
		fail(oidc.ErrInvalidRequest().WithDescription("code_challenge is not valid"))
		return
	}
	scopes, ok := grantScopes(c, req.Scopes)
	if !ok {
		fail(oidc.ErrInvalidScope().WithDescription("the client does not have the requested scopes"))
		return
	}
	promptNone := slices.Contains(req.Prompt, oidc.PromptNone)
	if promptNone && len(req.Prompt) > 1 {
		fail(oidc.ErrInvalidRequest().WithDescription("prompt none cannot be used with other values"))
		return
	}

	sess, err := p.d.Sessions.FromRequest(r, t)
	if err != nil && !errors.Is(err, session.ErrNoSession) {
		slog.ErrorContext(ctx, "authorize: read the session", "err", err, "trace_id", httpx.TraceID(ctx))
		fail(oidc.ErrServerError())
		return
	}
	// A session that does not satisfy the request must get a new authentication in
	// a step_up flow.
	stepUp := false
	if sess != nil {
		if stepUp, err = p.needsStepUp(ctx, t, sess, req); err != nil {
			slog.ErrorContext(ctx, "authorize: read the methods of the session", "err", err, "trace_id", httpx.TraceID(ctx))
			fail(oidc.ErrServerError())
			return
		}
	}
	if sess != nil && promptNone && req.IDTokenHint != "" {
		var hint idTokenHint
		if err := p.d.Keys.Verify(ctx, t.ID, req.IDTokenHint, "JWT", &hint); err != nil || hint.Issuer != t.Issuer {
			fail(oidc.ErrInvalidRequest().WithDescription("id_token_hint is not valid"))
			return
		}
		if hint.Subject != sess.IdentityID {
			sess = nil
		}
	}

	// The browser comes back to this URL after the flow, with the new
	// authentication. Without prompt and max_age, the session gets the code. The
	// flow gets the acr_values of the URL.
	back := r.URL.Query()
	back.Del("prompt")
	back.Del("max_age")
	returnTo := endpoint(t, pathAuthorize) + "?" + back.Encode()
	// A client without the first-party flag gets a code only after the consent of
	// the person (record 0005). A session that must get a new authentication gets
	// the consent step after the step_up flow, when the browser comes back.
	consent := consentRequest(c, req, scopes)
	if sess != nil && !stepUp && consent != nil {
		covered, err := p.d.Store.Q().ConsentCovers(ctx, t.ID, sess.IdentityID, c, scopes)
		if err != nil {
			slog.ErrorContext(ctx, "authorize: read the consent", "err", err, "trace_id", httpx.TraceID(ctx))
			fail(oidc.ErrServerError())
			return
		}
		if !covered || consent.Force {
			if promptNone {
				fail(&oidc.Error{ErrorType: "consent_required", Description: "the person did not give consent to the client"})
				return
			}
			if p.d.Flows == nil {
				fail(oidc.ErrServerError())
				return
			}
			flowID, err := p.d.Flows.StartConsentFlow(w, r, t, c, sess, returnTo, *consent)
			toFlow(w, r, t, "/sign-in", flowID, err, fail)
			return
		}
	}
	if sess != nil && !stepUp {
		var code string
		err := p.d.Store.Tx(ctx, func(q *store.Q) error {
			var err error
			code, err = p.issueCode(ctx, q, t, c, sess, codeParams{
				RedirectURI: req.RedirectURI, Scopes: scopes, State: req.State, Nonce: req.Nonce,
				Challenge: req.CodeChallenge, ResponseMode: string(req.ResponseMode),
			})
			return err
		})
		var ce *codeClientError
		switch {
		case errors.As(err, &ce) && (ce.cause == codeClientGone || ce.cause == codeRedirectGone):
			// No redirect to a URI that the client does not have.
			httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "the client changed: send the authorization request again"))
			return
		case errors.As(err, &ce) && ce.cause == codeGrantGone:
			fail(oidc.ErrUnauthorizedClient().WithDescription("the client cannot use the authorization code grant"))
			return
		case errors.As(err, &ce):
			fail(oidc.ErrInvalidScope().WithDescription("the client does not have the requested scopes"))
			return
		case err != nil:
			// The client can be changed: no redirect. WriteProblem writes the log.
			httpx.WriteProblem(w, r, err)
			return
		}
		redirectWith(w, r, req.RedirectURI, url.Values{"code": {code}, "state": {req.State}, "iss": {t.Issuer}})
		return
	}
	if promptNone {
		fail(oidc.ErrLoginRequired())
		return
	}
	if p.d.Flows == nil {
		fail(oidc.ErrServerError())
		return
	}
	if sess != nil {
		flowID, err := p.d.Flows.StartStepUpFlow(w, r, t, c, sess, returnTo)
		toFlow(w, r, t, "/step-up", flowID, err, fail)
		return
	}
	flowID, err := p.d.Flows.StartAuthorizeFlow(w, r, t, c, returnTo, consent)
	toFlow(w, r, t, "/sign-in", flowID, err, fail)
}

// toFlow sends the browser to the page uiPath of the UI with the flow flowID. If err
// is not nil, the flow did not start, and the client gets the error at its redirect
// URI.
func toFlow(w http.ResponseWriter, r *http.Request, t *store.Tenant, uiPath, flowID string, err error, fail func(*oidc.Error)) {
	if err != nil {
		var he *httpx.Error
		if errors.As(err, &he) && he.Code.Status < 500 {
			fail(oidc.ErrAccessDenied().WithDescription("%s", he.Code.Title))
			return
		}
		slog.ErrorContext(r.Context(), "authorize: start the flow", "err", err, "trace_id", httpx.TraceID(r.Context()))
		fail(oidc.ErrServerError())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, strings.TrimRight(t.UIURL, "/")+uiPath+"?flow="+url.QueryEscape(flowID), http.StatusFound)
}

// needsStepUp tells if the session s must get a new authentication for the
// authorization request req. With prompt=login, or with an authentication that is
// older than max_age, the session always must get one. The acr_values are in the sequence of preference (OIDC
// Core, section 3.1.2.1), and OathID ignores the values that it does not know. The
// first value that the person can get applies: the session can satisfy it, or a
// step_up flow can give it. If the person can get no value, the step_up flow shows
// that the person cannot continue.
func (p *Provider) needsStepUp(ctx context.Context, t *store.Tenant, s *store.Session, req *oidc.AuthRequest) (bool, error) {
	// The comparison in seconds cannot overflow for a large max_age.
	if slices.Contains(req.Prompt, oidc.PromptLogin) ||
		(req.MaxAge != nil && p.now().Sub(s.AuthenticatedAt).Seconds() > float64(*req.MaxAge)) {
		return true, nil
	}
	known := session.KnownACR(req.ACRValues)
	for _, v := range known {
		if session.MeetsACR(s.ACR, v) {
			return false, nil
		}
		if p.d.Flows == nil {
			return true, nil
		}
		ok, err := p.d.Flows.CanStepUp(ctx, t, s, v)
		if err != nil || ok {
			return ok, err
		}
	}
	return len(known) > 0, nil
}

// maxPostRedirect is the longest redirect URL of authorizePost. A longer URL can
// get 414 from a proxy.
const maxPostRedirect = 8 << 10

// authorizePost accepts an authorization request with POST and the parameters in
// a form body (OIDC Core, section 3.1.2.1). It sends a 303 redirect to the same
// request with GET. The session cookie has SameSite=Lax, thus a browser sends it
// with the GET of the redirect, but not with a POST from a different site. The
// GET then does all the checks. The parameters are in the URL of the GET, as
// for a request that starts with GET.
func (p *Provider) authorizePost(w http.ResponseWriter, r *http.Request) {
	t := tenantOf(w, r)
	if t == nil {
		return
	}
	if r.URL.RawQuery != "" {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "put the parameters of a POST in the form body"))
		return
	}
	if err := parsePostForm(w, r); err != nil {
		detail := "the form body is not valid"
		if oe := new(oidc.Error); errors.As(err, &oe) {
			detail = oe.Description
		}
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "%s", detail))
		return
	}
	target := endpoint(t, pathAuthorize) + "?" + r.PostForm.Encode()
	if len(target) > maxPostRedirect {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "the parameters are too long for the authorization endpoint"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// idTokenHint holds the claims of an ID token hint that the provider uses.
type idTokenHint struct {
	Issuer   string        `json:"iss"`
	Subject  string        `json:"sub"`
	Audience oidc.Audience `json:"aud"`
}
