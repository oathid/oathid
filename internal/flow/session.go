package flow

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// sessionIdentifier is one identifier in the Session schema.
type sessionIdentifier struct {
	Type     string `json:"type"`
	Value    string `json:"value"`
	Verified bool   `json:"verified"`
}

// sessionIdentity is the SessionIdentity schema.
type sessionIdentity struct {
	ID          string              `json:"id"`
	Traits      json.RawMessage     `json:"traits"`
	Identifiers []sessionIdentifier `json:"identifiers"`
}

// sessionResponse is the Session schema.
type sessionResponse struct {
	ID              string          `json:"id"`
	Identity        sessionIdentity `json:"identity"`
	AuthenticatedAt string          `json:"authenticated_at"`
	ExpiresAt       string          `json:"expires_at"`
	AMR             []string        `json:"amr"`
	ACR             string          `json:"acr"`
	// CSRFToken is set in browser mode only (the session comes from the cookie).
	CSRFToken string `json:"csrf_token,omitempty"`
}

// accessClaims are the claims of an access token that the session endpoints read.
type accessClaims struct {
	Iss      string          `json:"iss"`
	Aud      json.RawMessage `json:"aud"`
	Exp      float64         `json:"exp"`
	Sid      string          `json:"sid"`
	ClientID string          `json:"client_id"`
}

// hasAudience tells if the "aud" claim (a string or a list) contains v.
func (c accessClaims) hasAudience(v string) bool {
	var one string
	if json.Unmarshal(c.Aud, &one) == nil {
		return one == v
	}
	var many []string
	if json.Unmarshal(c.Aud, &many) == nil {
		for _, a := range many {
			if a == v {
				return true
			}
		}
	}
	return false
}

// currentSession returns the session of the bearer access token, else of the session
// cookie. It returns session.ErrNoSession if there is no active session.
func (e *Engine) currentSession(r *http.Request, t *store.Tenant) (*store.Session, error) {
	auth := r.Header.Get("Authorization")
	if auth != "" {
		scheme, token, ok := strings.Cut(auth, " ")
		token = strings.TrimSpace(token)
		if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || len(token) > 8192 {
			return nil, session.ErrNoSession
		}
		var c accessClaims
		if err := e.d.Keys.Verify(r.Context(), t.ID, token, "at+jwt", &c); err != nil {
			if errors.Is(err, keys.ErrInvalidToken) {
				return nil, session.ErrNoSession
			}
			return nil, err
		}
		if c.Iss != t.Issuer || !c.hasAudience(t.Issuer) || c.Sid == "" || float64(time.Now().Unix()) >= c.Exp {
			return nil, session.ErrNoSession
		}
		// Only the token of a first-party client gives the whole identity and can end
		// the session.
		cl, err := e.d.Store.Q().GetClient(r.Context(), t.ID, c.ClientID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && !cl.FirstParty) {
			return nil, session.ErrNoSession
		}
		if err != nil {
			return nil, err
		}
		return e.d.Sessions.Active(r.Context(), t, c.Sid)
	}
	return e.d.Sessions.FromRequest(r, t)
}

// checkCSRF protects the state-changing session requests of a browser against CSRF.
// A request with the session cookie must send the header X-OathID-CSRF with the CSRF
// token of the session (GET /v1/session gives it). A missing header gives 403
// csrf_invalid only if required is true. An incorrect value always gives 403
// csrf_invalid. A request with an Authorization header (a bearer token) skips the
// check: it does not use the cookie.
func checkCSRF(r *http.Request, t *store.Tenant, required bool) error {
	if r.Header.Get("Authorization") != "" {
		return nil
	}
	got := r.Header.Get(csrfHeader)
	if got == "" && !required {
		return nil
	}
	if !session.CheckCSRF(session.CookieToken(r, t), got) {
		return httpx.E(httpx.ErrCSRFInvalid, "")
	}
	return nil
}

func (e *Engine) handleGetSession(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t := tenant.FromContext(ctx)
	if t == nil {
		httpx.NotFound(w, r)
		return
	}
	s, err := e.currentSession(r, t)
	if errors.Is(err, session.ErrNoSession) {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrUnauthenticated, ""))
		return
	}
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	ident, err := e.d.Store.Q().GetIdentity(ctx, t.ID, s.IdentityID)
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrUnauthenticated, ""))
		return
	}
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	resp := sessionResponse{
		ID: s.ID,
		Identity: sessionIdentity{
			ID: ident.ID, Traits: ident.Traits, Identifiers: []sessionIdentifier{},
		},
		AuthenticatedAt: s.AuthenticatedAt.UTC().Format(time.RFC3339),
		ExpiresAt:       s.ExpiresAt.UTC().Format(time.RFC3339),
		AMR:             s.AMR,
		ACR:             s.ACR,
	}
	if r.Header.Get("Authorization") == "" {
		resp.CSRFToken = session.CSRFToken(session.CookieToken(r, t))
	}
	if len(resp.Identity.Traits) == 0 {
		resp.Identity.Traits = json.RawMessage(`{}`)
	}
	if resp.AMR == nil {
		resp.AMR = []string{}
	}
	for _, idf := range ident.Identifiers {
		resp.Identity.Identifiers = append(resp.Identity.Identifiers, sessionIdentifier{Type: idf.Type, Value: idf.Value, Verified: idf.Verified})
	}
	httpx.WriteJSON(w, http.StatusOK, resp)
}

func (e *Engine) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t := tenant.FromContext(ctx)
	if t == nil {
		httpx.NotFound(w, r)
		return
	}
	s, err := e.currentSession(r, t)
	if errors.Is(err, session.ErrNoSession) {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrUnauthenticated, ""))
		return
	}
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	// The released UIs of 0.1 do not send the CSRF header yet. Thus this endpoint
	// accepts a request without it, but refuses an incorrect value. A later breaking
	// change sets required to true.
	if err := checkCSRF(r, t, false); err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	ctx = audit.WithActor(ctx, audit.Actor{Type: audit.ActorIdentity, ID: s.IdentityID, IP: httpx.ClientIP(r)})
	if err := e.d.Store.Tx(ctx, func(q *store.Q) error {
		return e.d.Sessions.Revoke(ctx, q, t.ID, s, session.CauseSignOut, nil)
	}); err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	session.ClearCookie(w, t)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// legalLink is one legal link of a theme.
type legalLink struct {
	Key  string `json:"key"`
	Text string `json:"text,omitempty"`
	URL  string `json:"url"`
}

// themeDocument is the ThemeDocument schema. TokensDark is nil if the theme has no
// colors for the dark scheme.
type themeDocument struct {
	ID         string                       `json:"id"`
	Name       string                       `json:"name,omitempty"`
	Tokens     map[string]string            `json:"tokens"`
	TokensDark map[string]string            `json:"tokens_dark,omitempty"`
	LogoURL    *string                      `json:"logo_url"`
	LegalLinks []legalLink                  `json:"legal_links"`
	Languages  []string                     `json:"languages"`
	Texts      map[string]map[string]string `json:"texts"`
}

// builtinTheme returns the built-in theme.
func builtinTheme() themeDocument {
	return themeDocument{
		ID: "default", Name: "Default",
		Tokens: map[string]string{
			"color-primary": "#0b5fff", "color-background": "#ffffff", "color-text": "#111827",
			"font-family": "system-ui, sans-serif", "radius": "8px",
		},
		LegalLinks: []legalLink{}, Languages: []string{"en"}, Texts: map[string]map[string]string{},
	}
}

// themeFromStore returns the ThemeDocument of a stored theme.
func themeFromStore(th *store.Theme) (themeDocument, error) {
	var doc themeDocument
	if len(th.Document) > 0 {
		if err := json.Unmarshal(th.Document, &doc); err != nil {
			return doc, fmt.Errorf("theme %s: %w", th.ID, err)
		}
	}
	doc.ID, doc.Name = th.ID, th.Name
	if doc.Tokens == nil {
		doc.Tokens = map[string]string{}
	}
	if doc.LegalLinks == nil {
		doc.LegalLinks = []legalLink{}
	}
	if doc.Languages == nil {
		doc.Languages = []string{"en"}
	}
	if doc.Texts == nil {
		doc.Texts = map[string]map[string]string{}
	}
	return doc, nil
}

// etagMatch tells if the If-None-Match header matches the ETag.
func etagMatch(header, etag string) bool {
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimPrefix(strings.TrimSpace(part), "W/")
		if part == "*" || part == etag {
			return true
		}
	}
	return false
}

func (e *Engine) handleTheme(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t := tenant.FromContext(ctx)
	if t == nil {
		httpx.NotFound(w, r)
		return
	}
	q := e.d.Store.Q()
	clientID := r.URL.Query().Get("client_id")
	var th *store.Theme
	if clientID != "" {
		if len(clientID) > 200 {
			httpx.NotFound(w, r)
			return
		}
		c, err := q.GetClient(ctx, t.ID, clientID)
		if errors.Is(err, store.ErrNotFound) {
			httpx.NotFound(w, r)
			return
		}
		if err != nil {
			httpx.WriteProblem(w, r, err)
			return
		}
		if c.ThemeID != nil && *c.ThemeID != "" {
			th, err = q.GetTheme(ctx, t.ID, *c.ThemeID)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				httpx.WriteProblem(w, r, err)
				return
			}
		}
	}
	if th == nil {
		var err error
		th, err = q.ThemeForClient(ctx, t.ID, clientID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			httpx.WriteProblem(w, r, err)
			return
		}
	}
	doc := builtinTheme()
	etag := `"default-v1"`
	if th != nil {
		var err error
		if doc, err = themeFromStore(th); err != nil {
			httpx.WriteProblem(w, r, err)
			return
		}
		etag = fmt.Sprintf(`"%s-v%d"`, th.ID, th.Version)
	}
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "public, max-age=300")
	if inm := r.Header.Get("If-None-Match"); inm != "" && etagMatch(inm, etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, doc)
}
