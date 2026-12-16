package flow

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/oathid/oathid/ext/social"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

// The native mode of the redirect nodes (issue #36, record 0032, items 26, 54 and
// 55):
//
//   - A native flow with return_to (a redirect URI of the client) has the redirect
//     nodes. Their start URLs have the query parameter start: one value for each
//     flow, which only a holder of the flow token reads. The first start uses it.
//     When the flow returns to the step of the redirect nodes, it gets a new value.
//   - The start makes the flow step connection_return and sends the system browser
//     to the provider. The callback examines the state: the system browser has no
//     flow cookie.
//   - After the callback, OathID keeps the account at the provider in the flow and
//     sends the browser to return_to with the flow ID and a one-time code. After a
//     failure, the browser goes to return_to with error=connection_failed.
//   - At the step connection_return, the app sends the code and the PKCE verifier of
//     the start of the flow. Only then does the sign-in continue. Thus a different
//     app cannot use a stolen code.

// stepConnectionReturn is the step of a native flow from the start URL to the return
// of the system browser.
const stepConnectionReturn = "connection_return"

// returnCodeTTL is the lifetime of the one-time code of the return URI.
const returnCodeTTL = 5 * time.Minute

func init() {
	registerStep(stepConnectionReturn, stepDef{handle: handleConnectionReturn, build: buildConnectionReturn})
}

// errStartInvalid is the problem of a start URL with a used or incorrect start value.
var errStartInvalid = httpx.E(httpx.ErrForbidden, "the start value is used or not correct")

// startEqual compares the start value of a request with the start value of the
// flow in constant time. An empty value of the flow is used.
func startEqual(got, want string) bool {
	return want != "" && len(got) <= 256 && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// loadNative reads the flow of a start URL in native mode. The start value binds the
// request to the flow, in place of the flow token.
func (e *Engine) loadNative(r *http.Request, t *store.Tenant, start string) (*store.Flow, error) {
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
	if f.Mode != modeNative {
		return nil, errStartInvalid
	}
	d, err := decodeData(f)
	if err != nil {
		return nil, err
	}
	if !startEqual(start, d.NativeStart) {
		return nil, errStartInvalid
	}
	return f, nil
}

// nativeReturn returns the return_to of the flow with the query parameter flow and
// the parameters extra. It keeps the query of return_to.
func nativeReturn(f *store.Flow, extra string) (string, bool) {
	if f.ReturnTo == nil {
		return "", false
	}
	u, err := url.Parse(*f.ReturnTo)
	if err != nil {
		return "", false
	}
	add := "flow=" + url.QueryEscape(f.ID) + "&" + extra
	if u.RawQuery != "" {
		u.RawQuery += "&" + add
	} else {
		u.RawQuery = add
	}
	return u.String(), true
}

// upstreamKeep keeps the account at the provider in a native flow, and sends the
// browser to return_to with a one-time code. up is the upstream state of the
// callback: the flow must have the same sign-in at the step connection_return.
func (e *Engine) upstreamKeep(w http.ResponseWriter, r *http.Request, t *store.Tenant, f *store.Flow, c *store.Connection, up upstreamState, acct social.Account) {
	ctx := r.Context()
	code := id.Secret(32)
	kept := false
	err := e.d.Store.Tx(ctx, func(q *store.Q) error {
		cur, err := q.GetFlowForUpdate(ctx, t.ID, f.ID)
		if err != nil {
			return err
		}
		if cur.State != stateActive || cur.Step == nil || *cur.Step != stepConnectionReturn || time.Now().After(cur.ExpiresAt) {
			return nil
		}
		d, err := decodeData(cur)
		if err != nil {
			return err
		}
		u := d.Upstream
		if u == nil || u.ConnectionID != c.ID || !bytes.Equal(u.StateHash, up.StateHash) || u.Account != nil {
			return nil
		}
		exp := time.Now().UTC().Add(returnCodeTTL)
		u.Account = &keptAccount{Subject: acct.Subject, Claims: acct.Claims}
		u.ReturnHash, u.ReturnExpires = id.Hash(code), &exp
		if cur.Data, err = json.Marshal(d); err != nil {
			return err
		}
		kept = true
		return q.UpdateFlow(ctx, cur)
	})
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	if !kept {
		// The flow changed during the call to the provider, for example after the
		// action cancel.
		slog.InfoContext(ctx, "upstream sign-in failed", "tenant", t.ID, "flow", f.ID, "connection", c.ID,
			"err", "the flow changed during the call to the provider")
		code = ""
	}
	e.afterCallback(w, r, t, f, code)
}

// pkceMatches tells if the PKCE verifier agrees with the S256 challenge (RFC 7636,
// section 4.6).
func pkceMatches(verifier, challenge string) bool {
	if !pkceChallenge.MatchString(verifier) {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	return subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(challenge)) == 1
}

// buildConnectionReturn adds the nodes of the step connection_return: the text, the
// hidden inputs code and code_verifier, and the button cancel.
func buildConnectionReturn(_ *store.Flow, d *flowData, s *step) {
	name := ""
	if d.Upstream != nil {
		name = d.Upstream.Name
	}
	m := message{Key: "info.connection_wait", Text: "Complete the sign-in with {name} in the browser.", Type: "info",
		Context: map[string]any{"name": name}}
	s.Nodes = append(s.Nodes, node{Type: "text", Name: "connection_wait", Text: &m},
		inputNode("code", "hidden", true, label{Key: "field.code", Text: "Code"}, nil),
		inputNode("code_verifier", "hidden", true, label{Key: "field.code_verifier", Text: "Code verifier"}, nil),
		buttonNode("action", "cancel", lblBack))
}

// handleConnectionReturn processes a submit at the step connection_return: the code
// of the return URI with the PKCE verifier of the flow, or the action cancel. A code
// or a verifier that is not correct stops the upstream sign-in: the flow returns to
// the step of the redirect nodes with error.connection_failed.
func handleConnectionReturn(o *op, values map[string]json.RawMessage) error {
	if raw, found := values["action"]; found {
		var a string
		if err := json.Unmarshal(raw, &a); err != nil || a != "cancel" {
			return invalidValue("action")
		}
		return o.toHome()
	}
	code, ok := str(values, "code")
	if !ok {
		return invalidValue("code")
	}
	verifier, ok := str(values, "code_verifier")
	if !ok {
		return invalidValue("code_verifier")
	}
	up := o.d.Upstream
	if up == nil {
		return o.returnFailed("", "", "the flow has no account of a provider")
	}
	switch {
	case up.Account == nil || up.ReturnExpires == nil || o.now.After(*up.ReturnExpires) || !hashEqual(code, up.ReturnHash):
		return o.returnFailed(up.ConnectionID, up.Name, "the code of the return URI is not correct or expired")
	case o.d.Native == nil || !pkceMatches(verifier, o.d.Native.CodeChallenge):
		return o.returnFailed(up.ConnectionID, up.Name, "the code verifier does not agree with the code challenge of the flow")
	}
	c, err := o.q.GetConnection(o.ctx, o.t.ID, up.ConnectionID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !usable(o.f, c)) {
		return o.returnFailed(up.ConnectionID, up.Name, "the connection is not enabled")
	}
	if err != nil {
		return err
	}
	acct := social.Account{Subject: up.Account.Subject, Claims: up.Account.Claims}
	if err := o.upstreamContinue(c, *up, acct); err != nil {
		return err
	}
	// As after a browser callback, the messages of the result show at the step of
	// the redirect nodes until the next submit.
	if o.f.State == stateActive && o.f.Step != nil && *o.f.Step == upstreamHome(o.f) && len(o.fb.step) > 0 {
		o.d.Notice, o.fb.step = o.fb.step, nil
	}
	return nil
}

// returnFailed logs the cause and returns the flow to the step of the redirect
// nodes with error.connection_failed. The cause must not contain personal data.
func (o *op) returnFailed(connectionID, name, cause string) error {
	slog.InfoContext(o.ctx, "upstream sign-in failed", "tenant", o.t.ID, "flow", o.f.ID, "connection", connectionID, "err", cause)
	if err := o.toHome(); err != nil {
		return err
	}
	o.d.Notice = []message{msgConnectionFailed(name)}
	return nil
}
