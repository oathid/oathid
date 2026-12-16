package oidc_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/oidc"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// These tests examine an issue of a refresh token and a revocation that occur at
// the same time. A test hook stops the issue at a named stage, for example after
// the locks of the issue. Then the test starts the revocation, waits until the
// database shows that the revocation waits for a lock, and lets the issue go on.
// Thus the order of the two transactions is always the same.

const (
	webClient = "cli_web"
	webSecret = "web-secret-value"
)

// result is the response of a request of a goroutine.
type result struct {
	status int
	body   map[string]any
	err    error
}

// send sends a form without t.Fatal, thus a goroutine can call it.
func (e *env) send(path string, form url.Values, user, pass string) result {
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if user != "" {
		req.SetBasicAuth(url.QueryEscape(user), url.QueryEscape(pass))
	}
	resp, err := e.http.Do(req)
	if err != nil {
		return result{err: err}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	return result{status: resp.StatusCode, body: body}
}

func (e *env) spaRefresh(rt string) result {
	return e.send("/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {spaClient}}, "", "")
}

func (e *env) webRefresh(rt string) result {
	return e.send("/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, webClient, webSecret)
}

func (e *env) webPublicRefresh(rt string) result {
	return e.send("/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {webClient}}, "", "")
}

func (e *env) spaRevoke(rt string) result {
	return e.send("/oauth2/revoke", url.Values{"token": {rt}, "client_id": {spaClient}}, "", "")
}

// lockWait tells if a connection of the test database waits for a lock.
func lockWait(ctx context.Context, e *env) bool {
	var n int
	err := e.s.Pool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
		WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&n)
	return err == nil && n > 0
}

// waitForLockWait waits until a connection of the test database waits for a lock,
// or until done gets a value. It examines the state of the database. It does not
// wait for a specified time. It returns false if no connection waited for a lock.
func waitForLockWait(e *env, done <-chan result) (result, bool) {
	ctx, cancel := context.WithTimeout(e.ctx, 30*time.Second)
	defer cancel()
	for {
		if lockWait(ctx, e) {
			return result{}, true
		}
		select {
		case r := <-done:
			return r, false
		case <-ctx.Done():
			return result{err: ctx.Err()}, false
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// concurrent stops the issue at the stage, starts the revocation, waits until the
// revocation waits for a lock, and then lets the issue go on. It returns the
// responses of the issue and of the revocation.
func concurrent(t *testing.T, e *env, stage string, issue func() result, revoke func() result) (result, result) {
	t.Helper()
	stopped, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	restore := oidc.SetTestHook(func(s string) {
		if s != stage {
			return
		}
		once.Do(func() {
			close(stopped)
			<-release
		})
	})
	issued := make(chan result, 1)
	go func() { issued <- issue() }()
	select {
	case <-stopped:
	case r := <-issued:
		restore()
		t.Fatalf("the issue did not stop at the stage %s: %d %v %v", stage, r.status, r.body, r.err)
	}
	revoked := make(chan result, 1)
	go func() { revoked <- revoke() }()
	rr, waited := waitForLockWait(e, revoked)
	close(release)
	ri := <-issued
	if !waited {
		if rr.status == 0 && rr.err == nil {
			rr = <-revoked
		}
		restore()
		t.Fatalf("the revocation did not wait for a lock of the issue: %d %v %v", rr.status, rr.body, rr.err)
	}
	rr = <-revoked
	restore()
	return ri, rr
}

// tx runs fn in a transaction and gives the result of a revocation.
func (e *env) tx(fn func(q *store.Q) error) result {
	if err := e.s.Tx(e.ctx, fn); err != nil {
		return result{err: err}
	}
	return result{status: http.StatusOK}
}

// mustOK stops the test if the request did not give 200.
func mustOK(t *testing.T, what string, r result) {
	t.Helper()
	if r.err != nil || r.status != http.StatusOK {
		t.Fatalf("%s: %d %v %v", what, r.status, r.body, r.err)
	}
}

// revokedToken stops the test if the refresh token is not revoked in the store, or
// if a refresh with it works.
func (e *env) revokedToken(t *testing.T, what, rt string, refresh func(string) result) {
	t.Helper()
	var revokedAt *time.Time
	if err := e.s.Pool().QueryRow(e.ctx, `SELECT revoked_at FROM refresh_tokens WHERE tenant_id = $1 AND token_hash = $2`,
		e.ten.ID, id.Hash(rt)).Scan(&revokedAt); err != nil {
		t.Fatal(err)
	}
	r := refresh(rt)
	if r.status == http.StatusOK {
		t.Errorf("%s: a refresh with the refresh token works after the revocation", what)
	}
	if revokedAt == nil {
		t.Errorf("%s: the refresh token is not revoked in the store", what)
	}
}

// addWebClient adds a confidential first-party client that can use refresh tokens.
func (e *env) addWebClient(q *store.Q) error {
	hash := id.HashString(webSecret)
	return q.CreateClient(e.ctx, &store.Client{TenantID: e.ten.ID, ID: webClient, Name: "Web", FirstParty: true,
		RedirectURIs: []string{spaRedirect}, GrantTypes: []string{"authorization_code", "refresh_token"},
		Scopes: []string{"openid", "offline_access"}, TokenEndpointAuthMethod: "client_secret_basic",
		SecretHash: &hash, IDTokenAlg: "RS256"})
}

// webToken adds the web client and a refresh token of the web client for the
// session, and returns the refresh token.
func (e *env) webToken(t *testing.T, identityID, sessionID string) string {
	t.Helper()
	raw := id.Secret(32)
	now := time.Now().UTC()
	err := e.s.Tx(e.ctx, func(q *store.Q) error {
		if _, err := q.GetClient(e.ctx, e.ten.ID, webClient); err != nil {
			if err := e.addWebClient(q); err != nil {
				return err
			}
		}
		return q.CreateRefreshToken(e.ctx, &store.RefreshToken{TenantID: e.ten.ID, ID: id.New(id.Refresh),
			TokenHash: id.Hash(raw), SessionID: &sessionID, IdentityID: identityID, ClientID: webClient,
			Scopes: []string{"openid", "offline_access"}, Audience: []string{e.ten.Issuer}, AuthTime: now,
			AMR: []string{"email_code"}, ACR: session.AAL1, ExpiresAt: now.Add(24 * time.Hour)})
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// changeClient changes the web client and revokes its refresh tokens, in the order
// of the Admin API (updateClient).
func (e *env) changeClient(change func(c *store.Client)) result {
	return e.updateClient(change, true)
}

// updateClient changes the web client. If revoke is true, it also revokes the
// refresh tokens of the client, as the Admin API does for some changes.
func (e *env) updateClient(change func(c *store.Client), revoke bool) result {
	return e.tx(func(q *store.Q) error {
		c, err := q.GetClient(e.ctx, e.ten.ID, webClient)
		if err != nil {
			return err
		}
		change(c)
		if err := q.UpdateClient(e.ctx, c, c.Version); err != nil || !revoke {
			return err
		}
		_, err = q.RevokeClientTokens(e.ctx, e.ten.ID, webClient, time.Now().UTC())
		return err
	})
}

// deleteClient deletes the web client and revokes its refresh tokens, in the order
// of the Admin API (deleteClient).
func (e *env) deleteClient() result {
	return e.tx(func(q *store.Q) error {
		if err := q.DeleteClient(e.ctx, e.ten.ID, webClient); err != nil {
			return err
		}
		_, err := q.RevokeClientTokens(e.ctx, e.ten.ID, webClient, time.Now().UTC())
		return err
	})
}

func toPublic(c *store.Client) { c.TokenEndpointAuthMethod, c.SecretHash = "none", nil }

func withoutRefreshGrant(c *store.Client) { c.GrantTypes = []string{"authorization_code"} }

func withRefreshGrant(c *store.Client) {
	c.GrantTypes = []string{"authorization_code", "refresh_token"}
}

// TestRefreshAndSessionRevocation: the person revokes the session of the refresh
// token during a refresh (sign-out, DELETE /v1/sessions/{id}, a password change).
func TestRefreshAndSessionRevocation(t *testing.T) {
	e := newEnv(t)
	_, sess, cookie := e.signIn("conc1@example.com", "Conc")
	rt1 := e.codeTokens(cookie, "openid offline_access")["refresh_token"].(string)
	ri, rr := concurrent(t, e, "refresh.locked", func() result { return e.spaRefresh(rt1) }, func() result {
		return e.tx(func(q *store.Q) error {
			s, err := q.GetSessionForUpdate(e.ctx, e.ten.ID, sess.ID)
			if err != nil {
				return err
			}
			return e.sessions.Revoke(e.ctx, q, e.ten.ID, s, session.CauseSignOut, nil)
		})
	})
	mustOK(t, "refresh", ri)
	mustOK(t, "session revocation", rr)
	e.revokedToken(t, "session revocation", ri.body["refresh_token"].(string), e.spaRefresh)
}

// TestRefreshAndRevocationOfAllSessions: an administrator revokes all sessions of
// the identity during a refresh.
func TestRefreshAndRevocationOfAllSessions(t *testing.T) {
	e := newEnv(t)
	ident, _, cookie := e.signIn("conc2@example.com", "Conc")
	rt1 := e.codeTokens(cookie, "openid offline_access")["refresh_token"].(string)
	ri, rr := concurrent(t, e, "refresh.locked", func() result { return e.spaRefresh(rt1) }, func() result {
		return e.tx(func(q *store.Q) error {
			return e.sessions.RevokeAll(e.ctx, q, e.ten.ID, ident.ID, session.CauseAdmin)
		})
	})
	mustOK(t, "refresh", ri)
	mustOK(t, "revocation of all sessions", rr)
	e.revokedToken(t, "revocation of all sessions", ri.body["refresh_token"].(string), e.spaRefresh)
}

// TestRefreshAndRevokeEndpoint: the client revokes its refresh token (RFC 7009)
// during a refresh with the same token.
func TestRefreshAndRevokeEndpoint(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("conc3@example.com", "Conc")
	rt1 := e.codeTokens(cookie, "openid offline_access")["refresh_token"].(string)
	ri, rr := concurrent(t, e, "refresh.locked", func() result { return e.spaRefresh(rt1) }, func() result { return e.spaRevoke(rt1) })
	mustOK(t, "refresh", ri)
	mustOK(t, "revoke endpoint", rr)
	e.revokedToken(t, "revoke endpoint", ri.body["refresh_token"].(string), e.spaRefresh)
}

// TestRefreshAndClientChanges: an administrator changes the client during a
// refresh. Each change revokes the refresh tokens of the client.
func TestRefreshAndClientChanges(t *testing.T) {
	t.Run("public client", func(t *testing.T) {
		e := newEnv(t)
		ident, sess, _ := e.signIn("conc4@example.com", "Conc")
		rt1 := e.webToken(t, ident.ID, sess.ID)
		ri, rr := concurrent(t, e, "refresh.locked", func() result { return e.webRefresh(rt1) },
			func() result { return e.changeClient(toPublic) })
		mustOK(t, "refresh", ri)
		mustOK(t, "change to a public client", rr)
		e.revokedToken(t, "change to a public client", ri.body["refresh_token"].(string), e.webPublicRefresh)
	})
	t.Run("removal and return of the refresh grant", func(t *testing.T) {
		e := newEnv(t)
		ident, sess, _ := e.signIn("conc5@example.com", "Conc")
		rt1 := e.webToken(t, ident.ID, sess.ID)
		ri, rr := concurrent(t, e, "refresh.locked", func() result { return e.webRefresh(rt1) },
			func() result { return e.changeClient(withoutRefreshGrant) })
		mustOK(t, "refresh", ri)
		mustOK(t, "removal of the refresh grant", rr)
		// The Admin API does not revoke tokens when a client gets a grant.
		mustOK(t, "return of the refresh grant", e.updateClient(withRefreshGrant, false))
		e.revokedToken(t, "removal and return of the refresh grant", ri.body["refresh_token"].(string), e.webRefresh)
	})
	t.Run("delete and a new client with the same ID", func(t *testing.T) {
		e := newEnv(t)
		ident, sess, _ := e.signIn("conc6@example.com", "Conc")
		rt1 := e.webToken(t, ident.ID, sess.ID)
		ri, rr := concurrent(t, e, "refresh.locked", func() result { return e.webRefresh(rt1) },
			func() result { return e.deleteClient() })
		mustOK(t, "refresh", ri)
		mustOK(t, "delete of the client", rr)
		mustOK(t, "new client", e.tx(e.addWebClient))
		e.revokedToken(t, "delete and a new client with the same ID", ri.body["refresh_token"].(string), e.webRefresh)
	})
}

// webCode signs in to the web client with the authorization code flow and returns
// the code and its verifier.
func (e *env) webCode(cookie string) (code, verifier string) {
	e.t.Helper()
	verifier, challenge := pkce()
	q := url.Values{
		"response_type": {"code"}, "client_id": {webClient}, "redirect_uri": {spaRedirect},
		"scope": {"openid offline_access"}, "state": {"st1"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	resp := e.get("/oauth2/authorize?"+q.Encode(), cookie, nil)
	resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || resp.StatusCode != http.StatusFound || loc.Query().Get("code") == "" {
		e.t.Fatalf("authorize: %d %s %v", resp.StatusCode, resp.Header.Get("Location"), err)
	}
	return loc.Query().Get("code"), verifier
}

func (e *env) webExchange(code, verifier string) result {
	return e.send("/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {spaRedirect}, "code_verifier": {verifier}}, webClient, webSecret)
}

// webTokenCount gives the count of the refresh tokens of the web client.
func (e *env) webTokenCount(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.s.Pool().QueryRow(e.ctx, `SELECT count(*) FROM refresh_tokens WHERE tenant_id = $1 AND client_id = $2`,
		e.ten.ID, webClient).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestCodeExchangeAndClientChange: an administrator changes the client to a public
// client while an exchange of a code issues a refresh token.
func TestCodeExchangeAndClientChange(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("conc7@example.com", "Conc")
	mustOK(t, "web client", e.tx(e.addWebClient))
	code, verifier := e.webCode(cookie)
	ri, rr := concurrent(t, e, "code.locked", func() result { return e.webExchange(code, verifier) },
		func() result { return e.changeClient(toPublic) })
	mustOK(t, "exchange", ri)
	mustOK(t, "change to a public client", rr)
	e.revokedToken(t, "exchange and change to a public client", ri.body["refresh_token"].(string), e.webPublicRefresh)
}

// TestCodeExchangeAfterChange: a change occurs after the authentication of the
// client and before the issue of the refresh token of an exchange. The issue
// examines the client and the session again with its locks.
func TestCodeExchangeAfterChange(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(e *env, sid string) result
		// status and errCode are the response of the exchange.
		status  int
		errCode string
	}{
		{"public client", func(e *env, _ string) result { return e.changeClient(toPublic) }, http.StatusUnauthorized, "invalid_client"},
		{"delete and a new client with the same ID", func(e *env, _ string) result {
			if r := e.deleteClient(); r.err != nil {
				return r
			}
			return e.tx(e.addWebClient)
		}, http.StatusUnauthorized, "invalid_client"},
		{"removal of the refresh grant", func(e *env, _ string) result { return e.changeClient(withoutRefreshGrant) }, http.StatusOK, ""},
		{"removal of the redirect URI", func(e *env, _ string) result {
			// The calls of the Admin API: the update and the removal of the codes.
			return e.tx(func(q *store.Q) error {
				c, err := q.GetClient(e.ctx, e.ten.ID, webClient)
				if err != nil {
					return err
				}
				c.RedirectURIs = []string{"https://other.example/callback"}
				if err := q.UpdateClient(e.ctx, c, c.Version); err != nil {
					return err
				}
				_, err = q.DeleteClientCodes(e.ctx, e.ten.ID, webClient, []string{spaRedirect})
				return err
			})
		}, http.StatusBadRequest, "invalid_grant"},
		{"different authentication method with the same secret", func(e *env, _ string) result {
			return e.updateClient(func(c *store.Client) { c.TokenEndpointAuthMethod = "client_secret_post" }, false)
		}, http.StatusUnauthorized, "invalid_client"},
		{"new client secret", func(e *env, _ string) result {
			// A rotation of the secret does not revoke the refresh tokens.
			return e.updateClient(func(c *store.Client) {
				h := id.HashString("new-web-secret")
				c.SecretHash = &h
			}, false)
		}, http.StatusUnauthorized, "invalid_client"},
		{"session revocation", func(e *env, sid string) result {
			return e.tx(func(q *store.Q) error {
				s, err := q.GetSessionForUpdate(e.ctx, e.ten.ID, sid)
				if err != nil {
					return err
				}
				return e.sessions.Revoke(e.ctx, q, e.ten.ID, s, session.CauseSignOut, nil)
			})
		}, http.StatusBadRequest, "invalid_grant"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			_, sess, cookie := e.signIn("conc8@example.com", "Conc")
			mustOK(t, "web client", e.tx(e.addWebClient))
			code, verifier := e.webCode(cookie)
			var changed result
			restore := oidc.SetTestHook(func(s string) {
				if s == "code.before_lock" {
					changed = c.change(e, sess.ID)
				}
			})
			r := e.webExchange(code, verifier)
			restore()
			mustOK(t, "change", changed)
			if r.status != c.status || (c.errCode != "" && r.body["error"] != c.errCode) {
				t.Fatalf("exchange: %d %v, want %d %s", r.status, r.body, c.status, c.errCode)
			}
			if r.body["refresh_token"] != nil || e.webTokenCount(t) != 0 {
				t.Fatalf("the exchange issued a refresh token: %v", r.body)
			}
		})
	}
}

// TestRevokeRotatedRefreshToken: a revocation with a refresh token that was used
// gets the response of a refresh with it. OathID revokes the session and records
// the reuse. The newer refresh token stops.
func TestRevokeRotatedRefreshToken(t *testing.T) {
	e := newEnv(t)
	_, sess, cookie := e.signIn("conc9@example.com", "Conc")
	rt1 := e.codeTokens(cookie, "openid offline_access")["refresh_token"].(string)
	r := e.spaRefresh(rt1)
	mustOK(t, "refresh", r)
	rt2 := r.body["refresh_token"].(string)
	if r := e.spaRevoke(rt1); r.status != http.StatusOK || len(r.body) != 0 {
		t.Fatalf("revoke: %d %v", r.status, r.body)
	}
	got, err := e.s.Q().GetSession(e.ctx, e.ten.ID, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.RevokedAt == nil || got.RevokeCause == nil || *got.RevokeCause != session.CauseRefreshReuse {
		t.Fatalf("the session is not revoked for a reuse: %+v", got)
	}
	evs, _, err := e.s.Q().ListAuditEvents(e.ctx, e.ten.ID, store.AuditFilter{Action: "risk.decision"}, store.Page{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || !slices.Contains(evs[0].CauseCodes, risk.CauseRefreshReuse) {
		t.Fatalf("not one risk.decision audit event with refresh_token_reuse: %+v", evs)
	}
	// A second revocation with the same token gets 200 and no second decision.
	mustOK(t, "second revoke", e.spaRevoke(rt1))
	evs, _, err = e.s.Q().ListAuditEvents(e.ctx, e.ten.ID, store.AuditFilter{Action: "risk.decision"}, store.Page{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 {
		t.Fatalf("a second revocation with a reused token gave %d risk decisions", len(evs))
	}
	e.revokedToken(t, "newer refresh token", rt2, e.spaRefresh)
}

// TestRevokeEndpointRevokesTheGrant: a revocation revokes each refresh token of the
// session of the token for the client. The refresh tokens of a different client and
// of a different session stay.
func TestRevokeEndpointRevokesTheGrant(t *testing.T) {
	e := newEnv(t)
	ident, sess, cookie := e.signIn("conc10@example.com", "Conc")
	rtA := e.codeTokens(cookie, "openid offline_access")["refresh_token"].(string)
	rtB := e.codeTokens(cookie, "openid offline_access")["refresh_token"].(string)
	web := e.webToken(t, ident.ID, sess.ID)
	var cookie2 string
	if err := e.s.Tx(e.ctx, func(q *store.Q) error {
		var err error
		_, cookie2, err = e.sessions.Create(e.ctx, q, e.ten, session.CreateParams{
			IdentityID: ident.ID, AMR: []string{"email_code"}, ACR: session.AAL1, ClientID: spaClient,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	rtC := e.codeTokens(cookie2, "openid offline_access")["refresh_token"].(string)

	mustOK(t, "revoke", e.spaRevoke(rtA))
	e.revokedToken(t, "the revoked refresh token", rtA, e.spaRefresh)
	e.revokedToken(t, "a refresh token of the same session and client", rtB, e.spaRefresh)
	mustOK(t, "a refresh token of a different client in the same session", e.webRefresh(web))
	mustOK(t, "a refresh token of the same client in a different session", e.spaRefresh(rtC))
}

// TestRevokeEndpointLockOrder: a refresh and a revocation with the same rotated
// refresh token. The refresh has the lock of the session and waits before the lock
// of the refresh token. The revocation must take the locks in the same order, else
// the two transactions wait for each other.
func TestRevokeEndpointLockOrder(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("conc11@example.com", "Conc")
	rt1 := e.codeTokens(cookie, "openid offline_access")["refresh_token"].(string)
	mustOK(t, "first refresh", e.spaRefresh(rt1))
	ri, rr := concurrent(t, e, "refresh.session_locked", func() result { return e.spaRefresh(rt1) },
		func() result { return e.spaRevoke(rt1) })
	if ri.err != nil || ri.status != http.StatusBadRequest || ri.body["error"] != "invalid_grant" {
		t.Fatalf("refresh with the rotated token: %d %v %v", ri.status, ri.body, ri.err)
	}
	mustOK(t, "revocation with the rotated token", rr)
}

// TestRefreshLockOrder: a revocation of the session of a refresh token starts after
// the refresh read the token and before the refresh took a lock. The refresh must
// take its locks in the order of lockGrant (the session before the refresh token),
// else the two transactions wait for each other. The revocation goes first, thus
// the refresh gets invalid_grant.
func TestRefreshLockOrder(t *testing.T) {
	e := newEnv(t)
	_, sess, cookie := e.signIn("conc12@example.com", "Conc")
	rt1 := e.codeTokens(cookie, "openid offline_access")["refresh_token"].(string)
	stopped, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	restore := oidc.SetTestHook(func(s string) {
		if s == "refresh.read" {
			once.Do(func() {
				close(stopped)
				<-release
			})
		}
	})
	defer restore()
	issued := make(chan result, 1)
	go func() { issued <- e.spaRefresh(rt1) }()
	<-stopped
	revoked := make(chan result, 1)
	go func() {
		revoked <- e.tx(func(q *store.Q) error {
			s, err := q.GetSessionForUpdate(e.ctx, e.ten.ID, sess.ID)
			if err != nil {
				return err
			}
			return e.sessions.Revoke(e.ctx, q, e.ten.ID, s, session.CauseSignOut, nil)
		})
	}()
	// The revocation ends, or it waits for a lock of the refresh.
	var rr result
	done := false
	ctx, cancel := context.WithTimeout(e.ctx, 30*time.Second)
	defer cancel()
	for !done {
		select {
		case rr = <-revoked:
			done = true
		case <-ctx.Done():
			t.Fatal("the revocation does not end and does not wait for a lock")
		case <-time.After(5 * time.Millisecond):
			var n int
			if err := e.s.Pool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
				WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n > 0 {
				close(release)
				rr, done = <-revoked, true
				release = nil
			}
		}
	}
	if release != nil {
		close(release)
	}
	ri := <-issued
	mustOK(t, "session revocation", rr)
	if ri.err != nil || ri.status != http.StatusBadRequest || ri.body["error"] != "invalid_grant" {
		t.Fatalf("refresh after the revocation: %d %v %v", ri.status, ri.body, ri.err)
	}
}

// TestRefreshUsesClientUnderLock: an administrator removes a scope from the client
// after the authentication of the client and before the locks of a refresh. The
// refresh gives only the scopes of the client with the lock.
func TestRefreshUsesClientUnderLock(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("conc13@example.com", "Conc")
	rt1 := e.codeTokens(cookie, "openid email offline_access")["refresh_token"].(string)
	var changed result
	restore := oidc.SetTestHook(func(s string) {
		if s != "refresh.read" {
			return
		}
		changed = e.tx(func(q *store.Q) error {
			c, err := q.GetClient(e.ctx, e.ten.ID, spaClient)
			if err != nil {
				return err
			}
			c.Scopes = []string{"openid", "profile", "offline_access"}
			return q.UpdateClient(e.ctx, c, c.Version)
		})
	})
	r := e.spaRefresh(rt1)
	restore()
	mustOK(t, "removal of the scope email", changed)
	mustOK(t, "refresh", r)
	if r.body["scope"] != "openid offline_access" {
		t.Fatalf("refresh scope %v, want openid offline_access", r.body["scope"])
	}
}
