package oidc_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/flow"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/identity"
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
		if err := q.LockClientTokens(e.ctx, e.ten.ID, webClient); err != nil {
			return err
		}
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
		if err := q.LockClientTokens(e.ctx, e.ten.ID, webClient); err != nil {
			return err
		}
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
		// The removal of the grant removes the codes of the client (RevokeClientTokens),
		// also the code of the exchange in progress.
		{"removal of the refresh grant", func(e *env, _ string) result { return e.changeClient(withoutRefreshGrant) }, http.StatusBadRequest, "invalid_grant"},
		{"removal of the redirect URI", func(e *env, _ string) result {
			// The calls of the Admin API: the lock, the update and the removal of the
			// codes.
			return e.tx(func(q *store.Q) error {
				if err := q.LockClientTokens(e.ctx, e.ten.ID, webClient); err != nil {
					return err
				}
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
		{"removal of the grant authorization_code", func(e *env, _ string) result {
			return e.updateClient(func(c *store.Client) { c.GrantTypes = []string{"refresh_token"} }, false)
		}, http.StatusBadRequest, "unauthorized_client"},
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
			var once sync.Once
			restore := oidc.SetTestHook(func(s string) {
				if s == "code.before_lock" {
					once.Do(func() { changed = c.change(e, sess.ID) })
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
// the refresh signed its tokens and before the refresh took a lock. The refresh must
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
		if s == "refresh.before_lock" {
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
	var once sync.Once
	restore := oidc.SetTestHook(func(s string) {
		if s != "refresh.signed" {
			return
		}
		once.Do(func() {
			changed = e.tx(func(q *store.Q) error {
				c, err := q.GetClient(e.ctx, e.ten.ID, spaClient)
				if err != nil {
					return err
				}
				c.Scopes = []string{"openid", "profile", "offline_access"}
				return q.UpdateClient(e.ctx, c, c.Version)
			})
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

// hold stops the first token request that gets to the stage. The request waits until
// release is closed. stopped is closed when the request gets to the stage.
func hold(stage string) (stopped, release chan struct{}, restore func()) {
	stopped, release = make(chan struct{}), make(chan struct{})
	var once sync.Once
	restore = oidc.SetTestHook(func(s string) {
		if s == stage {
			once.Do(func() {
				close(stopped)
				<-release
			})
		}
	})
	return stopped, release, restore
}

// revokeSession revokes the session as a sign-out does.
func (e *env) revokeSession(sessionID string) result {
	return e.tx(func(q *store.Q) error {
		s, err := q.GetSessionForUpdate(e.ctx, e.ten.ID, sessionID)
		if err != nil {
			return err
		}
		return e.sessions.Revoke(e.ctx, q, e.ten.ID, s, session.CauseSignOut, nil)
	})
}

// riskDecisions gives the count of the risk.decision audit events of the tenant.
func (e *env) riskDecisions(t *testing.T) int {
	t.Helper()
	evs, _, err := e.s.Q().ListAuditEvents(e.ctx, e.ten.ID, store.AuditFilter{Action: "risk.decision"}, store.Page{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	return len(evs)
}

// TestSignOutDoesNotWaitForTheSignature: a refresh signs its tokens without locks,
// thus a sign-out does not wait for the before_token hook of a refresh. The refresh
// examines the session again with its locks and gives no tokens.
func TestSignOutDoesNotWaitForTheSignature(t *testing.T) {
	e := newEnv(t)
	_, sess, cookie := e.signIn("conc14@example.com", "Conc")
	rt1 := e.codeTokens(cookie, "openid offline_access")["refresh_token"].(string)
	stopped, release, restore := hold("refresh.signed")
	defer restore()
	issued := make(chan result, 1)
	go func() { issued <- e.spaRefresh(rt1) }()
	<-stopped
	revoked := make(chan result, 1)
	go func() { revoked <- e.revokeSession(sess.ID) }()
	rr, waited := waitForLockWait(e, revoked)
	close(release)
	ri := <-issued
	if waited {
		<-revoked
		t.Fatal("the sign-out waits for a lock of a refresh during its signature")
	}
	mustOK(t, "sign-out", rr)
	if ri.status != http.StatusBadRequest || ri.body["error"] != "invalid_grant" {
		t.Fatalf("refresh after the sign-out: %d %v %v", ri.status, ri.body, ri.err)
	}
	var n int
	if err := e.s.Pool().QueryRow(e.ctx, `SELECT count(*) FROM refresh_tokens WHERE tenant_id = $1 AND session_id = $2`,
		e.ten.ID, sess.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("the session has %d refresh tokens, want 1", n)
	}
}

// TestClientChangeDoesNotWaitWithoutEnd: token requests of a client that come one
// after the other cannot make a change of the client wait without end. A request
// that comes after the change waits behind it.
func TestClientChangeDoesNotWaitWithoutEnd(t *testing.T) {
	e := newEnv(t)
	_, _, cookieA := e.signIn("conc15a@example.com", "Conc")
	_, _, cookieB := e.signIn("conc15b@example.com", "Conc")
	rtA := e.codeTokens(cookieA, "openid offline_access")["refresh_token"].(string)
	rtB := e.codeTokens(cookieB, "openid offline_access")["refresh_token"].(string)
	firstStopped, secondStopped := make(chan struct{}), make(chan struct{})
	release1, release2 := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	n := 0
	restore := oidc.SetTestHook(func(s string) {
		if s != "refresh.locked" {
			return
		}
		mu.Lock()
		n++
		k := n
		mu.Unlock()
		switch k {
		case 1:
			close(firstStopped)
			<-release1
		case 2:
			close(secondStopped)
			<-release2
		}
	})
	defer restore()
	issuedA, issuedB, changed := make(chan result, 1), make(chan result, 1), make(chan result, 1)
	go func() { issuedA <- e.spaRefresh(rtA) }()
	<-firstStopped
	go func() {
		changed <- e.tx(func(q *store.Q) error {
			if err := q.LockClientTokens(e.ctx, e.ten.ID, spaClient); err != nil {
				return err
			}
			c, err := q.GetClient(e.ctx, e.ten.ID, spaClient)
			if err != nil {
				return err
			}
			c.Name = "SPA 2"
			return q.UpdateClient(e.ctx, c, c.Version)
		})
	}()
	if _, waited := waitForLockWait(e, changed); !waited {
		close(release1)
		close(release2)
		t.Fatal("the change of the client does not wait for the token request")
	}
	go func() { issuedB <- e.spaRefresh(rtB) }()
	// The second request must wait behind the change: two connections wait.
	ctx, cancel := context.WithTimeout(e.ctx, 30*time.Second)
	defer cancel()
	for queued := false; !queued; {
		select {
		case <-secondStopped:
			close(release1)
			close(release2)
			t.Fatal("a new token request got its locks before the waiting change of the client")
		case <-ctx.Done():
			close(release1)
			close(release2)
			t.Fatal("the second token request does not wait")
		case <-time.After(5 * time.Millisecond):
			var waiting int
			if err := e.s.Pool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
				WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			queued = waiting >= 2
		}
	}
	close(release1)
	select {
	case r := <-changed:
		mustOK(t, "change of the client", r)
	case <-ctx.Done():
		close(release2)
		t.Fatal("the change of the client does not end")
	}
	close(release2)
	mustOK(t, "first refresh", <-issuedA)
	mustOK(t, "second refresh", <-issuedB)
}

// TestRevokeEndpointBeforeRefresh: the revocation endpoint revokes an unused refresh
// token before the locks of a refresh with it. The refresh gets invalid_grant. The
// session stays, and no reuse is recorded.
func TestRevokeEndpointBeforeRefresh(t *testing.T) {
	e := newEnv(t)
	_, sess, cookie := e.signIn("conc16@example.com", "Conc")
	rt1 := e.codeTokens(cookie, "openid offline_access")["refresh_token"].(string)
	stopped, release, restore := hold("refresh.before_lock")
	defer restore()
	issued := make(chan result, 1)
	go func() { issued <- e.spaRefresh(rt1) }()
	<-stopped
	mustOK(t, "revoke", e.spaRevoke(rt1))
	close(release)
	ri := <-issued
	if ri.status != http.StatusBadRequest || ri.body["error"] != "invalid_grant" {
		t.Fatalf("refresh after the revocation: %d %v %v", ri.status, ri.body, ri.err)
	}
	got, err := e.s.Q().GetSession(e.ctx, e.ten.ID, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.RevokedAt != nil || e.riskDecisions(t) != 0 {
		t.Fatalf("a revocation without a reuse revoked the session or recorded a decision: %+v", got)
	}
}

// TestRevokeEndpointWithSiblingDuringRefresh: the client revokes a different refresh
// token of the same session during a refresh. The new refresh token of the refresh
// is revoked too: it is in the same grant.
func TestRevokeEndpointWithSiblingDuringRefresh(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("conc17@example.com", "Conc")
	rtA := e.codeTokens(cookie, "openid offline_access")["refresh_token"].(string)
	rtB := e.codeTokens(cookie, "openid offline_access")["refresh_token"].(string)
	ri, rr := concurrent(t, e, "refresh.locked", func() result { return e.spaRefresh(rtA) }, func() result { return e.spaRevoke(rtB) })
	mustOK(t, "refresh", ri)
	mustOK(t, "revoke of the sibling token", rr)
	e.revokedToken(t, "revoke of the sibling token", ri.body["refresh_token"].(string), e.spaRefresh)
}

// TestCodeExchangeAndRevokeEndpoint: the client revokes a refresh token of the
// session while an exchange of a code of the same session issues a refresh token.
func TestCodeExchangeAndRevokeEndpoint(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("conc18@example.com", "Conc")
	rtX := e.codeTokens(cookie, "openid offline_access")["refresh_token"].(string)
	verifier, challenge := pkce()
	code := e.authorize(cookie, "openid offline_access", challenge)
	ri, rr := concurrent(t, e, "code.locked", func() result {
		return e.send("/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "code": {code},
			"redirect_uri": {spaRedirect}, "client_id": {spaClient}, "code_verifier": {verifier}}, "", "")
	}, func() result { return e.spaRevoke(rtX) })
	mustOK(t, "exchange", ri)
	mustOK(t, "revoke", rr)
	e.revokedToken(t, "exchange and revoke endpoint", ri.body["refresh_token"].(string), e.spaRefresh)
}

// TestRefreshAndIdentityDeletion: an administrator deletes the identity during a
// refresh. The new refresh token does not stay.
func TestRefreshAndIdentityDeletion(t *testing.T) {
	e := newEnv(t)
	ident, _, cookie := e.signIn("conc19@example.com", "Conc")
	rt1 := e.codeTokens(cookie, "openid offline_access")["refresh_token"].(string)
	ri, rr := concurrent(t, e, "refresh.locked", func() result { return e.spaRefresh(rt1) }, func() result {
		return e.tx(func(q *store.Q) error { return identity.Delete(e.ctx, q, e.ten.ID, ident.ID) })
	})
	mustOK(t, "refresh", ri)
	mustOK(t, "identity deletion", rr)
	rt2 := ri.body["refresh_token"].(string)
	var n int
	if err := e.s.Pool().QueryRow(e.ctx, `SELECT count(*) FROM refresh_tokens WHERE tenant_id = $1 AND token_hash = $2
		AND revoked_at IS NULL`, e.ten.ID, id.Hash(rt2)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if r := e.spaRefresh(rt2); n != 0 || r.status == http.StatusOK {
		t.Fatalf("the refresh token of the deleted identity stays: %d active rows, refresh %d", n, r.status)
	}
}

// TestClientCredentialsAfterChange: a change of the client after the authentication
// and before the locks of a client_credentials grant. The grant gives no token.
func TestClientCredentialsAfterChange(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(q *store.Q, e *env) error
	}{
		{"new client secret", func(q *store.Q, e *env) error {
			cl, err := q.GetClient(e.ctx, e.ten.ID, svcClient)
			if err != nil {
				return err
			}
			h := id.HashString("new-svc-secret")
			cl.SecretHash = &h
			return q.UpdateClient(e.ctx, cl, cl.Version)
		}},
		{"deletion of the client", func(q *store.Q, e *env) error { return q.DeleteClient(e.ctx, e.ten.ID, svcClient) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			var changed result
			var once sync.Once
			restore := oidc.SetTestHook(func(s string) {
				if s == "client_credentials.signed" {
					once.Do(func() {
						changed = e.tx(func(q *store.Q) error {
							if err := q.LockClientTokens(e.ctx, e.ten.ID, svcClient); err != nil {
								return err
							}
							return c.change(q, e)
						})
					})
				}
			})
			r := e.send("/oauth2/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"orders:read"}}, svcClient, svcSecret)
			restore()
			mustOK(t, "change", changed)
			if r.status != http.StatusUnauthorized || r.body["error"] != "invalid_client" || r.body["access_token"] != nil {
				t.Fatalf("client_credentials after the change: %d %v", r.status, r.body)
			}
		})
	}
}

// TestRevokeEndpointRevokedTokenKeepsNewerGrant: a revocation with a refresh token
// that was revoked and not used revokes nothing more. A newer grant of the same
// session and client stays.
func TestRevokeEndpointRevokedTokenKeepsNewerGrant(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("conc20@example.com", "Conc")
	rtA := e.codeTokens(cookie, "openid offline_access")["refresh_token"].(string)
	mustOK(t, "first revoke", e.spaRevoke(rtA))
	rtN := e.codeTokens(cookie, "openid offline_access")["refresh_token"].(string)
	mustOK(t, "second revoke with the revoked token", e.spaRevoke(rtA))
	mustOK(t, "refresh with the newer grant", e.spaRefresh(rtN))
}

// TestOneDecisionForEachReuse: the revocation endpoint and the token endpoint with the
// same used refresh token give one risk decision.
func TestOneDecisionForEachReuse(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("conc21@example.com", "Conc")
	rt1 := e.codeTokens(cookie, "openid offline_access")["refresh_token"].(string)
	mustOK(t, "refresh", e.spaRefresh(rt1))
	mustOK(t, "revoke with the used token", e.spaRevoke(rt1))
	for range 2 {
		if r := e.spaRefresh(rt1); r.status != http.StatusBadRequest {
			t.Fatalf("refresh with the used token: %d %v", r.status, r.body)
		}
	}
	if n := e.riskDecisions(t); n != 1 {
		t.Fatalf("one reuse gave %d risk decisions", n)
	}
}

// revokeThirdConsent revokes the consent of the identity for the third-party client,
// with the calls of the settings flow (revokeConsent).
func (e *env) revokeThirdConsent(identityID string) result {
	return e.tx(func(q *store.Q) error {
		if err := q.LockClientTokens(e.ctx, e.ten.ID, thirdClient); err != nil {
			return err
		}
		if _, err := q.RevokeConsent(e.ctx, e.ten.ID, identityID, thirdClient, time.Now().UTC()); err != nil {
			return err
		}
		return q.RevokeClientRefreshTokens(e.ctx, e.ten.ID, identityID, thirdClient, time.Now().UTC())
	})
}

// thirdTokens gives the tokens of an exchange of a code of the third-party client.
func (e *env) thirdTokens(t *testing.T, cookie string) map[string]any {
	t.Helper()
	verifier, challenge := pkce()
	code := e.thirdAuthorize(cookie, "openid offline_access", challenge, nil).Query().Get("code")
	status, body := e.thirdToken(code, verifier)
	if status != http.StatusOK {
		t.Fatalf("exchange: %d %v", status, body)
	}
	return body
}

// TestConsentRevocationAfterSignature: the person revokes the consent after the
// signature of the tokens and before the locks of an exchange or of a refresh. The
// issue examines the consent again with its locks and gives no tokens.
func TestConsentRevocationAfterSignature(t *testing.T) {
	t.Run("exchange of a code", func(t *testing.T) {
		e := newEnv(t)
		e.addThirdParty()
		ident, _, cookie := e.signIn("conc22@example.com", "Conc")
		e.grantConsent(ident.ID, store.DefaultConsentPolicyVersion, "openid", "offline_access")
		verifier, challenge := pkce()
		code := e.thirdAuthorize(cookie, "openid offline_access", challenge, nil).Query().Get("code")
		var changed result
		var once sync.Once
		restore := oidc.SetTestHook(func(s string) {
			if s == "code.signed" {
				once.Do(func() { changed = e.revokeThirdConsent(ident.ID) })
			}
		})
		status, body := e.thirdToken(code, verifier)
		restore()
		mustOK(t, "consent revocation", changed)
		if status != http.StatusBadRequest || body["error"] != "invalid_grant" || body["access_token"] != nil {
			t.Fatalf("exchange after the revocation: %d %v", status, body)
		}
	})
	t.Run("refresh", func(t *testing.T) {
		e := newEnv(t)
		e.addThirdParty()
		ident, _, cookie := e.signIn("conc23@example.com", "Conc")
		e.grantConsent(ident.ID, store.DefaultConsentPolicyVersion, "openid", "offline_access")
		rt1 := e.thirdTokens(t, cookie)["refresh_token"].(string)
		var changed result
		var once sync.Once
		restore := oidc.SetTestHook(func(s string) {
			if s == "refresh.signed" {
				once.Do(func() { changed = e.revokeThirdConsent(ident.ID) })
			}
		})
		r := e.send("/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt1}, "client_id": {thirdClient}}, "", "")
		restore()
		mustOK(t, "consent revocation", changed)
		if r.status != http.StatusBadRequest || r.body["error"] != "invalid_grant" || r.body["access_token"] != nil {
			t.Fatalf("refresh after the revocation: %d %v", r.status, r.body)
		}
	})
}

// holdClientChange holds the exclusive lock of the tokens of the SPA client, as a
// change by the Admin API does. After release, it removes the scope email from the
// client and commits.
func (e *env) holdClientChange(t *testing.T) (release chan struct{}, done chan result) {
	t.Helper()
	locked, release, done := make(chan error, 1), make(chan struct{}), make(chan result, 1)
	go func() {
		done <- e.tx(func(q *store.Q) error {
			if err := q.LockClientTokens(e.ctx, e.ten.ID, spaClient); err != nil {
				locked <- err
				return err
			}
			locked <- nil
			<-release
			c, err := q.GetClient(e.ctx, e.ten.ID, spaClient)
			if err != nil {
				return err
			}
			c.Scopes = []string{"openid", "profile", "offline_access"}
			return q.UpdateClient(e.ctx, c, c.Version)
		})
	}()
	if err := <-locked; err != nil {
		t.Fatal(err)
	}
	return release, done
}

// codeScopes gives the scopes of the stored code.
func (e *env) codeScopes(t *testing.T, code string) []string {
	t.Helper()
	a, err := e.s.Q().GetAuthRequestByCode(e.ctx, e.ten.ID, id.Hash(code))
	if err != nil {
		t.Fatal(err)
	}
	return a.Scopes
}

// waitOrDone waits until a connection waits for a lock. It stops the test if done
// gets a value first.
func waitOrDone[T any](t *testing.T, e *env, done chan T, release chan struct{}, what string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(e.ctx, 30*time.Second)
	defer cancel()
	for !lockWait(ctx, e) {
		select {
		case <-done:
			close(release)
			t.Fatalf("the %s did not wait for the change of the client", what)
		case <-ctx.Done():
			close(release)
			t.Fatalf("the %s does not end and does not wait", what)
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// TestAuthorizeCodeWaitsForClientChange: the authorization endpoint takes the shared
// lock of the client before the issue of a code. A change of the client by the Admin
// API (the exclusive lock) cannot occur between the read of the client and the write
// of the code. The code gets the scopes of the changed client.
func TestAuthorizeCodeWaitsForClientChange(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("conc24@example.com", "Conc")
	release, changed := e.holdClientChange(t)
	_, challenge := pkce()
	q := url.Values{
		"response_type": {"code"}, "client_id": {spaClient}, "redirect_uri": {spaRedirect}, "scope": {"openid email"},
		"state": {"st1"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	type authorized struct {
		loc string
		err error
	}
	done := make(chan authorized, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/oauth2/authorize?"+q.Encode(), nil)
		req.AddCookie(&http.Cookie{Name: session.CookieBase, Value: cookie})
		resp, err := e.http.Do(req)
		if err != nil {
			done <- authorized{err: err}
			return
		}
		resp.Body.Close()
		done <- authorized{loc: resp.Header.Get("Location")}
	}()
	waitOrDone(t, e, done, release, "authorization")
	close(release)
	mustOK(t, "change of the client", <-changed)
	r := <-done
	loc, err := url.Parse(r.loc)
	if r.err != nil || err != nil || loc.Query().Get("code") == "" {
		t.Fatalf("authorize: %q %v %v", r.loc, r.err, err)
	}
	if got := e.codeScopes(t, loc.Query().Get("code")); !slices.Equal(got, []string{"openid"}) {
		t.Fatalf("the code has the scopes %v, want [openid]", got)
	}
}

// TestNativeCodeWaitsForClientChange: the issue of a native code takes the shared lock
// of the client, as the authorization endpoint does.
func TestNativeCodeWaitsForClientChange(t *testing.T) {
	e := newEnv(t)
	_, sess, _ := e.signIn("conc25@example.com", "Conc")
	c, err := e.s.Q().GetClient(e.ctx, e.ten.ID, spaClient)
	if err != nil {
		t.Fatal(err)
	}
	release, changed := e.holdClientChange(t)
	_, challenge := pkce()
	type issued struct {
		code string
		err  error
	}
	done := make(chan issued, 1)
	go func() {
		var code string
		err := e.s.Tx(e.ctx, func(q *store.Q) error {
			var err error
			code, err = e.p.IssueNativeCode(e.ctx, q, e.ten, c, sess, flow.NativeAuth{
				CodeChallenge: challenge, CodeChallengeMethod: "S256", Scope: "openid email",
			})
			return err
		})
		done <- issued{code, err}
	}()
	waitOrDone(t, e, done, release, "native code issue")
	close(release)
	mustOK(t, "change of the client", <-changed)
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	if got := e.codeScopes(t, r.code); !slices.Equal(got, []string{"openid"}) {
		t.Fatalf("the native code has the scopes %v, want [openid]", got)
	}
}

// TestNoDecisionAfterSignOut: a used refresh token that comes back after a sign-out
// records no risk decision, at the token endpoint and at the revocation endpoint.
func TestNoDecisionAfterSignOut(t *testing.T) {
	e := newEnv(t)
	_, sess, cookie := e.signIn("conc26@example.com", "Conc")
	rt1 := e.codeTokens(cookie, "openid offline_access")["refresh_token"].(string)
	mustOK(t, "refresh", e.spaRefresh(rt1))
	mustOK(t, "sign-out", e.revokeSession(sess.ID))
	if r := e.spaRefresh(rt1); r.status != http.StatusBadRequest {
		t.Fatalf("refresh with the used token: %d %v", r.status, r.body)
	}
	mustOK(t, "revoke with the used token", e.spaRevoke(rt1))
	if n := e.riskDecisions(t); n != 0 {
		t.Fatalf("a used token after a sign-out gave %d risk decisions", n)
	}
}

// changeScopes changes the scopes of the SPA client with the calls of the Admin API
// (updateClient and applyScopeChange). These are the calls:
//   - The exclusive lock and the update of the client.
//   - The removal of each scope that the client lost or got from its refresh
//     tokens, its codes and its consents.
func (e *env) changeScopes(scopes ...string) result {
	return e.tx(func(q *store.Q) error {
		if err := q.LockClientTokens(e.ctx, e.ten.ID, spaClient); err != nil {
			return err
		}
		c, err := q.GetClient(e.ctx, e.ten.ID, spaClient)
		if err != nil {
			return err
		}
		from := c.KeepScopes(c.Scopes)
		c.Scopes = scopes
		if err := q.UpdateClient(e.ctx, c, c.Version); err != nil {
			return err
		}
		to := c.KeepScopes(c.Scopes)
		var drop []string
		for _, s := range from {
			if !slices.Contains(to, s) {
				drop = append(drop, s)
			}
		}
		for _, s := range to {
			if !slices.Contains(from, s) {
				drop = append(drop, s)
			}
		}
		if _, err := q.RemoveRefreshTokenScopes(e.ctx, e.ten.ID, spaClient, drop); err != nil {
			return err
		}
		if _, err := q.RemoveCodeScopes(e.ctx, e.ten.ID, spaClient, drop); err != nil {
			return err
		}
		_, _, err = q.RemoveConsentScopes(e.ctx, e.ten.ID, spaClient, drop)
		return err
	})
}

// tokenScopes gives the scopes of the stored refresh token.
func (e *env) tokenScopes(t *testing.T, rt string) []string {
	t.Helper()
	var scopes []string
	if err := e.s.Pool().QueryRow(e.ctx, `SELECT scopes FROM refresh_tokens WHERE tenant_id = $1 AND token_hash = $2`,
		e.ten.ID, id.Hash(rt)).Scan(&scopes); err != nil {
		t.Fatal(err)
	}
	return scopes
}

var withoutEmail = []string{"openid", "profile", "offline_access"}

// TestRefreshAndScopeRemoval: an administrator removes a scope from the client during
// a refresh. The new refresh token does not keep the removed scope.
func TestRefreshAndScopeRemoval(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("conc27@example.com", "Conc")
	rt1 := e.codeTokens(cookie, "openid email offline_access")["refresh_token"].(string)
	ri, rr := concurrent(t, e, "refresh.locked", func() result { return e.spaRefresh(rt1) },
		func() result { return e.changeScopes(withoutEmail...) })
	mustOK(t, "refresh", ri)
	mustOK(t, "removal of the scope email", rr)
	rt2 := ri.body["refresh_token"].(string)
	if got := e.tokenScopes(t, rt2); slices.Contains(got, "email") {
		t.Fatalf("the new refresh token keeps the removed scope: %v", got)
	}
	r := e.spaRefresh(rt2)
	mustOK(t, "refresh with the new token", r)
	if r.body["scope"] != "openid offline_access" {
		t.Fatalf("scope %v, want openid offline_access", r.body["scope"])
	}
}

// TestCodeExchangeAndScopeRemoval: an administrator removes a scope from the client
// while an exchange of a code issues a refresh token.
func TestCodeExchangeAndScopeRemoval(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("conc28@example.com", "Conc")
	verifier, challenge := pkce()
	code := e.authorize(cookie, "openid email offline_access", challenge)
	ri, rr := concurrent(t, e, "code.locked", func() result {
		return e.send("/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "code": {code},
			"redirect_uri": {spaRedirect}, "client_id": {spaClient}, "code_verifier": {verifier}}, "", "")
	}, func() result { return e.changeScopes(withoutEmail...) })
	mustOK(t, "exchange", ri)
	mustOK(t, "removal of the scope email", rr)
	if got := e.tokenScopes(t, ri.body["refresh_token"].(string)); slices.Contains(got, "email") {
		t.Fatalf("the refresh token of the exchange keeps the removed scope: %v", got)
	}
}

// TestCodeExchangeScopeRemovalAndReturn: during the before_token hook of an exchange,
// an administrator removes a scope from the client and then gives it again. The
// removal removes the scope from the code. The exchange reads the code again and
// does not issue the scope.
func TestCodeExchangeScopeRemovalAndReturn(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("conc29@example.com", "Conc")
	verifier, challenge := pkce()
	code := e.authorize(cookie, "openid email offline_access", challenge)
	var removed, returned result
	var once sync.Once
	restore := oidc.SetTestHook(func(s string) {
		if s == "code.signed" {
			once.Do(func() {
				removed = e.changeScopes(withoutEmail...)
				returned = e.changeScopes("openid", "profile", "email", "offline_access")
			})
		}
	})
	r := e.send("/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {spaRedirect}, "client_id": {spaClient}, "code_verifier": {verifier}}, "", "")
	restore()
	mustOK(t, "removal of the scope email", removed)
	mustOK(t, "return of the scope email", returned)
	mustOK(t, "exchange", r)
	if r.body["scope"] != "openid offline_access" {
		t.Fatalf("exchange scope %v, want openid offline_access", r.body["scope"])
	}
	if got := e.tokenScopes(t, r.body["refresh_token"].(string)); slices.Contains(got, "email") {
		t.Fatalf("the refresh token keeps the removed scope: %v", got)
	}
}

// stages holds token requests at some stages. Each stage stops its first request
// until its release channel is closed.
type stages struct {
	mu      sync.Mutex
	stopped map[string]chan struct{}
	release map[string]chan struct{}
	done    map[string]bool
	restore func()
}

func holdStages(names ...string) *stages {
	st := &stages{stopped: map[string]chan struct{}{}, release: map[string]chan struct{}{}, done: map[string]bool{}}
	for _, n := range names {
		st.stopped[n], st.release[n] = make(chan struct{}), make(chan struct{})
	}
	st.restore = oidc.SetTestHook(func(s string) {
		st.mu.Lock()
		stop, ok := st.stopped[s]
		first := ok && !st.done[s]
		if first {
			st.done[s] = true
		}
		st.mu.Unlock()
		if first {
			close(stop)
			<-st.release[s]
		}
	})
	return st
}

// waitLocks waits until n connections wait for a lock.
func waitLocks(t *testing.T, e *env, n int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(e.ctx, 30*time.Second)
	defer cancel()
	for {
		var waiting int
		if err := e.s.Pool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&waiting); err != nil {
			t.Fatalf("%d connections do not wait for a lock: %v", n, err)
		}
		if waiting >= n {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("%d connections do not wait for a lock", n)
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// rotated gives a refresh token of the SPA client after one rotation. The first
// token of the chain is used and not revoked: it is an older row of the grant.
func (e *env) rotated(t *testing.T, email string) (string, *store.Session) {
	t.Helper()
	_, sess, cookie := e.signIn(email, "Conc")
	rt1 := e.codeTokens(cookie, "openid offline_access")["refresh_token"].(string)
	r := e.spaRefresh(rt1)
	mustOK(t, "rotation", r)
	return r.body["refresh_token"].(string), sess
}

// TestRevokeEndpointAndClientDeletion: an administrator deletes the client while the
// revocation endpoint revokes a grant. The deletion revokes the refresh tokens of the
// client in the order of their rows. The revocation takes the client lock before its
// token rows, thus the two do not wait for each other.
func TestRevokeEndpointAndClientDeletion(t *testing.T) {
	e := newEnv(t)
	rt, _ := e.rotated(t, "conc30@example.com")
	ri, rr := concurrent(t, e, "revoke.locked", func() result { return e.spaRevoke(rt) }, func() result {
		return e.tx(func(q *store.Q) error {
			if err := q.LockClientTokens(e.ctx, e.ten.ID, spaClient); err != nil {
				return err
			}
			_, err := q.RevokeClientTokens(e.ctx, e.ten.ID, spaClient, time.Now().UTC())
			return err
		})
	})
	mustOK(t, "revoke endpoint", ri)
	mustOK(t, "revocation of the tokens of the client", rr)
}

// TestRevokeEndpointAndConsentRevocation: the person revokes the consent while the
// revocation endpoint revokes a grant of the same client.
func TestRevokeEndpointAndConsentRevocation(t *testing.T) {
	e := newEnv(t)
	e.addThirdParty()
	ident, _, cookie := e.signIn("conc31@example.com", "Conc")
	e.grantConsent(ident.ID, store.DefaultConsentPolicyVersion, "openid", "offline_access")
	rt1 := e.thirdTokens(t, cookie)["refresh_token"].(string)
	r := e.send("/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt1}, "client_id": {thirdClient}}, "", "")
	mustOK(t, "rotation", r)
	rt2 := r.body["refresh_token"].(string)
	ri, rr := concurrent(t, e, "revoke.locked", func() result {
		return e.send("/oauth2/revoke", url.Values{"token": {rt2}, "client_id": {thirdClient}}, "", "")
	}, func() result { return e.revokeThirdConsent(ident.ID) })
	mustOK(t, "revoke endpoint", ri)
	mustOK(t, "consent revocation", rr)
}

// TestCodeReplayAndClientDeletion: a used code comes back while an administrator
// deletes the client. The deletion locks the refresh tokens and then removes the
// codes of the client. The response to the used code locks the session and the
// refresh tokens after the transaction of the code. Thus the two do not wait for
// each other.
func TestCodeReplayAndClientDeletion(t *testing.T) {
	e := newEnv(t)
	_, sess, cookie := e.signIn("conc32@example.com", "Conc")
	verifier, challenge := pkce()
	code := e.authorize(cookie, "openid offline_access", challenge)
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {spaRedirect},
		"client_id": {spaClient}, "code_verifier": {verifier}}
	mustOK(t, "exchange", e.send("/oauth2/token", form, "", ""))
	ri, rr := concurrent(t, e, "code.replay_locked", func() result { return e.send("/oauth2/token", form, "", "") }, func() result {
		return e.tx(func(q *store.Q) error {
			if err := q.LockClientTokens(e.ctx, e.ten.ID, spaClient); err != nil {
				return err
			}
			_, err := q.RevokeClientTokens(e.ctx, e.ten.ID, spaClient, time.Now().UTC())
			return err
		})
	})
	if ri.err != nil || ri.status != http.StatusBadRequest || ri.body["error"] != "invalid_grant" {
		t.Fatalf("used code: %d %v %v", ri.status, ri.body, ri.err)
	}
	mustOK(t, "deletion of the codes and tokens of the client", rr)
	got, err := e.s.Q().GetSession(e.ctx, e.ten.ID, sess.ID)
	if err != nil || got.RevokeCause == nil || *got.RevokeCause != session.CauseCodeReuse {
		t.Fatalf("the session is not revoked for the reuse: %+v %v", got, err)
	}
}

// TestCodeReplayClientChangeAndRefresh: three requests run at the same time. A used
// code comes back, a refresh of the same session runs, and an administrator changes
// the scopes of the client:
//   - The response to the used code holds the code row.
//   - The refresh holds the session row.
//   - The change holds the client lock and waits for the code row.
//
// The response to the used code locks the session after the transaction of the code.
// Thus the three do not wait for each other.
func TestCodeReplayClientChangeAndRefresh(t *testing.T) {
	e := newEnv(t)
	_, sess, cookie := e.signIn("conc33@example.com", "Conc")
	verifier, challenge := pkce()
	code := e.authorize(cookie, "openid email offline_access", challenge)
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {spaRedirect},
		"client_id": {spaClient}, "code_verifier": {verifier}}
	first := e.send("/oauth2/token", form, "", "")
	mustOK(t, "exchange", first)
	rt1 := first.body["refresh_token"].(string)

	st := holdStages("code.replay_locked", "grant.session_locked")
	defer st.restore()
	replay, refresh, change := make(chan result, 1), make(chan result, 1), make(chan result, 1)
	go func() { replay <- e.send("/oauth2/token", form, "", "") }()
	<-st.stopped["code.replay_locked"]
	go func() { refresh <- e.spaRefresh(rt1) }()
	<-st.stopped["grant.session_locked"]
	go func() { change <- e.changeScopes(withoutEmail...) }()
	waitLocks(t, e, 1) // The change waits for the code row.
	close(st.release["grant.session_locked"])
	waitLocks(t, e, 2) // The refresh waits for the client lock.
	close(st.release["code.replay_locked"])
	rp, rc, rf := <-replay, <-change, <-refresh
	if rp.err != nil || rp.status != http.StatusBadRequest || rp.body["error"] != "invalid_grant" {
		t.Fatalf("used code: %d %v %v", rp.status, rp.body, rp.err)
	}
	mustOK(t, "change of the scopes", rc)
	if rf.err != nil || (rf.status != http.StatusOK && rf.body["error"] != "invalid_grant") {
		t.Fatalf("refresh: %d %v %v", rf.status, rf.body, rf.err)
	}
	got, err := e.s.Q().GetSession(e.ctx, e.ten.ID, sess.ID)
	if err != nil || got.RevokeCause == nil || *got.RevokeCause != session.CauseCodeReuse {
		t.Fatalf("the session is not revoked for the reuse: %+v %v", got, err)
	}
	if rf.status == http.StatusOK {
		e.revokedToken(t, "refresh token of the refresh", rf.body["refresh_token"].(string), e.spaRefresh)
	}
}

// TestIssueAfterTooManyChanges: the client changes during each try of an issue. A
// code is used, thus the exchange gets invalid_grant. A refresh token stays usable,
// thus the refresh gets server_error, and a new request works. The client_credentials
// grant also gets server_error.
func TestIssueAfterTooManyChanges(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("conc34@example.com", "Conc")
	bumpClient := func(stage, clientID string) func() {
		return oidc.SetTestHook(func(s string) {
			if s != stage {
				return
			}
			// t.Errorf, because this runs in a goroutine of the server.
			if r := e.tx(func(q *store.Q) error {
				c, err := q.GetClient(e.ctx, e.ten.ID, clientID)
				if err != nil {
					return err
				}
				c.Name += "+"
				return q.UpdateClient(e.ctx, c, c.Version)
			}); r.err != nil {
				t.Errorf("change of the client: %v", r.err)
			}
		})
	}
	bump := func(stage string) func() { return bumpClient(stage, spaClient) }
	ccForm := url.Values{"grant_type": {"client_credentials"}, "scope": {"orders:read"}}
	restore := bumpClient("client_credentials.signed", svcClient)
	r := e.send("/oauth2/token", ccForm, svcClient, svcSecret)
	restore()
	if r.status != http.StatusInternalServerError || r.body["error"] != "server_error" || r.body["access_token"] != nil {
		t.Fatalf("client_credentials after too many changes: %d %v", r.status, r.body)
	}
	mustOK(t, "client_credentials after the changes", e.send("/oauth2/token", ccForm, svcClient, svcSecret))

	rt1 := e.codeTokens(cookie, "openid offline_access")["refresh_token"].(string)
	restore = bump("refresh.signed")
	r = e.spaRefresh(rt1)
	restore()
	if r.status != http.StatusInternalServerError || r.body["error"] != "server_error" {
		t.Fatalf("refresh after too many changes: %d %v", r.status, r.body)
	}
	mustOK(t, "refresh with the same token after the changes", e.spaRefresh(rt1))

	verifier, challenge := pkce()
	code := e.authorize(cookie, "openid offline_access", challenge)
	restore = bump("code.signed")
	r = e.send("/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {spaRedirect},
		"client_id": {spaClient}, "code_verifier": {verifier}}, "", "")
	restore()
	if r.status != http.StatusBadRequest || r.body["error"] != "invalid_grant" ||
		!strings.Contains(fmt.Sprint(r.body["error_description"]), "new authorization request") {
		t.Fatalf("exchange after too many changes: %d %v", r.status, r.body)
	}
}

// holdWrite holds the exclusive lock of the SPA client. After release, it runs write
// and commits.
func (e *env) holdWrite(t *testing.T, write func(q *store.Q) error) (release chan struct{}, done chan result) {
	t.Helper()
	locked, release, done := make(chan error, 1), make(chan struct{}), make(chan result, 1)
	go func() {
		done <- e.tx(func(q *store.Q) error {
			if err := q.LockClientTokens(e.ctx, e.ten.ID, spaClient); err != nil {
				locked <- err
				return err
			}
			locked <- nil
			<-release
			return write(q)
		})
	}()
	if err := <-locked; err != nil {
		t.Fatal(err)
	}
	return release, done
}

// The writes to the SPA client of the tests below.
func (e *env) updateSPA(change func(c *store.Client)) func(q *store.Q) error {
	return func(q *store.Q) error {
		c, err := q.GetClient(e.ctx, e.ten.ID, spaClient)
		if err != nil {
			return err
		}
		change(c)
		return q.UpdateClient(e.ctx, c, c.Version)
	}
}

func (e *env) deleteSPA(q *store.Q) error { return q.DeleteClient(e.ctx, e.ten.ID, spaClient) }

// newSPA deletes the SPA client and makes a new client with the same ID and values. The
// new client has a different creation time.
func (e *env) newSPA(q *store.Q) error {
	c, err := q.GetClient(e.ctx, e.ten.ID, spaClient)
	if err != nil {
		return err
	}
	if err := q.DeleteClient(e.ctx, e.ten.ID, spaClient); err != nil {
		return err
	}
	return q.CreateClient(e.ctx, c)
}

// spaCodes counts the codes of the SPA client.
func (e *env) spaCodes(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.s.Pool().QueryRow(e.ctx, `SELECT count(*) FROM auth_requests
		WHERE tenant_id = $1 AND client_id = $2 AND code_hash IS NOT NULL`, e.ten.ID, spaClient).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// spaAuthorize sends an authorization request of the SPA client in a goroutine.
func (e *env) spaAuthorize(cookie, scope string) chan *http.Response {
	_, challenge := pkce()
	q := url.Values{
		"response_type": {"code"}, "client_id": {spaClient}, "redirect_uri": {spaRedirect}, "scope": {scope},
		"state": {"st1"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	done := make(chan *http.Response, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/oauth2/authorize?"+q.Encode(), nil)
		req.AddCookie(&http.Cookie{Name: session.CookieBase, Value: cookie})
		resp, err := e.http.Do(req)
		if err != nil {
			e.t.Error(err)
			done <- nil
			return
		}
		resp.Body.Close()
		done <- resp
	}()
	return done
}

// noRedirect is the check of a problem without a redirect.
func noRedirect(t *testing.T, resp *http.Response) {
	t.Helper()
	if resp == nil || resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
		t.Fatalf("authorize: %v, want 400 and no redirect", resp)
	}
}

// redirectError is the check of a redirect to the SPA client with the error want.
func redirectError(want string) func(t *testing.T, resp *http.Response) {
	return func(t *testing.T, resp *http.Response) {
		t.Helper()
		if resp == nil {
			t.Fatal("no response")
		}
		loc, err := url.Parse(resp.Header.Get("Location"))
		if err != nil || resp.StatusCode != http.StatusFound || !strings.HasPrefix(loc.String(), spaRedirect) ||
			loc.Query().Get("error") != want || loc.Query().Get("code") != "" {
			t.Fatalf("authorize: %d, location %q, want the error %s", resp.StatusCode, resp.Header.Get("Location"), want)
		}
	}
}

// TestAuthorizeAfterClientChange: the client changes between the read of the client
// by the authorization endpoint and the issue of the code. A deleted client and a
// removed redirect URI give a problem and no redirect. A removed grant gives
// unauthorized_client and a removal of each requested scope gives invalid_scope at
// the redirect URI. No case gives a code.
func TestAuthorizeAfterClientChange(t *testing.T) {
	for _, c := range []struct {
		name  string
		scope string
		write func(e *env) func(q *store.Q) error
		check func(t *testing.T, resp *http.Response)
	}{
		{"deletion of the client", "openid", func(e *env) func(q *store.Q) error { return e.deleteSPA }, noRedirect},
		{"deletion and a new client with the same ID", "openid", func(e *env) func(q *store.Q) error { return e.newSPA }, noRedirect},
		{"removal of the redirect URI", "openid", func(e *env) func(q *store.Q) error {
			return e.updateSPA(func(c *store.Client) { c.RedirectURIs = []string{"https://other.example/cb"} })
		}, noRedirect},
		{"removal of the redirect URI and of the grant", "openid", func(e *env) func(q *store.Q) error {
			return e.updateSPA(func(c *store.Client) {
				c.RedirectURIs = []string{"https://other.example/cb"}
				c.GrantTypes = []string{"refresh_token"}
			})
		}, noRedirect},
		{"removal of the grant", "openid", func(e *env) func(q *store.Q) error {
			return e.updateSPA(func(c *store.Client) { c.GrantTypes = []string{"refresh_token"} })
		}, redirectError("unauthorized_client")},
		{"removal of each requested scope", "openid email", func(e *env) func(q *store.Q) error {
			return e.updateSPA(func(c *store.Client) { c.Scopes = []string{"profile"} })
		}, redirectError("invalid_scope")},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			_, _, cookie := e.signIn("conc35@example.com", "Conc")
			before := e.spaCodes(t)
			release, changed := e.holdWrite(t, c.write(e))
			done := e.spaAuthorize(cookie, c.scope)
			waitOrDone(t, e, done, release, "authorization")
			close(release)
			mustOK(t, "change of the client", <-changed)
			c.check(t, <-done)
			if n := e.spaCodes(t); n != before {
				t.Fatalf("%d codes after the change, want %d", n, before)
			}
		})
	}
}

// TestAuthorizeDatabaseError: the database stops the transaction of the code issue.
// The client can be changed, thus the response is a problem and no redirect.
func TestAuthorizeDatabaseError(t *testing.T) {
	e := newEnv(t)
	_, _, cookie := e.signIn("conc37@example.com", "Conc")
	release, held := e.holdWrite(t, func(q *store.Q) error { return nil })
	done := e.spaAuthorize(cookie, "openid")
	waitLocks(t, e, 1)
	var stopped bool
	if err := e.s.Pool().QueryRow(e.ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity
		WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&stopped); err != nil || !stopped {
		t.Fatalf("stop the transaction of the code issue: %v %v", stopped, err)
	}
	close(release)
	mustOK(t, "hold of the client lock", <-held)
	resp := <-done
	if resp == nil || resp.StatusCode != http.StatusInternalServerError || resp.Header.Get("Location") != "" {
		t.Fatalf("authorize after a database error: %v, want 500 and no redirect", resp)
	}
}

// TestNativeCodeAfterClientChange: the client changes between the read of the client
// by the flow and the issue of a native code. The flow gets a defined error.
func TestNativeCodeAfterClientChange(t *testing.T) {
	for _, c := range []struct {
		name  string
		write func(e *env) func(q *store.Q) error
		code  string // The code of the problem.
		field string // The code of the field error, if the problem has one.
	}{
		{"removal of the redirect URI", func(e *env) func(q *store.Q) error {
			return e.updateSPA(func(c *store.Client) { c.RedirectURIs = []string{"https://other.example/cb"} })
		}, "validation_failed", "invalid_redirect_uri"},
		{"removal of the grant", func(e *env) func(q *store.Q) error {
			return e.updateSPA(func(c *store.Client) { c.GrantTypes = []string{"refresh_token"} })
		}, "invalid_client", ""},
		{"removal of each requested scope", func(e *env) func(q *store.Q) error {
			return e.updateSPA(func(c *store.Client) { c.Scopes = []string{"profile"} })
		}, "validation_failed", "invalid_scope"},
		{"removal of the first-party flag", func(e *env) func(q *store.Q) error {
			return e.updateSPA(func(c *store.Client) { c.FirstParty = false })
		}, "first_party_required", ""},
		{"deletion and a new client with the same ID", func(e *env) func(q *store.Q) error { return e.newSPA }, "invalid_client", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			_, sess, _ := e.signIn("conc36@example.com", "Conc")
			cl, err := e.s.Q().GetClient(e.ctx, e.ten.ID, spaClient)
			if err != nil {
				t.Fatal(err)
			}
			before := e.spaCodes(t)
			release, changed := e.holdWrite(t, c.write(e))
			_, challenge := pkce()
			done := make(chan error, 1)
			go func() {
				done <- e.s.Tx(e.ctx, func(q *store.Q) error {
					_, err := e.p.IssueNativeCode(e.ctx, q, e.ten, cl, sess, flow.NativeAuth{
						CodeChallenge: challenge, CodeChallengeMethod: "S256", Scope: "openid email", RedirectURI: spaRedirect,
					})
					return err
				})
			}()
			waitOrDone(t, e, done, release, "native code issue")
			close(release)
			mustOK(t, "change of the client", <-changed)
			err = <-done
			var he *httpx.Error
			if !errors.As(err, &he) || he.Code.Name != c.code ||
				(c.field != "" && (len(he.Fields) != 1 || he.Fields[0].Code != c.field)) {
				t.Fatalf("native code after the change: %v, want %s %s", err, c.code, c.field)
			}
			if n := e.spaCodes(t); n != before {
				t.Fatalf("%d codes after the change, want %d", n, before)
			}
		})
	}
}

// TestCodeReplayAfterCancel: the request of a used code stops after the first
// transaction. The response to the used code continues and revokes the session.
func TestCodeReplayAfterCancel(t *testing.T) {
	e := newEnv(t)
	_, sess, cookie := e.signIn("conc38@example.com", "Conc")
	verifier, challenge := pkce()
	code := e.authorize(cookie, "openid offline_access", challenge)
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {spaRedirect},
		"client_id": {spaClient}, "code_verifier": {verifier}}
	mustOK(t, "exchange", e.send("/oauth2/token", form, "", ""))
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	restore := oidc.SetTestHook(func(s string) {
		if s == "code.replayed" {
			cancel()
		}
	})
	defer restore()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, e.srv.URL+"/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	e.srv.Config.Handler.ServeHTTP(rec, req)
	if ctx.Err() == nil {
		t.Fatal("the request did not get to the stage code.replayed")
	}
	got, err := e.s.Q().GetSession(e.ctx, e.ten.ID, sess.ID)
	if err != nil || got.RevokeCause == nil || *got.RevokeCause != session.CauseCodeReuse {
		t.Fatalf("the session is not revoked for the reuse after the cancel: %+v %v (response %d %s)", got, err, rec.Code, rec.Body)
	}
}

// TestRefreshReuseWithoutSession: a used refresh token without a session comes back.
// The refresh gets invalid_grant, and nothing is revoked or recorded.
func TestRefreshReuseWithoutSession(t *testing.T) {
	e := newEnv(t)
	ident, _, cookie := e.signIn("conc39@example.com", "Conc")
	rt1 := e.codeTokens(cookie, "openid offline_access")["refresh_token"].(string)
	r := e.spaRefresh(rt1)
	mustOK(t, "rotation", r)
	rt2 := r.body["refresh_token"].(string)
	if _, err := e.s.Pool().Exec(e.ctx, `UPDATE refresh_tokens SET session_id = NULL
		WHERE tenant_id = $1 AND identity_id = $2`, e.ten.ID, ident.ID); err != nil {
		t.Fatal(err)
	}
	if r := e.spaRefresh(rt1); r.status != http.StatusBadRequest || r.body["error"] != "invalid_grant" {
		t.Fatalf("used refresh token without a session: %d %v", r.status, r.body)
	}
	got, err := e.s.Q().GetRefreshTokenByHashNoLock(e.ctx, e.ten.ID, id.Hash(rt2))
	if err != nil || got.RevokedAt != nil {
		t.Fatalf("the newer refresh token after the reuse: %+v %v, want not revoked", got, err)
	}
	if n := e.riskDecisions(t); n != 0 {
		t.Fatalf("%d risk decisions, want 0", n)
	}
}
