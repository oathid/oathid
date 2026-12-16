package oidc_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// TestCodeReuseRevokesSession makes sure that a used authorization code that comes
// back gets invalid_grant and revokes the session of the code with its refresh
// tokens (RFC 6749, section 4.1.2, issue #117). The access token of the first
// exchange then stops at userinfo. The risk engine records a decision with the
// cause code authorization_code_reuse. A code that an exchange did not use (a
// check failed) does not revoke the session.
func TestCodeReuseRevokesSession(t *testing.T) {
	e := newEnv(t)
	if err := e.s.Q().CreateWebhook(e.ctx, &store.Webhook{TenantID: e.ten.ID, ID: "whk_reuse", URL: "https://hooks.example/risk",
		EventTypes: []string{events.RiskDecision}, Enabled: true, SecretEnc: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	_, sess, cookie := e.signIn("reuse@example.com", "Re")
	verifier, challenge := pkce()
	exchange := func(code, v string) (int, map[string]any) {
		return e.post("/oauth2/token", url.Values{
			"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {spaRedirect},
			"client_id": {spaClient}, "code_verifier": {v},
		}, "", "")
	}
	userinfo := func(at string) int {
		resp := e.get("/oauth2/userinfo", "", http.Header{"Authorization": {"Bearer " + at}})
		resp.Body.Close()
		return resp.StatusCode
	}

	// A failed check uses the code, but it does not revoke the session.
	code := e.authorize(cookie, "openid offline_access", challenge)
	if st, body := exchange(code, verifier+"x"); st != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("wrong verifier: %d %v", st, body)
	}
	if st, body := exchange(code, verifier); st != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("code after a failed check: %d %v", st, body)
	}
	if got, _ := e.s.Q().GetSession(e.ctx, e.ten.ID, sess.ID); got.RevokedAt != nil {
		t.Fatal("a code after a failed check revoked the session")
	}

	// A successful exchange, then the same code again.
	code = e.authorize(cookie, "openid offline_access", challenge)
	st, tok := exchange(code, verifier)
	if st != http.StatusOK || tok["refresh_token"] == nil {
		t.Fatalf("exchange: %d %v", st, tok)
	}
	at := tok["access_token"].(string)
	if got := userinfo(at); got != http.StatusOK {
		t.Fatalf("userinfo before the reuse: %d", got)
	}
	// One rotation of the refresh token of the code.
	st, next := e.post("/oauth2/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}, "client_id": {spaClient},
	}, "", "")
	if st != http.StatusOK || next["refresh_token"] == nil {
		t.Fatalf("refresh before the reuse: %d %v", st, next)
	}
	rotated := next["refresh_token"].(string)
	// A party with only the code (without the verifier, or with a different
	// client) cannot revoke the session.
	if st, body := exchange(code, verifier+"x"); st != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("reuse with a wrong verifier: %d %v", st, body)
	}
	if st, body := e.post("/oauth2/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {spaRedirect}, "code_verifier": {verifier},
	}, svcClient, svcSecret); st != http.StatusBadRequest {
		t.Fatalf("reuse by another client: %d %v", st, body)
	}
	if got, _ := e.s.Q().GetSession(e.ctx, e.ten.ID, sess.ID); got.RevokedAt != nil {
		t.Fatal("a reuse without the verifier of the code revoked the session")
	}
	if got := userinfo(at); got != http.StatusOK {
		t.Fatalf("userinfo after a reuse without the verifier: %d", got)
	}
	if st, body := exchange(code, verifier); st != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("reuse: %d %v", st, body)
	}
	// A second reuse gives no second decision.
	if st, _ := exchange(code, verifier); st != http.StatusBadRequest {
		t.Fatalf("second reuse: %d", st)
	}
	got, err := e.s.Q().GetSession(e.ctx, e.ten.ID, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.RevokedAt == nil || got.RevokeCause == nil || *got.RevokeCause != session.CauseCodeReuse {
		t.Fatalf("the session is not revoked for the code reuse: %+v", got)
	}
	if got := userinfo(at); got != http.StatusUnauthorized {
		t.Fatalf("userinfo after the reuse: %d, want 401", got)
	}
	// The rotated refresh token of the code is in the same session: it stops.
	if st, body := e.post("/oauth2/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {rotated}, "client_id": {spaClient},
	}, "", ""); st != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("rotated refresh token after the reuse: %d %v", st, body)
	}

	// The audit events and the event oathid.risk.decision have the cause code.
	for _, action := range []string{"session.revoked", "risk.decision"} {
		evs, _, err := e.s.Q().ListAuditEvents(e.ctx, e.ten.ID, store.AuditFilter{Action: action}, store.Page{})
		if err != nil || len(evs) != 1 || !slices.Equal(evs[0].CauseCodes, []string{risk.CauseCodeReuse}) {
			t.Fatalf("audit events %s = %+v, %v", action, evs, err)
		}
		var d map[string]any
		_ = json.Unmarshal(evs[0].Details, &d)
		if action == "risk.decision" && (d["action"] != "block" || d["operation"] != risk.OpTokenCode) {
			t.Fatalf("risk.decision details = %s", evs[0].Details)
		}
	}
	entries, err := e.s.Q().ListOutbox(e.ctx, e.ten.ID, store.OutboxWebhook, 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, en := range entries {
		var p struct {
			Event struct {
				Type string `json:"type"`
				Data struct {
					Action     string   `json:"action"`
					CauseCodes []string `json:"cause_codes"`
					Operation  string   `json:"operation"`
					SessionID  string   `json:"session_id"`
				} `json:"data"`
			} `json:"event"`
		}
		if json.Unmarshal(en.Payload, &p) == nil && p.Event.Type == events.RiskDecision {
			d := p.Event.Data
			found = found || (d.Action == "block" && slices.Equal(d.CauseCodes, []string{risk.CauseCodeReuse}) &&
				d.Operation == risk.OpTokenCode && d.SessionID == sess.ID)
		}
	}
	if !found {
		t.Fatalf("no event %s with the cause code in the outbox (%d entries)", events.RiskDecision, len(entries))
	}

	// The first refresh token of the code also stops.
	if st, body := e.post("/oauth2/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}, "client_id": {spaClient},
	}, "", ""); st != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("first refresh token after the reuse: %d %v", st, body)
	}
}

// TestCodeReuseConcurrent sends one code two times at the same time. Each result
// must revoke the session of the code.
func TestCodeReuseConcurrent(t *testing.T) {
	e := newEnv(t)
	_, sess, cookie := e.signIn("race@example.com", "Ra")
	verifier, challenge := pkce()
	code := e.authorize(cookie, "openid", challenge)
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {spaRedirect},
		"client_id": {spaClient}, "code_verifier": {verifier},
	}
	var wg sync.WaitGroup
	statuses := make([]int, 2)
	for i := range statuses {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/oauth2/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			resp, err := e.http.Do(req)
			if err != nil {
				return
			}
			resp.Body.Close()
			statuses[i] = resp.StatusCode
		}()
	}
	wg.Wait()
	ok := 0
	for _, st := range statuses {
		if st == http.StatusOK {
			ok++
		} else if st != http.StatusBadRequest {
			t.Fatalf("statuses = %v", statuses)
		}
	}
	if ok > 1 {
		t.Fatalf("two exchanges of one code got tokens: %v", statuses)
	}
	got, err := e.s.Q().GetSession(e.ctx, e.ten.ID, sess.ID)
	if err != nil || got.RevokedAt == nil {
		t.Fatalf("the session is not revoked after two exchanges at the same time: %+v %v", got, err)
	}
	if n := e.reuseDecisions(); n != 1 {
		t.Fatalf("%d risk decisions for one reuse incident, want 1", n)
	}
}

// reuseDecisions counts the risk.decision audit events with the cause code
// authorization_code_reuse.
func (e *env) reuseDecisions() int {
	e.t.Helper()
	evs, _, err := e.s.Q().ListAuditEvents(e.ctx, e.ten.ID, store.AuditFilter{Action: "risk.decision"}, store.Page{})
	if err != nil {
		e.t.Fatal(err)
	}
	n := 0
	for _, ev := range evs {
		if slices.Equal(ev.CauseCodes, []string{risk.CauseCodeReuse}) {
			n++
		}
	}
	return n
}

// TestCodeReuseRaceWithWrongVerifier sends a code two times at the same time: with
// the correct verifier and with an incorrect verifier. The request with the
// incorrect verifier must not revoke the session. The sequence has no effect.
func TestCodeReuseRaceWithWrongVerifier(t *testing.T) {
	e := newEnv(t)
	_, sess, cookie := e.signIn("race2@example.com", "Rb")
	for range 5 {
		verifier, challenge := pkce()
		code := e.authorize(cookie, "openid", challenge)
		var wg sync.WaitGroup
		for _, v := range []string{verifier, verifier + "x"} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				form := url.Values{
					"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {spaRedirect},
					"client_id": {spaClient}, "code_verifier": {v},
				}
				req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/oauth2/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				if resp, err := e.http.Do(req); err == nil {
					resp.Body.Close()
				}
			}()
		}
		wg.Wait()
		if got, err := e.s.Q().GetSession(e.ctx, e.ten.ID, sess.ID); err != nil || got.RevokedAt != nil {
			t.Fatalf("a request with a wrong verifier revoked the session: %+v %v", got, err)
		}
	}
	if n := e.reuseDecisions(); n != 0 {
		t.Fatalf("%d risk decisions, want 0", n)
	}
}

// TestCodeReuseAfterSignOut sends a code again after a sign-out revoked its
// session. A revoked session gets no decision, as for a refresh token, and the
// session keeps the cause of the sign-out.
func TestCodeReuseAfterSignOut(t *testing.T) {
	e := newEnv(t)
	_, sess, cookie := e.signIn("signout@example.com", "So")
	verifier, challenge := pkce()
	code := e.authorize(cookie, "openid", challenge)
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {spaRedirect},
		"client_id": {spaClient}, "code_verifier": {verifier},
	}
	if st, body := e.post("/oauth2/token", form, "", ""); st != http.StatusOK {
		t.Fatalf("exchange: %d %v", st, body)
	}
	if err := e.s.Tx(e.ctx, func(q *store.Q) error {
		return e.sessions.Revoke(e.ctx, q, e.ten.ID, sess, session.CauseSignOut, nil)
	}); err != nil {
		t.Fatal(err)
	}
	if st, body := e.post("/oauth2/token", form, "", ""); st != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("reuse: %d %v", st, body)
	}
	got, err := e.s.Q().GetSession(e.ctx, e.ten.ID, sess.ID)
	if err != nil || got.RevokeCause == nil || *got.RevokeCause != session.CauseSignOut {
		t.Fatalf("session = %+v %v", got, err)
	}
	if n := e.reuseDecisions(); n != 0 {
		t.Fatalf("%d risk decisions, want 0", n)
	}
}
