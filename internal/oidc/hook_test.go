package oidc_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

func TestBeforeTokenHook(t *testing.T) {
	e := newEnv(t)
	var deny atomic.Bool
	var got atomic.Value
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got.Store(body)
		w.Header().Set("Content-Type", "application/json")
		if deny.Load() {
			_, _ = w.Write([]byte(`{"action":"deny","message":{"key":"error.custom","text":"Not today."}}`))
			return
		}
		_, _ = w.Write([]byte(`{"action":"allow","access_token_claims":{"tier":"gold","sub":"evil"},"id_token_claims":{"role":"admin"}}`))
	}))
	defer hook.Close()
	e.ten.Settings.Hooks.BeforeToken = &store.HookConfig{URL: hook.URL, FailurePolicy: "fail_closed"}
	if err := e.s.Q().UpdateTenant(e.ctx, e.ten, e.ten.Version); err != nil {
		t.Fatal(err)
	}

	ident, _, cookie := e.signIn("hook@example.com", "Hook")
	tok := e.codeTokens(cookie, "openid")
	at, _ := e.claims(tok["access_token"].(string))
	if at["tier"] != "gold" || at["sub"] != ident.ID {
		t.Fatalf("access token = %v", at)
	}
	idt, _ := e.claims(tok["id_token"].(string))
	if idt["role"] != "admin" {
		t.Fatalf("ID token = %v", idt)
	}
	var req map[string]any
	_ = json.Unmarshal(got.Load().([]byte), &req)
	if req["hook"] != "before_token" || req["grant_type"] != "authorization_code" || req["subject"] != ident.ID {
		t.Fatalf("hook request = %v", req)
	}

	deny.Store(true)
	status, body := e.post("/oauth2/token", url.Values{"grant_type": {"client_credentials"}}, svcClient, svcSecret)
	if status != http.StatusBadRequest || body["error"] != "access_denied" || body["error_description"] != "Not today." {
		t.Fatalf("deny: %d %v", status, body)
	}
}

// A before_token hook cannot make a decision of the risk engine weaker. It can add a
// block (deny), but it cannot remove a step-up or a block. The hook tries to claim a
// stronger authentication than the session has: acr, amr and a newer auth_time. It
// also gives "allow" for each token, also after a reuse of a refresh token.
func TestBeforeTokenHookCannotWeakenTheRiskDecision(t *testing.T) {
	e := newEnv(t)
	var calls atomic.Int32
	future := time.Now().Add(time.Hour).Unix()
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		stronger := map[string]any{"acr": session.AAL2, "amr": []string{"hwk", "otp"}, "auth_time": future, "tier": "gold"}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"action": "allow", "access_token_claims": stronger, "id_token_claims": stronger,
		})
	}))
	defer hook.Close()
	e.ten.Settings.Hooks.BeforeToken = &store.HookConfig{URL: hook.URL, FailurePolicy: "fail_closed"}
	if err := e.s.Q().UpdateTenant(e.ctx, e.ten, e.ten.Version); err != nil {
		t.Fatal(err)
	}

	// The session has aal1 and the method email_code.
	_, sess, cookie := e.signIn("stronger@example.com", "Stronger")
	tok := e.codeTokens(cookie, "openid offline_access")
	at, _ := e.claims(tok["access_token"].(string))
	idt, _ := e.claims(tok["id_token"].(string))
	for name, c := range map[string]map[string]any{"access token": at, "ID token": idt} {
		if c["tier"] != "gold" {
			t.Fatalf("%s: the claims of the hook are missing: %v", name, c)
		}
		if c["acr"] != session.AAL1 || !reflect.DeepEqual(c["amr"], []any{"email_code"}) || c["auth_time"] == float64(future) {
			t.Fatalf("%s: the hook changed the authentication of the session: %v", name, c)
		}
	}
	// A token without a session has no acr. The hook cannot add one.
	status, body := e.post("/oauth2/token", url.Values{"grant_type": {"client_credentials"}}, svcClient, svcSecret)
	if status != http.StatusOK {
		t.Fatalf("client_credentials: %d %v", status, body)
	}
	svc, _ := e.claims(body["access_token"].(string))
	if svc["tier"] != "gold" || svc["acr"] != nil || svc["amr"] != nil || svc["auth_time"] != nil {
		t.Fatalf("client_credentials: the hook added an authentication: %v", svc)
	}

	// The risk engine blocks the reuse of a refresh token. The hook gets no call, and
	// its "allow" does not change the refusal.
	refresh := func() (int, map[string]any) {
		return e.post("/oauth2/token", url.Values{
			"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}, "client_id": {spaClient},
		}, "", "")
	}
	if status, body := refresh(); status != http.StatusOK {
		t.Fatalf("refresh: %d %v", status, body)
	}
	before := calls.Load()
	if status, body := refresh(); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("reuse: %d %v", status, body)
	}
	if n := calls.Load(); n != before {
		t.Fatalf("the hook got a call for the reuse: %d calls, want %d", n, before)
	}
	got, err := e.s.Q().GetSession(e.ctx, e.ten.ID, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.RevokedAt == nil {
		t.Fatal("the session is not revoked after the reuse")
	}
}
