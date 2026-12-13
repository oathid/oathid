package oidc_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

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
