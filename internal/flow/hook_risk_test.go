package flow

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/oathid/oathid/internal/store"
)

// A before_registration hook cannot make a decision of the risk engine weaker. The
// risk engine blocks the code submit of a registration. A fail_open hook that gives
// "allow" for each registration does not change the block. The hook gets no call,
// and OathID makes no identity.
func TestBeforeRegistrationHookCannotWeakenTheRiskBlock(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	var calls atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"action":"allow","traits":{"email":"blocked@example.com","name":"Allowed"}}`))
	}))
	defer hook.Close()
	h.ten.Settings.Hooks.BeforeRegistration = &store.HookConfig{URL: hook.URL, TimeoutMS: 2000, FailurePolicy: "fail_open"}
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "blocked@example.com", "method": "email_code"}), http.StatusOK, "")

	// The risk engine blocks the next submit from this address.
	pol, err := h.s.Q().GetRiskPolicy(ctx, h.ten.ID)
	if err != nil {
		t.Fatal(err)
	}
	pol.Policy.IPVelocity = store.VelocityRule{WindowSeconds: 300, DelayThreshold: 0, BlockThreshold: 2}
	if err := h.s.Q().PutRiskPolicy(ctx, pol, pol.Version); err != nil {
		t.Fatal(err)
	}
	expectStatus(t, b.submit(flowID, "code", map[string]any{"code": h.lastCode()}), http.StatusTooManyRequests, "rate_limited")
	if n := calls.Load(); n != 0 {
		t.Fatalf("the hook got %d calls during the block", n)
	}
	if _, err := h.s.Q().FindIdentifier(ctx, h.ten.ID, "email", "blocked@example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the identity exists after the block: err %v", err)
	}
}
