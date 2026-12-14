package flow

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// sessionToken makes a session for the identity and an access token of the client
// for it, with the expiry exp (Unix seconds).
func (h *harness) sessionToken(identityID, clientID string, exp float64) (*store.Session, string) {
	h.t.Helper()
	ctx := context.Background()
	var s *store.Session
	if err := h.s.Tx(ctx, func(q *store.Q) error {
		var err error
		s, _, err = session.New(h.s).Create(ctx, q, h.ten, session.CreateParams{IdentityID: identityID, AMR: []string{"otp"}, ACR: session.AAL1})
		return err
	}); err != nil {
		h.t.Fatal(err)
	}
	return s, h.accessToken(s, clientID, exp)
}

// accessToken signs an access token of the client for the session.
func (h *harness) accessToken(s *store.Session, clientID string, exp float64) string {
	h.t.Helper()
	tok, err := h.km.Sign(context.Background(), h.ten.ID, keys.DefaultAlg, "at+jwt", map[string]any{
		"iss": h.ten.Issuer, "aud": h.ten.Issuer, "client_id": clientID, "exp": exp, "sid": s.ID, "sub": s.IdentityID,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return tok
}

// TestSessionFlowsNeedTheSession makes sure that each request of a native settings
// or step_up flow must send the access token of the session of the flow, together
// with the flow token. A flow token alone, a token of a different session or of a
// different identity, an expired token, a token of a client without the first-party
// flag and the token of a revoked session do not read, change or cancel the flow
// (record 0024).
func TestSessionFlowsNeedTheSession(t *testing.T) {
	h := newHarness(t)
	ada := h.createIdentity("ada@example.com")
	bob := h.createIdentity("bob@example.com")
	future := float64(4102444800)
	sAda, tokAda := h.sessionToken(ada.ID, "cli_app", future)
	_, tokAda2 := h.sessionToken(ada.ID, "cli_app", future)
	_, tokBob := h.sessionToken(bob.ID, "cli_app", future)
	expired := h.accessToken(sAda, "cli_app", float64(time.Now().Add(-time.Minute).Unix()))
	third := h.accessToken(sAda, "cli_third", future)

	for _, typ := range []string{"settings", "step_up"} {
		t.Run(typ, func(t *testing.T) {
			start := map[string]any{"type": typ, "client_id": "cli_app", "mode": "native"}
			step, values := "settings", map[string]any{"action": "done"}
			if typ == "step_up" {
				start["code_challenge"] = strings.Repeat("s", 43)
				step, values = "step_up", map[string]any{"action": "cancel"}
			}
			b := h.browser()
			res := b.do("POST", "/v1/flows", start, map[string]string{"Authorization": "Bearer " + tokAda})
			expectStatus(t, res, http.StatusCreated, "")
			flowID := res.body["id"].(string)
			b.tok = res.body["flow_token"].(string)

			emails := h.emailCount()
			for name, tc := range map[string]struct {
				auth   string
				status int
				code   string
			}{
				"flow token alone":         {"", http.StatusUnauthorized, "unauthenticated"},
				"not a bearer token":       {"Basic YWRhOnNlY3JldA==", http.StatusUnauthorized, "unauthenticated"},
				"expired token":            {"Bearer " + expired, http.StatusUnauthorized, "unauthenticated"},
				"third-party client token": {"Bearer " + third, http.StatusUnauthorized, "unauthenticated"},
				"other session, same user": {"Bearer " + tokAda2, http.StatusForbidden, "forbidden"},
				"session of another user":  {"Bearer " + tokBob, http.StatusForbidden, "forbidden"},
			} {
				t.Run(name, func(t *testing.T) {
					hdr := b.headers()
					if tc.auth != "" {
						hdr["Authorization"] = tc.auth
					}
					expectStatus(t, b.do("GET", "/v1/flows/"+flowID, nil, hdr), tc.status, tc.code)
					expectStatus(t, b.do("POST", "/v1/flows/"+flowID+"/submit", map[string]any{"step": step, "values": values}, hdr), tc.status, tc.code)
					expectStatus(t, b.do("DELETE", "/v1/flows/"+flowID, nil, hdr), tc.status, tc.code)
				})
			}
			// The refused requests did not change the flow and sent no email.
			hdr := b.headers()
			hdr["Authorization"] = "Bearer " + tokAda
			res = b.do("GET", "/v1/flows/"+flowID, nil, hdr)
			expectStatus(t, res, http.StatusOK, "")
			if res.body["state"] != "active" || res.body["step"].(map[string]any)["name"] != step {
				t.Fatalf("the flow changed: %s", res.raw)
			}
			if h.emailCount() != emails {
				t.Fatal("a refused request sent an email")
			}
			// The flow token and the access token of the session of the flow pass.
			res = b.do("POST", "/v1/flows/"+flowID+"/submit", map[string]any{"step": step, "values": values}, hdr)
			if res.status != http.StatusOK || res.body["state"] == "active" {
				t.Fatalf("submit with the session: %d %s", res.status, res.raw)
			}
			// After the end of the flow, the flow token alone reads the result.
			res = b.do("GET", "/v1/flows/"+flowID, nil, b.headers())
			if res.status != http.StatusOK || res.body["state"] == "active" || res.body["step"] != nil {
				t.Fatalf("read of the ended flow: %d %s", res.status, res.raw)
			}
		})
	}

	// A revoked session: the token of the session that started the flow stops.
	sRev, tokRev := h.sessionToken(ada.ID, "cli_app", future)
	b := h.browser()
	res := b.do("POST", "/v1/flows", map[string]any{"type": "settings", "client_id": "cli_app", "mode": "native"},
		map[string]string{"Authorization": "Bearer " + tokRev})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	b.tok = res.body["flow_token"].(string)
	if _, err := h.s.Q().RevokeSession(context.Background(), h.ten.ID, sRev.ID, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	hdr := b.headers()
	hdr["Authorization"] = "Bearer " + tokRev
	expectStatus(t, b.do("POST", "/v1/flows/"+flowID+"/submit", map[string]any{"step": "settings", "values": map[string]any{"action": "done"}}, hdr),
		http.StatusUnauthorized, "unauthenticated")
}
