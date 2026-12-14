package flow

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// newSession makes an active session for the identity and returns it with the token
// of its cookie.
func (h *harness) newSession(identityID, ua, ip string) (*store.Session, string) {
	h.t.Helper()
	ctx := context.Background()
	var s *store.Session
	var tok string
	err := h.s.Tx(ctx, func(q *store.Q) error {
		var err error
		s, tok, err = session.New(h.s).Create(ctx, q, h.ten, session.CreateParams{
			IdentityID: identityID, AMR: []string{"otp"}, ACR: session.AAL1, UserAgent: ua, IP: ip,
		})
		return err
	})
	if err != nil {
		h.t.Fatal(err)
	}
	// Session IDs sort by time. A small wait keeps the order of the sessions of a test.
	time.Sleep(3 * time.Millisecond)
	return s, tok
}

func cookieHdr(tok string) map[string]string {
	return map[string]string{"Cookie": session.CookieBase + "=" + tok}
}

// csrfHdr returns the session cookie and the CSRF header of the session.
func csrfHdr(tok string) map[string]string {
	return map[string]string{"Cookie": session.CookieBase + "=" + tok, csrfHeader: session.CSRFToken(tok)}
}

func (h *harness) sessionActive(sid string) bool {
	h.t.Helper()
	s, err := h.s.Q().GetSession(context.Background(), h.ten.ID, sid)
	if err != nil {
		h.t.Fatal(err)
	}
	return s.Active(time.Now())
}

func listIDs(t *testing.T, res result) ([]string, map[string]map[string]any) {
	t.Helper()
	data, ok := res.body["data"].([]any)
	if !ok {
		t.Fatalf("no data: %s", res.raw)
	}
	var ids []string
	items := map[string]map[string]any{}
	for _, d := range data {
		m := d.(map[string]any)
		ids = append(ids, m["id"].(string))
		items[m["id"].(string)] = m
	}
	return ids, items
}

func TestListSessions(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	ada := h.createIdentity("ada@example.com")
	bob := h.createIdentity("bob@example.com")

	a1, _ := h.newSession(ada.ID, "Firefox", "192.0.2.10")
	a2, _ := h.newSession(ada.ID, "", "")
	bob1, bobTok := h.newSession(bob.ID, "Safari", "192.0.2.20")
	revoked, _ := h.newSession(ada.ID, "Old", "192.0.2.11")
	if err := h.s.Tx(ctx, func(q *store.Q) error {
		return session.New(h.s).Revoke(ctx, q, h.ten.ID, revoked, session.CauseSignOut, nil)
	}); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-2 * time.Hour).UTC()
	expired := &store.Session{
		TenantID: h.ten.ID, ID: id.New(id.Session), IdentityID: ada.ID, TokenHash: id.Hash(id.Secret(32)),
		AMR: []string{"otp"}, ACR: session.AAL1, AuthenticatedAt: past, ExpiresAt: past.Add(time.Hour),
	}
	if err := h.s.Q().CreateSession(ctx, expired); err != nil {
		t.Fatal(err)
	}
	a3, a3Tok := h.newSession(ada.ID, "Chrome", "192.0.2.12")

	b := h.browser()
	// No session: 401.
	expectStatus(t, b.do("GET", "/v1/sessions", nil, nil), http.StatusUnauthorized, "unauthenticated")
	expectStatus(t, b.do("GET", "/v1/sessions", nil, cookieHdr("not-a-session")), http.StatusUnauthorized, "unauthenticated")

	// Only the active sessions of the current identity, the newest first.
	res := b.do("GET", "/v1/sessions", nil, cookieHdr(a3Tok))
	expectStatus(t, res, http.StatusOK, "")
	if cc := res.header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control %q", cc)
	}
	ids, items := listIDs(t, res)
	if strings.Join(ids, ",") != strings.Join([]string{a3.ID, a2.ID, a1.ID}, ",") {
		t.Fatalf("ids %v, want %v (not %s, %s, %s)", ids, []string{a3.ID, a2.ID, a1.ID}, bob1.ID, revoked.ID, expired.ID)
	}
	if res.body["next_cursor"] != nil {
		t.Fatalf("next_cursor: %s", res.raw)
	}
	for sid, it := range items {
		if it["current"] != (sid == a3.ID) {
			t.Fatalf("current of %s: %v", sid, it["current"])
		}
		for _, k := range []string{"authenticated_at", "created_at", "expires_at", "acr"} {
			if v, _ := it[k].(string); v == "" {
				t.Fatalf("%s of %s: %s", k, sid, res.raw)
			}
		}
		if amr, _ := it["amr"].([]any); len(amr) != 1 || amr[0] != "otp" {
			t.Fatalf("amr of %s: %v", sid, it["amr"])
		}
	}
	dev := items[a1.ID]["device"].(map[string]any)
	if dev["user_agent"] != "Firefox" || dev["ip_address"] != "192.0.2.10" {
		t.Fatalf("device of a1: %v", dev)
	}
	dev, ok := items[a2.ID]["device"].(map[string]any)
	if !ok || dev["user_agent"] != nil || dev["ip_address"] != nil {
		t.Fatalf("device of a2: %v", items[a2.ID]["device"])
	}
	if _, has := dev["user_agent"]; !has {
		t.Fatalf("device of a2 has no user_agent key: %s", res.raw)
	}

	// The other identity sees only its own session.
	res = b.do("GET", "/v1/sessions", nil, cookieHdr(bobTok))
	expectStatus(t, res, http.StatusOK, "")
	if ids, _ := listIDs(t, res); len(ids) != 1 || ids[0] != bob1.ID {
		t.Fatalf("bob ids %v", ids)
	}

	// Pagination with the cursor.
	res = b.do("GET", "/v1/sessions?limit=2", nil, cookieHdr(a3Tok))
	expectStatus(t, res, http.StatusOK, "")
	ids, _ = listIDs(t, res)
	next, _ := res.body["next_cursor"].(string)
	if len(ids) != 2 || ids[0] != a3.ID || ids[1] != a2.ID || next == "" {
		t.Fatalf("page 1: %s", res.raw)
	}
	res = b.do("GET", "/v1/sessions?limit=2&cursor="+next, nil, cookieHdr(a3Tok))
	expectStatus(t, res, http.StatusOK, "")
	ids, _ = listIDs(t, res)
	if len(ids) != 1 || ids[0] != a1.ID || res.body["next_cursor"] != nil {
		t.Fatalf("page 2: %s", res.raw)
	}
	for _, q := range []string{"limit=0", "limit=201", "limit=x", "cursor=" + strings.Repeat("a", 201)} {
		expectStatus(t, b.do("GET", "/v1/sessions?"+q, nil, cookieHdr(a3Tok)), http.StatusBadRequest, "validation_failed")
	}

	// A bearer access token of a first-party client gives the list. The token of a
	// client that is not first-party does not.
	sign := func(clientID string) string {
		tok, err := h.km.Sign(ctx, h.ten.ID, keys.DefaultAlg, "at+jwt", map[string]any{
			"iss": h.ten.Issuer, "aud": h.ten.Issuer, "client_id": clientID, "exp": float64(4102444800), "sid": a1.ID, "sub": ada.ID,
		})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	res = b.do("GET", "/v1/sessions", nil, map[string]string{"Authorization": "Bearer " + sign("cli_app")})
	expectStatus(t, res, http.StatusOK, "")
	if _, items := listIDs(t, res); len(items) != 3 || items[a1.ID]["current"] != true || items[a3.ID]["current"] != false {
		t.Fatalf("bearer list: %s", res.raw)
	}
	expectStatus(t, b.do("GET", "/v1/sessions", nil, map[string]string{"Authorization": "Bearer " + sign("cli_third")}),
		http.StatusUnauthorized, "unauthenticated")
	expectStatus(t, b.do("DELETE", "/v1/sessions/"+a2.ID, nil, map[string]string{"Authorization": "Bearer " + sign("cli_third")}),
		http.StatusUnauthorized, "unauthenticated")
	if !h.sessionActive(a2.ID) {
		t.Fatal("the token of a third-party client revoked a session")
	}
}

func TestRevokeSession(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	whID := id.New(id.Webhook)
	if err := h.s.Tx(ctx, func(q *store.Q) error {
		return q.CreateWebhook(ctx, &store.Webhook{
			TenantID: h.ten.ID, ID: whID, URL: "https://hooks.example.com/oathid", EventTypes: []string{events.SessionRevoked},
			Enabled: true, SecretEnc: sealSecret(h, whID),
		})
	}); err != nil {
		t.Fatal(err)
	}
	ada := h.createIdentity("ada@example.com")
	bob := h.createIdentity("bob@example.com")
	other, _ := h.newSession(ada.ID, "Firefox", "192.0.2.10")
	cur, curTok := h.newSession(ada.ID, "Chrome", "192.0.2.12")
	bob1, _ := h.newSession(bob.ID, "Safari", "192.0.2.20")
	b := h.browser()

	// No session: 401, and the session stays active.
	expectStatus(t, b.do("DELETE", "/v1/sessions/"+other.ID, nil, nil), http.StatusUnauthorized, "unauthenticated")
	// A session of a different identity and an unknown session: the same 404.
	r1 := b.do("DELETE", "/v1/sessions/"+bob1.ID, nil, csrfHdr(curTok))
	expectStatus(t, r1, http.StatusNotFound, "not_found")
	r2 := b.do("DELETE", "/v1/sessions/ses_unknown", nil, csrfHdr(curTok))
	expectStatus(t, r2, http.StatusNotFound, "not_found")
	if r1.body["title"] != r2.body["title"] || r1.body["detail"] != r2.body["detail"] {
		t.Fatalf("the 404 responses are different: %s / %s", r1.raw, r2.raw)
	}
	if !h.sessionActive(bob1.ID) || !h.sessionActive(other.ID) {
		t.Fatal("a refused request revoked a session")
	}

	// Revoke the other session of the identity.
	res := b.do("DELETE", "/v1/sessions/"+other.ID, nil, csrfHdr(curTok))
	expectStatus(t, res, http.StatusNoContent, "")
	if cc := res.header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control %q", cc)
	}
	if strings.Contains(res.header.Get("Set-Cookie"), session.CookieBase) {
		t.Fatalf("the revocation of a different session cleared the cookie: %v", res.header)
	}
	if h.sessionActive(other.ID) || !h.sessionActive(cur.ID) {
		t.Fatal("the revocation changed the incorrect session")
	}
	// A revoked session: 404.
	expectStatus(t, b.do("DELETE", "/v1/sessions/"+other.ID, nil, csrfHdr(curTok)), http.StatusNotFound, "not_found")

	// The oathid.session.revoked event.
	es, err := h.s.Q().ListOutbox(ctx, h.ten.ID, store.OutboxWebhook, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 1 {
		t.Fatalf("outbox entries: %d, want 1", len(es))
	}
	var p struct {
		Event struct {
			Type string         `json:"type"`
			Data map[string]any `json:"data"`
		} `json:"event"`
	}
	if err := json.Unmarshal(es[0].Payload, &p); err != nil {
		t.Fatal(err)
	}
	if p.Event.Type != events.SessionRevoked || p.Event.Data["session_id"] != other.ID || p.Event.Data["identity_id"] != ada.ID ||
		p.Event.Data["cause"] != session.CauseSignOut {
		t.Fatalf("event %+v", p.Event)
	}

	// The audit event, with the identity as the actor.
	aes, _, err := h.s.Q().ListAuditEvents(ctx, h.ten.ID, store.AuditFilter{Action: "session.revoked", Target: other.ID}, store.Page{})
	if err != nil {
		t.Fatal(err)
	}
	if len(aes) != 1 || aes[0].ActorType != audit.ActorIdentity || aes[0].ActorID == nil || *aes[0].ActorID != ada.ID {
		t.Fatalf("audit events %+v", aes)
	}

	// An expired session: 404.
	past := time.Now().Add(-2 * time.Hour).UTC()
	expired := &store.Session{
		TenantID: h.ten.ID, ID: id.New(id.Session), IdentityID: ada.ID, TokenHash: id.Hash(id.Secret(32)),
		AMR: []string{"otp"}, ACR: session.AAL1, AuthenticatedAt: past, ExpiresAt: past.Add(time.Hour),
	}
	if err := h.s.Q().CreateSession(ctx, expired); err != nil {
		t.Fatal(err)
	}
	expectStatus(t, b.do("DELETE", "/v1/sessions/"+expired.ID, nil, csrfHdr(curTok)), http.StatusNotFound, "not_found")

	// A form POST cannot revoke a session.
	res = b.do("POST", "/v1/sessions/"+cur.ID, nil, map[string]string{
		"Cookie": session.CookieBase + "=" + curTok, "Content-Type": "application/x-www-form-urlencoded"})
	if res.status != http.StatusMethodNotAllowed {
		t.Fatalf("form POST: status %d", res.status)
	}
	if !h.sessionActive(cur.ID) {
		t.Fatal("a form POST revoked the session")
	}

	// The current session: 204, and the response clears the cookie.
	res = b.do("DELETE", "/v1/sessions/"+cur.ID, nil, csrfHdr(curTok))
	expectStatus(t, res, http.StatusNoContent, "")
	if sc := res.header.Get("Set-Cookie"); !strings.HasPrefix(sc, session.CookieBase+"=;") || !strings.Contains(sc, "Max-Age=0") {
		t.Fatalf("Set-Cookie %q", sc)
	}
	expectStatus(t, b.do("GET", "/v1/sessions", nil, cookieHdr(curTok)), http.StatusUnauthorized, "unauthenticated")
	if !h.sessionActive(bob1.ID) {
		t.Fatal("the session of the other identity is not active")
	}
}

// sealSecret seals a webhook secret for the tenant of the harness.
func sealSecret(h *harness, whID string) []byte {
	return h.km.MasterKey().Seal([]byte("whsec_test"), h.ten.ID+":"+whID)
}

// TestSessionDeleteCSRF makes sure that a browser request with the session cookie
// needs the CSRF token of the session to revoke a session.
func TestSessionDeleteCSRF(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	ada := h.createIdentity("ada@example.com")
	one, _ := h.newSession(ada.ID, "Firefox", "192.0.2.10")
	cur, curTok := h.newSession(ada.ID, "Chrome", "192.0.2.12")
	b := h.browser()

	// GET /v1/session gives the CSRF token in browser mode only.
	res := b.do("GET", "/v1/session", nil, cookieHdr(curTok))
	expectStatus(t, res, http.StatusOK, "")
	csrf, _ := res.body["csrf_token"].(string)
	if csrf == "" || csrf != session.CSRFToken(curTok) || strings.Contains(csrf, curTok) {
		t.Fatalf("csrf_token: %s", res.raw)
	}
	tok, err := h.km.Sign(ctx, h.ten.ID, keys.DefaultAlg, "at+jwt", map[string]any{
		"iss": h.ten.Issuer, "aud": h.ten.Issuer, "client_id": "cli_app", "exp": float64(4102444800), "sid": cur.ID, "sub": ada.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	bearer := map[string]string{"Authorization": "Bearer " + tok}
	res = b.do("GET", "/v1/session", nil, bearer)
	expectStatus(t, res, http.StatusOK, "")
	if _, has := res.body["csrf_token"]; has {
		t.Fatalf("bearer mode has csrf_token: %s", res.raw)
	}

	// The CSRF token of a different session is not correct.
	otherSess, otherTok := h.newSession(ada.ID, "", "")
	wrong := []map[string]string{
		{"Cookie": session.CookieBase + "=" + curTok, csrfHeader: "not-the-token"},
		{"Cookie": session.CookieBase + "=" + curTok, csrfHeader: session.CSRFToken(otherTok)},
		{"Cookie": session.CookieBase + "=" + curTok, csrfHeader: curTok},
	}

	// DELETE /v1/sessions/{id}: the header is required.
	expectStatus(t, b.do("DELETE", "/v1/sessions/"+one.ID, nil, cookieHdr(curTok)), http.StatusForbidden, "csrf_invalid")
	for _, hdr := range wrong {
		expectStatus(t, b.do("DELETE", "/v1/sessions/"+one.ID, nil, hdr), http.StatusForbidden, "csrf_invalid")
	}
	if !h.sessionActive(one.ID) || !h.sessionActive(cur.ID) {
		t.Fatal("a request without the correct CSRF token revoked a session")
	}
	expectStatus(t, b.do("DELETE", "/v1/sessions/"+one.ID, nil, csrfHdr(curTok)), http.StatusNoContent, "")
	if h.sessionActive(one.ID) {
		t.Fatal("the session is active after the revocation")
	}
	// A bearer token does not need the header.
	two, _ := h.newSession(ada.ID, "", "")
	expectStatus(t, b.do("DELETE", "/v1/sessions/"+two.ID, nil, bearer), http.StatusNoContent, "")

	// DELETE /v1/session: the header is required. No header and an incorrect value
	// give 403, and the session stays active.
	expectStatus(t, b.do("DELETE", "/v1/session", nil, cookieHdr(curTok)), http.StatusForbidden, "csrf_invalid")
	expectStatus(t, b.do("DELETE", "/v1/session", nil, cookieHdr(otherTok)), http.StatusForbidden, "csrf_invalid")
	for _, hdr := range wrong {
		expectStatus(t, b.do("DELETE", "/v1/session", nil, hdr), http.StatusForbidden, "csrf_invalid")
	}
	if !h.sessionActive(cur.ID) || !h.sessionActive(otherSess.ID) {
		t.Fatal("a sign-out without the correct CSRF token revoked a session")
	}
	// The correct token works.
	expectStatus(t, b.do("DELETE", "/v1/session", nil, csrfHdr(curTok)), http.StatusNoContent, "")
	if h.sessionActive(cur.ID) {
		t.Fatal("the current session is active after the sign-out")
	}
	aes, _, err := h.s.Q().ListAuditEvents(ctx, h.ten.ID, store.AuditFilter{Action: "session.revoked", Target: cur.ID}, store.Page{})
	if err != nil {
		t.Fatal(err)
	}
	if len(aes) != 1 || aes[0].ActorType != audit.ActorIdentity || aes[0].ActorID == nil || *aes[0].ActorID != ada.ID {
		t.Fatalf("audit events of the sign-out %+v", aes)
	}
	// A bearer token does not need the header.
	three, _ := h.newSession(ada.ID, "", "")
	tok3, err := h.km.Sign(ctx, h.ten.ID, keys.DefaultAlg, "at+jwt", map[string]any{
		"iss": h.ten.Issuer, "aud": h.ten.Issuer, "client_id": "cli_app", "exp": float64(4102444800), "sid": three.ID, "sub": ada.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	expectStatus(t, b.do("DELETE", "/v1/session", nil, map[string]string{"Authorization": "Bearer " + tok3}), http.StatusNoContent, "")
	if h.sessionActive(three.ID) {
		t.Fatal("the bearer sign-out did not revoke the session")
	}
}
