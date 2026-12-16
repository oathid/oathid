package admin_test

import (
	"context"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

// TestClientUpdateRemovesCodes: a PATCH that removes a redirect URI removes the codes
// of the client for that URI that the client did not exchange. It keeps the codes
// for the other redirect URIs, the used codes and the codes of other clients. A
// PATCH that adds a redirect URI removes nothing. The audit event client.updated
// records codes_removed only if the count is more than 0.
func TestClientUpdateRemovesCodes(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	tid := h.tenant("codes")
	const gone, stays = "https://app.example.com/gone", "https://app.example.com/stays"
	newClient := func() string {
		t.Helper()
		r := h.do("POST", "/tenants/"+tid+"/clients", h.owner, map[string]any{"name": "App", "token_endpoint_auth_method": "none",
			"first_party": true, "redirect_uris": []string{gone, stays}})
		h.expect(r, 201, "")
		return r.m(t)["id"].(string)
	}
	cid, other := newClient(), newClient()
	code := func(client, uri string, used bool) string {
		t.Helper()
		a := &store.AuthRequest{TenantID: tid, ID: id.New(id.AuthRequest), ClientID: client, RedirectURI: uri,
			Done: !used, CodeHash: id.Hash(id.Secret(16)), ExpiresAt: time.Now().Add(time.Minute)}
		if err := h.s.Q().CreateAuthRequest(ctx, a); err != nil {
			t.Fatal(err)
		}
		return a.ID
	}
	exists := func(arID string) bool {
		t.Helper()
		_, err := h.s.Q().GetAuthRequest(ctx, tid, arID)
		return err == nil
	}
	goneCode, goneCode2, staysCode := code(cid, gone, false), code(cid, gone, false), code(cid, stays, false)
	usedCode, otherCode := code(cid, gone, true), code(other, gone, false)

	// A PATCH that adds a redirect URI removes nothing.
	r := h.do("PATCH", "/tenants/"+tid+"/clients/"+cid, h.owner,
		map[string]any{"redirect_uris": []string{gone, stays, "https://app.example.com/new"}}, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	for _, ar := range []string{goneCode, goneCode2, staysCode, usedCode, otherCode} {
		if !exists(ar) {
			t.Fatalf("a PATCH that adds a redirect URI removed the code %s", ar)
		}
	}
	if ev, _ := h.lastClientUpdate(tid, cid); ev.Details["codes_removed"] != nil {
		t.Fatalf("audit details %v", ev.Details)
	}

	r = h.do("PATCH", "/tenants/"+tid+"/clients/"+cid, h.owner, map[string]any{"redirect_uris": []string{stays}}, "If-Match", `"v2"`)
	h.expect(r, 200, "")
	if exists(goneCode) || exists(goneCode2) {
		t.Fatal("the codes for the removed redirect URI stay")
	}
	for name, ar := range map[string]string{"redirect URI that stays": staysCode, "used code": usedCode, "other client": otherCode} {
		if !exists(ar) {
			t.Fatalf("the PATCH removed the code of the %s", name)
		}
	}
	if ev, _ := h.lastClientUpdate(tid, cid); ev.Details["codes_removed"] != float64(2) {
		t.Fatalf("audit details %v", ev.Details)
	}
	// A removed redirect URI without codes gives no codes_removed.
	h.expect(h.do("PATCH", "/tenants/"+tid+"/clients/"+other, h.owner, map[string]any{"redirect_uris": []string{gone}},
		"If-Match", `"v1"`), 200, "")
	if ev, _ := h.lastClientUpdate(tid, other); ev.Details["codes_removed"] != nil {
		t.Fatalf("audit details %v", ev.Details)
	}
	if !exists(otherCode) {
		t.Fatal("the PATCH of the other client removed its code for a redirect URI that stays")
	}
}
