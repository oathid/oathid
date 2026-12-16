package admin_test

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/id"
)

// testJWKS is a JWK Set with one public key (RFC 7517, appendix A.1).
var testJWKS = map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256",
	"x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}}}

// clientWith makes a client with the method and returns its ID and its secret.
func (h *harness) clientWith(tid, method string) (string, string) {
	h.t.Helper()
	body := map[string]any{"name": "Client " + method, "token_endpoint_auth_method": method,
		"redirect_uris": []string{"https://app.example.com/cb"}, "grant_types": []string{"authorization_code"}}
	if method == "private_key_jwt" {
		body["jwks"] = testJWKS
	}
	r := h.do("POST", "/tenants/"+tid+"/clients", h.owner, body)
	h.expect(r, 201, "")
	c := r.m(h.t)
	secret, _ := c["client_secret"].(string)
	return c["id"].(string), secret
}

// secretHash returns the stored hash of the secret of the client, or "".
func (h *harness) secretHash(tid, cid string) string {
	h.t.Helper()
	c, err := h.s.Q().GetClient(context.Background(), tid, cid)
	if err != nil {
		h.t.Fatal(err)
	}
	if c.SecretHash == nil {
		return ""
	}
	return *c.SecretHash
}

// lastClientUpdate returns the last audit event "client.updated" of the client, and
// the raw body of the audit response.
func (h *harness) lastClientUpdate(tid, cid string) (auditItem, string) {
	h.t.Helper()
	r := h.do("GET", "/tenants/"+tid+"/audit-events?action=client.updated&target="+url.QueryEscape(cid), h.owner, nil)
	h.expect(r, 200, "")
	var p auditPage
	r.decode(h.t, &p)
	if len(p.Data) == 0 {
		h.t.Fatalf("no client.updated event: %s", r.body)
	}
	return p.Data[0], string(r.body)
}

// TestClientPatchSecret: a PATCH that changes token_endpoint_auth_method to a
// secret method from a method without a secret makes a secret and gives it one
// time. A change between two secret methods keeps the secret. A change to a method
// without a secret deletes the secret. The audit event records the change, but
// never the secret or its hash.
func TestClientPatchSecret(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("patch-secret")
	base := "/tenants/" + tid + "/clients/"

	// Case 1: from none or private_key_jwt to client_secret_basic or client_secret_post.
	for _, from := range []string{"none", "private_key_jwt"} {
		for _, to := range []string{"client_secret_basic", "client_secret_post"} {
			t.Run(from+" to "+to, func(t *testing.T) {
				h := *h
				h.t = t
				cid, _ := h.clientWith(tid, from)
				patch := map[string]any{"token_endpoint_auth_method": to}
				r := h.do("PATCH", base+cid, h.owner, patch, "If-Match", `"v1"`)
				h.expect(r, 200, "")
				c := r.m(t)
				secret, _ := c["client_secret"].(string)
				if !strings.HasPrefix(secret, "cs_") || c["token_endpoint_auth_method"] != to || c["type"] != "confidential" ||
					r.header.Get("ETag") != `"v2"` {
					t.Fatalf("response %v, ETag %q", c, r.header.Get("ETag"))
				}
				hash := h.secretHash(tid, cid)
				if hash != id.HashString(secret) {
					t.Fatalf("stored hash %q is not the hash of the secret", hash)
				}
				r = h.do("GET", base+cid, h.owner, nil)
				h.expect(r, 200, "")
				if _, ok := r.m(t)["client_secret"]; ok {
					t.Fatal("GET shows the secret")
				}
				// A repeated PATCH with the same If-Match, also with an Idempotency-Key,
				// gets 412: no second secret, and no secret in the response.
				for _, hdr := range [][]string{{"If-Match", `"v1"`}, {"If-Match", `"v1"`, "Idempotency-Key", "k-" + cid}} {
					r = h.do("PATCH", base+cid, h.owner, patch, hdr...)
					h.expect(r, 412, "precondition_failed")
					if strings.Contains(string(r.body), "client_secret") {
						t.Fatalf("repeated PATCH %s", r.body)
					}
				}
				if got := h.secretHash(tid, cid); got != hash {
					t.Fatal("a repeated PATCH changed the secret")
				}
				ev, raw := h.lastClientUpdate(tid, cid)
				if ev.Details["method_from"] != from || ev.Details["method_to"] != to || ev.Details["secret"] != "created" {
					t.Fatalf("audit details %v", ev.Details)
				}
				if strings.Contains(raw, secret) || strings.Contains(raw, hash) {
					t.Fatalf("the audit event contains the secret or its hash: %s", raw)
				}
			})
		}
	}

	// Case 2: a change between the two secret methods keeps the secret.
	cid, secret := h.clientWith(tid, "client_secret_basic")
	hash := id.HashString(secret)
	for i, to := range []string{"client_secret_post", "client_secret_basic"} {
		r := h.do("PATCH", base+cid, h.owner, map[string]any{"token_endpoint_auth_method": to}, "If-Match", `"v`+strconv.Itoa(i+1)+`"`)
		h.expect(r, 200, "")
		if _, ok := r.m(t)["client_secret"]; ok {
			t.Fatalf("to %s: the response has a secret", to)
		}
		if got := h.secretHash(tid, cid); got != hash {
			t.Fatalf("to %s: the secret changed", to)
		}
		ev, raw := h.lastClientUpdate(tid, cid)
		if ev.Details["method_to"] != to || ev.Details["secret"] != nil || strings.Contains(raw, hash) {
			t.Fatalf("to %s: audit details %v", to, ev.Details)
		}
	}

	// Case 3: a change to none or private_key_jwt deletes the secret.
	for _, tt := range []struct{ from, to string }{
		{"client_secret_basic", "none"}, {"client_secret_post", "private_key_jwt"},
	} {
		cid, secret := h.clientWith(tid, tt.from)
		patch := map[string]any{"token_endpoint_auth_method": tt.to}
		if tt.to == "private_key_jwt" {
			patch["jwks"] = testJWKS
		}
		r := h.do("PATCH", base+cid, h.owner, patch, "If-Match", `"v1"`)
		h.expect(r, 200, "")
		if _, ok := r.m(t)["client_secret"]; ok {
			t.Fatalf("%s to %s: the response has a secret", tt.from, tt.to)
		}
		if got := h.secretHash(tid, cid); got != "" {
			t.Fatalf("%s to %s: the store keeps the secret", tt.from, tt.to)
		}
		ev, raw := h.lastClientUpdate(tid, cid)
		if ev.Details["method_from"] != tt.from || ev.Details["method_to"] != tt.to || ev.Details["secret"] != "deleted" ||
			strings.Contains(raw, secret) || strings.Contains(raw, id.HashString(secret)) {
			t.Fatalf("%s to %s: audit %s", tt.from, tt.to, raw)
		}
	}

	// Case 4: a PATCH without a change of the method gives no secret.
	cid, secret = h.clientWith(tid, "client_secret_post")
	r := h.do("PATCH", base+cid, h.owner, map[string]any{"name": "Renamed"}, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	if _, ok := r.m(t)["client_secret"]; ok {
		t.Fatal("a PATCH of the name gives a secret")
	}
	if got := h.secretHash(tid, cid); got != id.HashString(secret) {
		t.Fatal("a PATCH of the name changed the secret")
	}
	if ev, _ := h.lastClientUpdate(tid, cid); len(ev.Details) != 0 {
		t.Fatalf("audit details of a PATCH of the name: %v", ev.Details)
	}
}

// dropSecret removes the stored secret of the client, as a change of the method
// before release 0.33.2 did. It returns the ETag of the client.
func (h *harness) dropSecret(tid, cid string) string {
	h.t.Helper()
	ctx := context.Background()
	c, err := h.s.Q().GetClient(ctx, tid, cid)
	if err != nil {
		h.t.Fatal(err)
	}
	c.SecretHash = nil
	if err := h.s.Q().UpdateClient(ctx, c, 0); err != nil {
		h.t.Fatal(err)
	}
	return `"v` + strconv.Itoa(c.Version) + `"`
}

// TestClientPatchSecretWithoutStoredSecret: a client on a secret method can have no
// stored secret. A PATCH with the member token_endpoint_auth_method and a secret
// method makes a new secret for it, also with the current method. A PATCH without
// the member makes no secret. The two content types of the body give the same
// result.
func TestClientPatchSecretWithoutStoredSecret(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("no-secret")
	for _, ct := range []string{"application/json", "application/merge-patch+json"} {
		cid, _ := h.clientWith(tid, "client_secret_basic")
		path := "/tenants/" + tid + "/clients/" + cid
		for _, tt := range []struct {
			name     string
			patch    map[string]any
			from, to string // The change of the method, or "".
			created  bool
		}{
			{"basic to post", map[string]any{"token_endpoint_auth_method": "client_secret_post"}, "client_secret_basic", "client_secret_post", true},
			{"post again", map[string]any{"token_endpoint_auth_method": "client_secret_post"}, "", "", true},
			{"post to basic", map[string]any{"token_endpoint_auth_method": "client_secret_basic"}, "client_secret_post", "client_secret_basic", true},
			{"redirect_uris only", map[string]any{"redirect_uris": []string{"https://app.example.com/other"}}, "", "", false},
			{"name only", map[string]any{"name": "Renamed"}, "", "", false},
		} {
			name := ct + ", " + tt.name
			etag := h.dropSecret(tid, cid)
			r := h.do("PATCH", path, h.owner, tt.patch, "If-Match", etag, "Content-Type", ct)
			h.expect(r, 200, "")
			secret, hasSecret := r.m(t)["client_secret"].(string)
			hash := h.secretHash(tid, cid)
			ev, raw := h.lastClientUpdate(tid, cid)
			if tt.created {
				if !strings.HasPrefix(secret, "cs_") || hash != id.HashString(secret) {
					t.Fatalf("%s: secret %q, stored hash %q", name, secret, hash)
				}
				if ev.Details["secret"] != "created" || strings.Contains(raw, secret) || strings.Contains(raw, hash) {
					t.Fatalf("%s: audit %s", name, raw)
				}
			} else if hasSecret || hash != "" || ev.Details["secret"] != nil {
				t.Fatalf("%s: a PATCH without the method made a secret: %s, audit %v", name, r.body, ev.Details)
			}
			if ev.Details["method_from"] != nilIfEmpty(tt.from) || ev.Details["method_to"] != nilIfEmpty(tt.to) {
				t.Fatalf("%s: audit details %v", name, ev.Details)
			}
		}
		// With a stored secret, the same method again keeps the secret.
		r := h.do("GET", path, h.owner, nil)
		h.expect(r, 200, "")
		r = h.do("POST", path+"/rotate-secret", h.owner, nil)
		h.expect(r, 200, "")
		hash := h.secretHash(tid, cid)
		r = h.do("PATCH", path, h.owner, map[string]any{"token_endpoint_auth_method": "client_secret_basic"},
			"If-Match", r.header.Get("ETag"), "Content-Type", ct)
		h.expect(r, 200, "")
		if _, ok := r.m(t)["client_secret"]; ok || h.secretHash(tid, cid) != hash {
			t.Fatalf("%s: the same method with a stored secret changed the secret: %s", ct, r.body)
		}
	}
}

// nilIfEmpty returns nil for "", else s. An audit detail that is not there is nil.
func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}
