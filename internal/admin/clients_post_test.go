package admin_test

import (
	"context"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/id"
)

// TestClientSecretPostClient: a client with client_secret_post has a secret, as a
// client with client_secret_basic has. The create response and the rotation give
// the secret one time. A change between the two methods keeps the secret. A change
// to a method without a secret removes it.
func TestClientSecretPostClient(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("secret-post")
	base := "/tenants/" + tid + "/clients"

	r := h.do("POST", base, h.owner, map[string]any{
		"name": "Post", "token_endpoint_auth_method": "client_secret_post", "grant_types": []string{"client_credentials"},
	})
	h.expect(r, 201, "")
	c := r.m(t)
	secret, _ := c["client_secret"].(string)
	if !strings.HasPrefix(secret, "cs_") || c["type"] != "confidential" || c["token_endpoint_auth_method"] != "client_secret_post" {
		t.Fatalf("client %v", c)
	}
	cid := c["id"].(string)
	storedHash := func() *string {
		t.Helper()
		stored, err := h.s.Q().GetClient(context.Background(), tid, cid)
		if err != nil {
			t.Fatal(err)
		}
		return stored.SecretHash
	}
	if got := storedHash(); got == nil || *got != id.HashString(secret) {
		t.Fatalf("stored secret %v", got)
	}
	r = h.do("GET", base+"/"+cid, h.owner, nil)
	h.expect(r, 200, "")
	if _, ok := r.m(t)["client_secret"]; ok {
		t.Fatal("GET shows the secret")
	}

	// Rotate.
	r = h.do("POST", base+"/"+cid+"/rotate-secret", h.owner, nil)
	h.expect(r, 200, "")
	secret2, _ := r.m(t)["client_secret"].(string)
	if secret2 == secret || !strings.HasPrefix(secret2, "cs_") {
		t.Fatalf("rotated secret %q", secret2)
	}
	if got := storedHash(); got == nil || *got != id.HashString(secret2) {
		t.Fatal("the stored hash is not the hash of the new secret")
	}

	// client_secret_post to client_secret_basic and back keeps the secret.
	h.expect(h.do("PATCH", base+"/"+cid, h.owner, map[string]any{"token_endpoint_auth_method": "client_secret_basic"}, "If-Match", `"v2"`), 200, "")
	if got := storedHash(); got == nil || *got != id.HashString(secret2) {
		t.Fatal("the change to client_secret_basic removed the secret")
	}
	r = h.do("PATCH", base+"/"+cid, h.owner, map[string]any{"token_endpoint_auth_method": "client_secret_post"}, "If-Match", `"v3"`)
	h.expect(r, 200, "")
	if _, ok := r.m(t)["client_secret"]; ok {
		t.Fatal("PATCH shows the secret")
	}
	if got := storedHash(); got == nil || *got != id.HashString(secret2) {
		t.Fatal("the change to client_secret_post removed the secret")
	}

	// A method without a secret removes the secret, and the rotation stops.
	h.expect(h.do("PATCH", base+"/"+cid, h.owner, map[string]any{"token_endpoint_auth_method": "private_key_jwt",
		"jwks": map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256",
			"x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}}}},
		"If-Match", `"v4"`), 200, "")
	if got := storedHash(); got != nil {
		t.Fatal("private_key_jwt kept the secret")
	}
	r = h.do("POST", base+"/"+cid+"/rotate-secret", h.owner, nil)
	h.expect(r, 409, "conflict")
	if !strings.Contains(string(r.body), "client_secret_post") {
		t.Fatalf("conflict %s", r.body)
	}

	// An unknown method gets an error that names the permitted values.
	r = h.do("POST", base, h.owner, map[string]any{"name": "Bad", "token_endpoint_auth_method": "client_secret_jwt"})
	h.expect(r, 400, "validation_failed")
	if !strings.Contains(string(r.body), "none, client_secret_basic, client_secret_post or private_key_jwt") {
		t.Fatalf("validation error %s", r.body)
	}
}
