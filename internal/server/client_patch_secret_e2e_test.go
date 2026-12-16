package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// patchJWKS is a JWK Set with one public key (RFC 7517, appendix A.1).
var patchJWKS = map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256",
	"x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}}}

// TestClientPatchSecretEndToEnd: a PATCH of token_endpoint_auth_method through the
// Admin API changes the client secret, and the token endpoint uses the result.
func TestClientPatchSecretEndToEnd(t *testing.T) {
	e := newE2E(t)
	auth := map[string]string{"Authorization": "Bearer " + devKey}
	clients := e.adm.URL + "/admin/v1/tenants/" + e.tn.ID + "/clients"

	type clientResp struct {
		ID     string  `json:"id"`
		Method string  `json:"token_endpoint_auth_method"`
		Secret *string `json:"client_secret"`
	}
	create := func(body map[string]any) clientResp {
		t.Helper()
		var c clientResp
		if st := e.jsonDo("POST", clients, body, auth, &c); st != http.StatusCreated || c.ID == "" {
			t.Fatalf("create the client: %d %+v", st, c)
		}
		return c
	}
	patch := func(cid, ifMatch string, body map[string]any) clientResp {
		t.Helper()
		var c clientResp
		hdr := map[string]string{"Authorization": "Bearer " + devKey, "If-Match": ifMatch}
		if st := e.jsonDo("PATCH", clients+"/"+cid, body, hdr, &c); st != http.StatusOK {
			t.Fatalf("PATCH %v: %d %+v", body, st, c)
		}
		return c
	}
	// token requests a token with client_credentials. method is the client
	// authentication of the request: client_secret_basic or client_secret_post.
	token := func(cid, secret, method string) (int, map[string]any) {
		t.Helper()
		form := url.Values{"grant_type": {"client_credentials"}}
		hdr := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
		if method == "client_secret_post" {
			form.Set("client_id", cid)
			form.Set("client_secret", secret)
		} else {
			hdr["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(cid)+":"+url.QueryEscape(secret)))
		}
		resp, body := e.do("POST", e.pub.URL+"/oauth2/token", strings.NewReader(form.Encode()), hdr)
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		return resp.StatusCode, m
	}
	machine := []string{"client_credentials"}

	// Case 1: from none to client_secret_post, and from private_key_jwt to
	// client_secret_basic. The token endpoint accepts the new secret.
	pub := create(map[string]any{"name": "Public", "token_endpoint_auth_method": "none",
		"redirect_uris": []string{"https://app.example.com/cb"}})
	c := patch(pub.ID, `"v1"`, map[string]any{"token_endpoint_auth_method": "client_secret_post", "grant_types": machine})
	if c.Secret == nil || *c.Secret == "" {
		t.Fatalf("none to client_secret_post: %+v", c)
	}
	if st, body := token(pub.ID, *c.Secret, "client_secret_post"); st != http.StatusOK || body["access_token"] == nil {
		t.Fatalf("token after none to client_secret_post: %d %v", st, body)
	}
	jwt := create(map[string]any{"name": "JWT", "token_endpoint_auth_method": "private_key_jwt", "grant_types": machine, "jwks": patchJWKS})
	c = patch(jwt.ID, `"v1"`, map[string]any{"token_endpoint_auth_method": "client_secret_basic"})
	if c.Secret == nil || *c.Secret == "" {
		t.Fatalf("private_key_jwt to client_secret_basic: %+v", c)
	}
	if st, body := token(jwt.ID, *c.Secret, "client_secret_basic"); st != http.StatusOK || body["access_token"] == nil {
		t.Fatalf("token after private_key_jwt to client_secret_basic: %d %v", st, body)
	}

	// Case 2: client_secret_basic to client_secret_post keeps the secret. The
	// secret works with the new method only.
	basic := create(map[string]any{"name": "Basic", "token_endpoint_auth_method": "client_secret_basic", "grant_types": machine})
	if basic.Secret == nil {
		t.Fatal("no secret at the create")
	}
	secret := *basic.Secret
	if c = patch(basic.ID, `"v1"`, map[string]any{"token_endpoint_auth_method": "client_secret_post"}); c.Secret != nil {
		t.Fatalf("client_secret_basic to client_secret_post gives a secret: %+v", c)
	}
	if st, body := token(basic.ID, secret, "client_secret_post"); st != http.StatusOK {
		t.Fatalf("the secret after client_secret_basic to client_secret_post: %d %v", st, body)
	}
	if st, body := token(basic.ID, secret, "client_secret_basic"); st != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("basic after client_secret_basic to client_secret_post: %d %v", st, body)
	}

	// Case 3: the token endpoint refuses the previous secret after a change to
	// private_key_jwt or to none.
	if c = patch(basic.ID, `"v2"`, map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks": patchJWKS}); c.Secret != nil {
		t.Fatalf("to private_key_jwt gives a secret: %+v", c)
	}
	for _, method := range []string{"client_secret_post", "client_secret_basic"} {
		if st, body := token(basic.ID, secret, method); st != http.StatusUnauthorized || body["error"] != "invalid_client" {
			t.Fatalf("the previous secret (%s) after the change to private_key_jwt: %d %v", method, st, body)
		}
	}
	post := create(map[string]any{"name": "Post", "token_endpoint_auth_method": "client_secret_post", "grant_types": machine})
	if post.Secret == nil {
		t.Fatal("no secret at the create")
	}
	if c = patch(post.ID, `"v1"`, map[string]any{"token_endpoint_auth_method": "none",
		"grant_types": []string{"authorization_code"}, "redirect_uris": []string{"https://app.example.com/cb"}}); c.Secret != nil {
		t.Fatalf("to none gives a secret: %+v", c)
	}
	for _, method := range []string{"client_secret_post", "client_secret_basic"} {
		if st, body := token(post.ID, *post.Secret, method); st != http.StatusUnauthorized || body["error"] != "invalid_client" {
			t.Fatalf("the old secret (%s) after the change to none: %d %v", method, st, body)
		}
	}
	// Back to a secret method: a new secret. The token endpoint refuses the
	// previous secret.
	c = patch(post.ID, `"v2"`, map[string]any{"token_endpoint_auth_method": "client_secret_post", "grant_types": machine})
	if c.Secret == nil || *c.Secret == *post.Secret {
		t.Fatalf("none to client_secret_post after a secret: %+v", c)
	}
	if st, body := token(post.ID, *post.Secret, "client_secret_post"); st != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("the old secret after a new secret: %d %v", st, body)
	}
	if st, body := token(post.ID, *c.Secret, "client_secret_post"); st != http.StatusOK {
		t.Fatalf("the new secret: %d %v", st, body)
	}

	// A client on a secret method without a stored secret (a change of the method
	// in an earlier release). A PATCH without the method makes no secret. A PATCH
	// with the method makes one, and the token endpoint accepts it.
	legacy := create(map[string]any{"name": "Legacy", "token_endpoint_auth_method": "client_secret_basic", "grant_types": machine})
	stored, err := e.s.Q().GetClient(context.Background(), e.tn.ID, legacy.ID)
	if err != nil {
		t.Fatal(err)
	}
	stored.SecretHash = nil
	if err := e.s.Q().UpdateClient(context.Background(), stored, 0); err != nil {
		t.Fatal(err)
	}
	if c = patch(legacy.ID, `"v2"`, map[string]any{"name": "Legacy client"}); c.Secret != nil {
		t.Fatalf("a PATCH of the name gives a secret: %+v", c)
	}
	c = patch(legacy.ID, `"v3"`, map[string]any{"token_endpoint_auth_method": "client_secret_post"})
	if c.Secret == nil || *c.Secret == *legacy.Secret {
		t.Fatalf("client_secret_basic to client_secret_post without a stored secret: %+v", c)
	}
	if st, body := token(legacy.ID, *legacy.Secret, "client_secret_post"); st != http.StatusUnauthorized {
		t.Fatalf("the secret of the create: %d %v", st, body)
	}
	if st, body := token(legacy.ID, *c.Secret, "client_secret_post"); st != http.StatusOK {
		t.Fatalf("the new secret of the legacy client: %d %v", st, body)
	}
}
