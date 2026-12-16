package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// TestClientSecretPostEndToEnd: the Admin API makes a client with
// client_secret_post, and the token endpoint accepts its secret in the form body.
// After a rotation, only the new secret works.
func TestClientSecretPostEndToEnd(t *testing.T) {
	e := newE2E(t)
	auth := map[string]string{"Authorization": "Bearer " + devKey}
	clients := e.adm.URL + "/admin/v1/tenants/" + e.tn.ID + "/clients"

	var disc struct {
		Token      []string `json:"token_endpoint_auth_methods_supported"`
		Revocation []string `json:"revocation_endpoint_auth_methods_supported"`
	}
	if st := e.jsonDo("GET", e.pub.URL+"/.well-known/openid-configuration", nil, nil, &disc); st != http.StatusOK ||
		!slices.Contains(disc.Token, "client_secret_post") || !slices.Contains(disc.Revocation, "client_secret_post") {
		t.Fatalf("discovery: %d %+v", st, disc)
	}

	var c struct {
		ID     string `json:"id"`
		Method string `json:"token_endpoint_auth_method"`
		Secret string `json:"client_secret"`
	}
	if st := e.jsonDo("POST", clients, map[string]any{
		"name": "Post worker", "grant_types": []string{"client_credentials"}, "scopes": []string{"orders:read"},
		"token_endpoint_auth_method": "client_secret_post",
	}, auth, &c); st != http.StatusCreated || c.ID == "" || c.Secret == "" || c.Method != "client_secret_post" {
		t.Fatalf("create the client: %d %+v", st, c)
	}

	token := func(form url.Values, basic string) (int, map[string]any) {
		t.Helper()
		form.Set("grant_type", "client_credentials")
		hdr := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
		if basic != "" {
			hdr["Authorization"] = "Basic " + basic
		}
		resp, body := e.do("POST", e.pub.URL+"/oauth2/token", strings.NewReader(form.Encode()), hdr)
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		return resp.StatusCode, m
	}
	post := func(secret string) url.Values {
		return url.Values{"client_id": {c.ID}, "client_secret": {secret}}
	}
	basic := func(secret string) string {
		return base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(c.ID) + ":" + url.QueryEscape(secret)))
	}

	if st, body := token(post(c.Secret), ""); st != http.StatusOK || body["access_token"] == nil {
		t.Fatalf("token with the secret in the body: %d %v", st, body)
	}
	if st, body := token(post("cs_wrong"), ""); st != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("wrong secret: %d %v", st, body)
	}
	if st, body := token(url.Values{}, basic(c.Secret)); st != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("basic for a client_secret_post client: %d %v", st, body)
	}
	if st, body := token(post(c.Secret), basic(c.Secret)); st != http.StatusBadRequest || body["error"] != "invalid_request" {
		t.Fatalf("two methods: %d %v", st, body)
	}

	var rotated struct {
		Secret string `json:"client_secret"`
	}
	if st := e.jsonDo("POST", clients+"/"+c.ID+"/rotate-secret", nil, auth, &rotated); st != http.StatusOK ||
		rotated.Secret == "" || rotated.Secret == c.Secret {
		t.Fatalf("rotate: %d %+v", st, rotated)
	}
	if st, body := token(post(c.Secret), ""); st != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("the previous secret after the rotation: %d %v", st, body)
	}
	if st, body := token(post(rotated.Secret), ""); st != http.StatusOK || body["access_token"] == nil {
		t.Fatalf("the new secret: %d %v", st, body)
	}
}
