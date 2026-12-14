package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
)

// clientCredentialsToken gets an access token with the client_credentials grant
// from the public listener.
func (e *e2e) clientCredentialsToken(clientID, secret string) string {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.pub.URL+"/oauth2/token",
		strings.NewReader(url.Values{"grant_type": {"client_credentials"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(secret))
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	tok, _ := body["access_token"].(string)
	if resp.StatusCode != http.StatusOK || tok == "" {
		e.t.Fatalf("token for %s: %d %v", clientID, resp.StatusCode, body)
	}
	return tok
}

// verifyWithJWKS does a check of the token with the JWKS of the public listener
// and returns the JOSE header.
func (e *e2e) verifyWithJWKS(token string) (jose.Header, error) {
	e.t.Helper()
	var set jose.JSONWebKeySet
	if st := e.jsonDo("GET", e.pub.URL+"/oauth2/jwks", nil, nil, &set); st != http.StatusOK {
		e.t.Fatalf("jwks: %d", st)
	}
	jws, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	if err != nil {
		return jose.Header{}, err
	}
	h := jws.Signatures[0].Header
	ks := set.Key(h.KeyID)
	if len(ks) != 1 || ks[0].Algorithm != h.Algorithm {
		return h, jose.ErrUnsupportedKeyType
	}
	_, err = jws.Verify(ks[0].Key)
	return h, err
}

// TestClientSigningAlgorithmEndToEnd: a client from the Admin API without the field
// gets RS256 tokens. A client with ES256 gets ES256 tokens. After a rotation from
// the Admin API, the JWKS keeps the previous EC key.
func TestClientSigningAlgorithmEndToEnd(t *testing.T) {
	e := newE2E(t)
	adm := map[string]string{"Authorization": "Bearer " + devKey}
	base := e.adm.URL + "/admin/v1/tenants/" + e.tn.ID

	var disc struct {
		Algs []string `json:"id_token_signing_alg_values_supported"`
	}
	if st := e.jsonDo("GET", e.pub.URL+"/.well-known/openid-configuration", nil, nil, &disc); st != 200 ||
		!slices.Equal(disc.Algs, []string{"RS256", "ES256"}) {
		t.Fatalf("discovery: %d %v", st, disc.Algs)
	}

	secrets := map[string]string{}
	ids := map[string]string{}
	for name, body := range map[string]map[string]any{
		"default": {"name": "Default", "token_endpoint_auth_method": "client_secret_basic", "grant_types": []string{"client_credentials"}},
		"es256": {"name": "ES256", "token_endpoint_auth_method": "client_secret_basic", "grant_types": []string{"client_credentials"},
			"id_token_signed_response_alg": "ES256"},
	} {
		var c map[string]any
		if st := e.jsonDo("POST", base+"/clients", body, adm, &c); st != http.StatusCreated {
			t.Fatalf("create %s: %d %v", name, st, c)
		}
		want := "RS256"
		if name == "es256" {
			want = "ES256"
		}
		if c["id_token_signed_response_alg"] != want {
			t.Fatalf("%s: id_token_signed_response_alg = %v", name, c["id_token_signed_response_alg"])
		}
		ids[name], secrets[name] = c["id"].(string), c["client_secret"].(string)
	}

	rsTok := e.clientCredentialsToken(ids["default"], secrets["default"])
	if h, err := e.verifyWithJWKS(rsTok); err != nil || h.Algorithm != "RS256" {
		t.Fatalf("default client: %+v %v", h, err)
	}
	esTok := e.clientCredentialsToken(ids["es256"], secrets["es256"])
	h, err := e.verifyWithJWKS(esTok)
	if err != nil || h.Algorithm != "ES256" || h.ExtraHeaders[jose.HeaderType] != "at+jwt" {
		t.Fatalf("ES256 client: %+v %v", h, err)
	}
	oldKID := h.KeyID

	var keyList struct {
		Data []struct {
			KID   string `json:"kid"`
			Alg   string `json:"alg"`
			State string `json:"state"`
		} `json:"data"`
	}
	if st := e.jsonDo("POST", base+"/keys/rotate", nil, adm, &keyList); st != http.StatusOK || len(keyList.Data) != 6 {
		t.Fatalf("rotate: %d %+v", st, keyList)
	}
	for _, k := range keyList.Data {
		if k.KID == oldKID && (k.Alg != "ES256" || k.State != "previous") {
			t.Fatalf("the EC key %s after the rotation: %+v", oldKID, k)
		}
	}
	// The JWKS keeps the previous EC key: the token of before the rotation is valid.
	if h, err := e.verifyWithJWKS(esTok); err != nil || h.KeyID != oldKID {
		t.Fatalf("ES256 token after the rotation: %+v %v", h, err)
	}
	if h, err := e.verifyWithJWKS(e.clientCredentialsToken(ids["es256"], secrets["es256"])); err != nil ||
		h.Algorithm != "ES256" || h.KeyID == oldKID {
		t.Fatalf("new ES256 token after the rotation: %+v %v", h, err)
	}

	// The Admin API refuses other algorithms.
	for _, alg := range []string{"HS256", "none", "ES384"} {
		var p struct {
			Code   string `json:"code"`
			Errors []struct {
				Pointer string `json:"pointer"`
			} `json:"errors"`
		}
		st := e.jsonDo("POST", base+"/clients", map[string]any{"name": "Bad", "token_endpoint_auth_method": "client_secret_basic",
			"grant_types": []string{"client_credentials"}, "id_token_signed_response_alg": alg}, adm, &p)
		if st != http.StatusBadRequest || p.Code != "validation_failed" || len(p.Errors) != 1 ||
			p.Errors[0].Pointer != "/id_token_signed_response_alg" {
			t.Fatalf("%s: %d %+v", alg, st, p)
		}
	}
}
