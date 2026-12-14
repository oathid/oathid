package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/oathid/oathid/internal/tenant"
)

// sampleAPI is the resource server of an enterprise API. It validates the access
// tokens of OathID as RFC 9068, section 4 gives. It uses only the JWKS endpoint of
// the authorization server: no database, no introspection and no OathID package.
// The JWT library is go-jose v4.
type sampleAPI struct {
	issuer   string // The expected "iss" value.
	audience string // The resource indicator of this API.
	jwksURL  string
	client   *http.Client
	now      func() time.Time

	mu   sync.Mutex
	keys jose.JSONWebKeySet
}

// The leeway for the clock skew (RFC 9068, section 4, step 6: "no more than a few
// minutes").
const sampleAPILeeway = 30 * time.Second

// The causes of a refusal. The test examines the cause of each refusal.
var (
	errNoToken   = errors.New("sample API: no bearer token")
	errMalformed = errors.New("sample API: the token is not a signed JWT with a permitted algorithm")
	errType      = errors.New(`sample API: the "typ" header is not "at+jwt"`)
	errKey       = errors.New("sample API: the JWKS endpoint has no key for the token")
	errSignature = errors.New("sample API: the signature is not valid")
	errMissing   = errors.New("sample API: a required claim is missing")
	errIssuer    = errors.New(`sample API: the "iss" claim is not the issuer`)
	errAudience  = errors.New(`sample API: the "aud" claim does not contain this API`)
	errExpired   = errors.New("sample API: the token expired")
	errTime      = errors.New("sample API: the time claims are not valid")
)

// accessToken holds the claims of a valid access token.
type accessToken struct {
	jwt.Claims
	ClientID string `json:"client_id"`
	Scope    string `json:"scope"`
}

func newSampleAPI(issuer, audience, jwksURL string, c *http.Client) *sampleAPI {
	return &sampleAPI{issuer: issuer, audience: audience, jwksURL: jwksURL, client: c, now: time.Now}
}

// ServeHTTP is the endpoint GET /orders of the API. A valid token gives 200 with
// the subject, the client and the scope. Other requests get 401 with the
// WWW-Authenticate header of RFC 6750, section 3.
func (a *sampleAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	scheme, raw, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") {
		raw = ""
	}
	tok, err := a.validate(r.Context(), strings.TrimSpace(raw))
	if err != nil {
		h := `Bearer realm="orders"`
		if !errors.Is(err, errNoToken) {
			// RFC 9068, section 4: the error code is invalid_token.
			h += `, error="invalid_token"`
		}
		w.Header().Set("WWW-Authenticate", h)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"sub": tok.Subject, "client_id": tok.ClientID, "scope": tok.Scope})
}

// validate does the steps of RFC 9068, section 4. Step 2 (decryption) does not
// apply: the API did not register an encryption key.
func (a *sampleAPI) validate(ctx context.Context, raw string) (*accessToken, error) {
	if raw == "" {
		return nil, errNoToken
	}
	// Step 5, part 1: only asymmetric algorithms. The parser refuses "none".
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	if err != nil || len(tok.Headers) != 1 {
		return nil, errMalformed
	}
	h := tok.Headers[0]
	// Step 1: the "typ" header is "at+jwt" or "application/at+jwt". Media types are
	// case-insensitive.
	typ, _ := h.ExtraHeaders[jose.HeaderType].(string)
	if !strings.EqualFold(typ, "at+jwt") && !strings.EqualFold(typ, "application/at+jwt") {
		return nil, errType
	}
	// Step 5, part 2: the keys of the authorization server only.
	key, err := a.key(ctx, h.KeyID)
	if err != nil {
		return nil, err
	}
	var claims accessToken
	var all map[string]any
	if err := tok.Claims(key.Key, &claims, &all); err != nil {
		return nil, errSignature
	}
	// RFC 9068, section 2.2: the claims that are necessary.
	for _, name := range []string{"iss", "exp", "aud", "sub", "client_id", "iat", "jti"} {
		if _, ok := all[name]; !ok {
			return nil, fmt.Errorf("%w: %s", errMissing, name)
		}
	}
	// Steps 3, 4 and 6.
	err = claims.ValidateWithLeeway(jwt.Expected{
		Issuer: a.issuer, AnyAudience: jwt.Audience{a.audience}, Time: a.now(),
	}, sampleAPILeeway)
	switch {
	case errors.Is(err, jwt.ErrInvalidIssuer):
		return nil, errIssuer
	case errors.Is(err, jwt.ErrInvalidAudience):
		return nil, errAudience
	case errors.Is(err, jwt.ErrExpired):
		return nil, errExpired
	case err != nil:
		return nil, fmt.Errorf("%w: %v", errTime, err)
	}
	return &claims, nil
}

// key returns the public key with the key ID. If the cached JWK Set does not have
// it, the API reads the JWKS endpoint again one time (key rotation).
func (a *sampleAPI) key(ctx context.Context, kid string) (*jose.JSONWebKey, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ks := a.keys.Key(kid); kid != "" && len(ks) == 1 {
		return &ks[0], nil
	}
	if err := a.fetch(ctx); err != nil {
		return nil, err
	}
	if ks := a.keys.Key(kid); kid != "" && len(ks) == 1 {
		return &ks[0], nil
	}
	return nil, errKey
}

func (a *sampleAPI) fetch(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.jwksURL, nil)
	if err != nil {
		return err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", errKey, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: the JWKS endpoint gave status %d", errKey, resp.StatusCode)
	}
	var set jose.JSONWebKeySet
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return fmt.Errorf("%w: %v", errKey, err)
	}
	for _, k := range set.Keys {
		if !k.IsPublic() || !k.Valid() {
			return fmt.Errorf("%w: the JWK Set has a key that is not a valid public key", errKey)
		}
	}
	a.keys = set
	return nil
}

// recorder records the URL of each request of the sample API.
type recorder struct {
	mu   sync.Mutex
	urls []string
}

func (rec *recorder) RoundTrip(r *http.Request) (*http.Response, error) {
	rec.mu.Lock()
	rec.urls = append(rec.urls, r.Method+" "+r.URL.String())
	rec.mu.Unlock()
	return http.DefaultTransport.RoundTrip(r)
}

// TestSampleAPIValidatesAccessTokens runs the sample API with the tokens of the
// real flows. The API accepts the access tokens of the two grants. It refuses
// these tokens:
//   - a token with a changed signature
//   - a token with an incorrect typ or an incorrect aud
//   - an expired token
//   - an ID token
//
// The API sends requests only to the JWKS endpoint.
func TestSampleAPIValidatesAccessTokens(t *testing.T) {
	e := newE2E(t)
	ctx := context.Background()
	rec := &recorder{}
	jwksURL := e.pub.URL + "/oauth2/jwks"
	api := newSampleAPI(tenant.DevIssuer, tenant.DevIssuer, jwksURL, &http.Client{Transport: rec})
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)

	tok := e.signIn("ada@example.com")
	person := tok["access_token"].(string)
	idToken := tok["id_token"].(string)
	clientID, secret := e.serviceClient(t)
	st, cc := e.clientCredentials(clientID, secret, "orders:read")
	if st != http.StatusOK {
		t.Fatalf("client_credentials: %d %v", st, cc)
	}
	service := cc["access_token"].(string)

	call := func(t *testing.T, token string) (int, string, map[string]string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/orders", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var body map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&body)
		return resp.StatusCode, resp.Header.Get("WWW-Authenticate"), body
	}

	// The two grants: the API accepts the tokens.
	for name, c := range map[string]struct{ token, sub string }{
		"authorization_code": {person, unverifiedClaims(t, person)["sub"].(string)},
		"client_credentials": {service, clientID},
	} {
		st, _, body := call(t, c.token)
		if st != http.StatusOK || body["sub"] != c.sub {
			t.Errorf("%s: status %d body %v, want 200 with sub %q", name, st, body, c.sub)
		}
	}

	// Tokens that the authorization server signs with its own key, with one change
	// each. The API must refuse each one for the cause of the change.
	claims := unverifiedClaims(t, person)
	with := func(k string, v any) map[string]any {
		c := map[string]any{}
		for n, x := range claims {
			c[n] = x
		}
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
		return c
	}
	sign := func(typ string, c map[string]any) string {
		s, err := e.km.Sign(ctx, e.tn.ID, typ, c)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	// RFC 9068, section 4, step 1 permits the two forms of the media type.
	if st, _, _ := call(t, sign("application/at+jwt", claims)); st != http.StatusOK {
		t.Errorf(`typ "application/at+jwt": status %d, want 200`, st)
	}

	expired := newSampleAPI(tenant.DevIssuer, tenant.DevIssuer, jwksURL, &http.Client{Transport: rec})
	exp := time.Unix(int64(claims["exp"].(float64)), 0)
	expired.now = func() time.Time { return exp.Add(sampleAPILeeway + time.Second) }
	otherAPI := newSampleAPI(tenant.DevIssuer, "https://orders.example", jwksURL, &http.Client{Transport: rec})

	for _, c := range []struct {
		name  string
		api   *sampleAPI
		token string
		want  error
	}{
		{"no token", api, "", errNoToken},
		{"changed signature", api, changeSignature(t, person), errSignature},
		{"changed claims", api, changeClaims(t, person, "sub", "idn_somebody_else"), errSignature},
		{`alg "none"`, api, unsigned(t, person), errMalformed},
		{"key of a different issuer", api, signOther(t, person), errSignature},
		{`typ "JWT"`, api, sign("JWT", claims), errType},
		{"empty typ", api, sign("", claims), errType},
		{"wrong aud: the API is not in aud", otherAPI, person, errAudience},
		{"wrong aud: a different audience", api, sign("at+jwt", with("aud", "https://orders.example")), errAudience},
		{"wrong iss", api, sign("at+jwt", with("iss", "https://other.example")), errIssuer},
		{"expired: the clock of the API is after exp", expired, person, errExpired},
		{"expired: exp is in the past", api, sign("at+jwt", with("exp", time.Now().Add(-time.Hour).Unix())), errExpired},
		{"no exp", api, sign("at+jwt", with("exp", nil)), errMissing},
		{"no client_id", api, sign("at+jwt", with("client_id", nil)), errMissing},
		{"ID token as an access token", api, idToken, errType},
		{"ID token with typ at+jwt", api, sign("at+jwt", unverifiedClaims(t, idToken)), errMissing},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := c.api.validate(ctx, c.token); !errors.Is(err, c.want) {
				t.Errorf("validate: %v, want %v", err, c.want)
			}
			if c.api != api {
				return
			}
			st, hdr, _ := call(t, c.token)
			wantHdr := `Bearer realm="orders", error="invalid_token"`
			if c.want == errNoToken {
				wantHdr = `Bearer realm="orders"`
			}
			if st != http.StatusUnauthorized || hdr != wantHdr {
				t.Errorf("status %d WWW-Authenticate %q, want 401 %q", st, hdr, wantHdr)
			}
		})
	}

	// The API used the JWKS endpoint only.
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.urls) == 0 {
		t.Fatal("the API did not read the JWKS endpoint")
	}
	for _, u := range rec.urls {
		if u != "GET "+jwksURL {
			t.Errorf("the API sent the request %s, want only GET %s", u, jwksURL)
		}
	}
}

// unverifiedClaims decodes the claims of a JWT without a check of the signature.
func unverifiedClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %s", token)
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// changeSignature changes one byte in the middle of the signature.
func changeSignature(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	sig[len(sig)/2] ^= 0x01
	return parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// changeClaims changes one claim and keeps the signature.
func changeClaims(t *testing.T, token, name string, value any) string {
	t.Helper()
	parts := strings.Split(token, ".")
	c := unverifiedClaims(t, token)
	c[name] = value
	b, _ := json.Marshal(c)
	return parts[0] + "." + base64.RawURLEncoding.EncodeToString(b) + "." + parts[2]
}

// unsigned makes a JWT with the claims of token, the alg "none" and no signature.
func unsigned(t *testing.T, token string) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": "none", "typ": "at+jwt"})
	b, _ := json.Marshal(unverifiedClaims(t, token))
	return base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(b) + "."
}

// signOther signs the claims of token with a new RSA key. The new key has the key
// ID of the token, but the authorization server did not publish it.
func signOther(t *testing.T, token string) string {
	t.Helper()
	jws, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	opts := (&jose.SignerOptions{}).WithType("at+jwt")
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256,
		Key: jose.JSONWebKey{Key: priv, KeyID: jws.Signatures[0].Header.KeyID}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(unverifiedClaims(t, token))
	obj, err := signer.Sign(b)
	if err != nil {
		t.Fatal(err)
	}
	s, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return s
}
