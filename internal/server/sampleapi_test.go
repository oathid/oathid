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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/tenant"
)

// sampleAPI is the resource server of an enterprise API. It validates the access
// tokens of OathID as RFC 9068, section 4 gives. It uses only the JWKS endpoint of
// the authorization server: no database, no introspection and no OathID package.
// The JWT library is go-jose v4.
type sampleAPI struct {
	issuer   string // The expected "iss" value.
	audience string // The resource indicator of this API.
	scope    string // The scope that the endpoint requires. Empty: no scope.
	acr      string // The acr value that the endpoint requires (RFC 9470). Empty: no value.
	jwksURL  string
	client   *http.Client
	now      func() time.Time
	// refetch is the minimum time between two reads of the JWKS endpoint. A
	// token with an unknown key ID cannot make the API read the endpoint more
	// often.
	refetch time.Duration

	mu      sync.Mutex
	keys    jose.JSONWebKeySet
	fetched time.Time
}

// The leeway for the clock skew (RFC 9068, section 4, step 6: "no more than a few
// minutes").
const sampleAPILeeway = 30 * time.Second

// The causes of a refusal. The test examines the cause of each refusal.
var (
	errNoToken   = errors.New("sample API: no bearer token")
	errMalformed = errors.New("sample API: the token is not a signed JWT with a permitted algorithm")
	errType      = errors.New(`sample API: the "typ" header is not "at+jwt"`)
	errKey       = errors.New("sample API: the JWKS endpoint has no signing key for the token")
	errSignature = errors.New("sample API: the signature is not valid")
	errMissing   = errors.New("sample API: a required claim is missing")
	errIssuer    = errors.New(`sample API: the "iss" claim is not the issuer`)
	errAudience  = errors.New(`sample API: the "aud" claim does not contain this API`)
	errExpired   = errors.New("sample API: the token expired")
	errTime      = errors.New("sample API: the time claims are not valid")
	errScope     = errors.New("sample API: the token does not have the scope of the endpoint")
	errACR       = errors.New("sample API: the token does not have the acr value of the endpoint")
)

// accessToken holds the claims of a valid access token.
type accessToken struct {
	jwt.Claims
	ClientID string `json:"client_id"`
	Scope    string `json:"scope"`
	ACR      string `json:"acr"`
}

func newSampleAPI(issuer, audience, jwksURL string, c *http.Client) *sampleAPI {
	return &sampleAPI{issuer: issuer, audience: audience, jwksURL: jwksURL, client: c, now: time.Now, refetch: time.Minute}
}

// ServeHTTP is the endpoint GET /orders of the API. A valid token gives 200 with
// the subject, the client and the scope. Other requests get the WWW-Authenticate
// header of RFC 6750, section 3. A token that is not valid gives 401. A token
// without the scope of the endpoint gives 403. A token without the acr value of the
// endpoint gives 401 with the error code insufficient_user_authentication and the
// necessary acr value (RFC 9470, section 3).
func (a *sampleAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	scheme, raw, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") {
		raw = ""
	}
	tok, err := a.validate(r.Context(), strings.TrimSpace(raw))
	switch {
	case errors.Is(err, errNoToken):
		w.Header().Set("WWW-Authenticate", `Bearer realm="orders"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	case errors.Is(err, errScope):
		w.Header().Set("WWW-Authenticate", `Bearer realm="orders", error="insufficient_scope", scope="`+a.scope+`"`)
		w.WriteHeader(http.StatusForbidden)
		return
	case errors.Is(err, errACR):
		w.Header().Set("WWW-Authenticate", `Bearer realm="orders", error="insufficient_user_authentication", `+
			`error_description="A different authentication level is required", acr_values="`+a.acr+`"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	case err != nil:
		// RFC 9068, section 4: the error code is invalid_token.
		w.Header().Set("WWW-Authenticate", `Bearer realm="orders", error="invalid_token"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"sub": tok.Subject, "client_id": tok.ClientID, "scope": tok.Scope})
}

// validate does the steps of RFC 9068, section 4, then the scope check of the
// endpoint. Step 2 (decryption) does not apply: the API did not register an
// encryption key.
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
	// Step 5, part 2: the signing keys of the authorization server only.
	key, err := a.key(ctx, h.KeyID, h.Algorithm)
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
	// RFC 9068, section 2.2.3: scope is a space-delimited list.
	if a.scope != "" && !slices.Contains(strings.Fields(claims.Scope), a.scope) {
		return nil, errScope
	}
	// RFC 9470, section 3: the API compares the acr claim with its requirement.
	if a.acr != "" && claims.ACR != a.acr {
		return nil, errACR
	}
	return &claims, nil
}

// key returns the signing key with the key ID and the algorithm of the token. If
// the cached JWK Set does not have it, the API reads the JWKS endpoint again (key
// rotation), but not more often than the refetch time.
func (a *sampleAPI) key(ctx context.Context, kid, alg string) (*jose.JSONWebKey, error) {
	if kid == "" {
		return nil, errKey
	}
	a.mu.Lock()
	k, ok := findKey(a.keys, kid, alg)
	due := a.fetched.IsZero() || a.now().Sub(a.fetched) >= a.refetch
	a.mu.Unlock()
	if ok {
		return k, nil
	}
	if !due {
		return nil, errKey
	}
	set, err := a.fetch(ctx)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.keys, a.fetched = set, a.now()
	a.mu.Unlock()
	if k, ok := findKey(set, kid, alg); ok {
		return k, nil
	}
	return nil, errKey
}

// findKey returns the public signing key with the key ID. The "use" parameter of
// the key must be "sig" or empty. The "alg" parameter must be the algorithm of
// the token or empty.
func findKey(set jose.JSONWebKeySet, kid, alg string) (*jose.JSONWebKey, bool) {
	for i := range set.Keys {
		k := &set.Keys[i]
		if k.KeyID == kid && (k.Use == "" || k.Use == "sig") && (k.Algorithm == "" || k.Algorithm == alg) {
			return k, true
		}
	}
	return nil, false
}

// fetch reads the JWK Set. It keeps only the valid public keys: a key that the
// API cannot use does not stop the other keys.
func (a *sampleAPI) fetch(ctx context.Context) (jose.JSONWebKeySet, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.jwksURL, nil)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("%w: %v", errKey, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return jose.JSONWebKeySet{}, fmt.Errorf("%w: the JWKS endpoint gave status %d", errKey, resp.StatusCode)
	}
	var raw struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("%w: %v", errKey, err)
	}
	var set jose.JSONWebKeySet
	for _, b := range raw.Keys {
		var k jose.JSONWebKey
		if err := k.UnmarshalJSON(b); err != nil || !k.IsPublic() || !k.Valid() {
			continue
		}
		set.Keys = append(set.Keys, k)
	}
	return set, nil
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
//   - a token with a changed signature or an unknown key ID
//   - a token with an incorrect typ or an incorrect aud
//   - an expired token
//   - an ID token
//   - a token without the scope of the endpoint (403)
//
// The API sends requests only to the JWKS endpoint, and not more often than the
// refetch time.
func TestSampleAPIValidatesAccessTokens(t *testing.T) {
	e := newE2E(t)
	ctx := context.Background()
	rec := &recorder{}
	jwksURL := e.pub.URL + "/oauth2/jwks"
	apiRec := &recorder{}
	api := newSampleAPI(tenant.DevIssuer, tenant.DevIssuer, jwksURL, &http.Client{Transport: apiRec})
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

	callAt := func(t *testing.T, base, token string) (int, string, map[string]string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, base+"/orders", nil)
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
	call := func(t *testing.T, token string) (int, string, map[string]string) {
		t.Helper()
		return callAt(t, srv.URL, token)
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
		s, err := e.km.Sign(ctx, e.tn.ID, keys.DefaultAlg, typ, c)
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
		{"forged signature with a published key ID", api, signOther(t, person, ""), errSignature},
		{"unknown key ID", api, signOther(t, person, "key_unknown"), errKey},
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

	// The scope of the endpoint (RFC 6750, section 3.1): 403 with the error code
	// insufficient_scope.
	for _, c := range []struct {
		name, scope, token string
		status             int
	}{
		{"orders:read with the scope", "orders:read", service, http.StatusOK},
		{"orders:read without the scope", "orders:read", person, http.StatusForbidden},
		{"orders:write without the scope", "orders:write", service, http.StatusForbidden},
	} {
		t.Run("scope "+c.name, func(t *testing.T) {
			scoped := newSampleAPI(tenant.DevIssuer, tenant.DevIssuer, jwksURL, &http.Client{Transport: rec})
			scoped.scope = c.scope
			s := httptest.NewServer(scoped)
			defer s.Close()
			st, hdr, _ := callAt(t, s.URL, c.token)
			want := ""
			if c.status == http.StatusForbidden {
				want = `Bearer realm="orders", error="insufficient_scope", scope="` + c.scope + `"`
			}
			if st != c.status || hdr != want {
				t.Errorf("status %d WWW-Authenticate %q, want %d %q", st, hdr, c.status, want)
			}
		})
	}

	// Key rotation: a token with an unknown key ID makes the API read the JWKS
	// endpoint again, but not more often than the refetch time.
	if got := countGets(apiRec, jwksURL); got != 1 {
		t.Errorf("the API read the JWKS endpoint %d times in the refetch time, want 1", got)
	}
	rotRec := &recorder{}
	rotating := newSampleAPI(tenant.DevIssuer, tenant.DevIssuer, jwksURL, &http.Client{Transport: rotRec})
	rotating.refetch = 0
	if _, err := rotating.validate(ctx, person); err != nil {
		t.Fatalf("rotating API: %v", err)
	}
	if _, err := rotating.validate(ctx, signOther(t, person, "key_unknown")); !errors.Is(err, errKey) {
		t.Errorf("rotating API, unknown key ID: %v, want %v", err, errKey)
	}
	if got := countGets(rotRec, jwksURL); got != 2 {
		t.Errorf("the rotating API read the JWKS endpoint %d times, want 2", got)
	}

	// The APIs used the JWKS endpoint only.
	for _, r := range []*recorder{rec, apiRec, rotRec} {
		r.mu.Lock()
		for _, u := range r.urls {
			if u != "GET "+jwksURL {
				t.Errorf("the API sent the request %s, want only GET %s", u, jwksURL)
			}
		}
		r.mu.Unlock()
	}
}

// countGets returns the number of GET requests of the recorder to the URL.
func countGets(r *recorder, u string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, x := range r.urls {
		if x == "GET "+u {
			n++
		}
	}
	return n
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

// signOther signs the claims of token with a new RSA key that the authorization
// server did not publish. An empty kid gives the new key the key ID of the token.
func signOther(t *testing.T, token, kid string) string {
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
	if kid == "" {
		kid = jws.Signatures[0].Header.KeyID
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256,
		Key: jose.JSONWebKey{Key: priv, KeyID: kid}}, opts)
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
