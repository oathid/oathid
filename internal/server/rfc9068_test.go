package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// The claims of an access token (API design, section 4 "Tokens").
var (
	// personClaims are the claims of a grant with a resource owner.
	personClaims = []string{"iss", "sub", "aud", "exp", "iat", "jti", "client_id", "scope", "auth_time", "acr", "amr", "sid"}
	// clientClaims are the claims of a grant without a resource owner. RFC 9068,
	// section 2.2.1 permits auth_time, acr and amr only for grants with a resource
	// owner. sid identifies the session of a person.
	clientClaims = []string{"iss", "sub", "aud", "exp", "iat", "jti", "client_id", "scope"}
	// rfc8176 are the values of RFC 8176, section 2.
	rfc8176 = []string{
		"face", "fpt", "geo", "hwk", "iris", "kba", "mca", "mfa", "otp", "pin",
		"pwd", "rba", "retina", "sc", "sms", "swk", "tel", "user", "vbm", "wia",
	}
)

// atWant holds the expected values of one access token.
type atWant struct {
	issuer    string
	sub       string
	clientID  string
	scope     string  // The "scope" of the token response.
	expiresIn float64 // The "expires_in" of the token response.
	from, to  time.Time
	person    *personWant // nil for a grant without a resource owner.
}

// personWant holds the authentication values of a grant with a resource owner.
type personWant struct {
	authTime int64
	acr      string
	amr      []string
	sid      string
}

// TestAccessTokenRFC9068 validates each claim of the access tokens against RFC
// 9068 (sections 2.1, 2.2, 3 and 5) and the API design (section 4 "Tokens"). The
// tokens come from the real flows through the public listener. The grants are:
//   - authorization_code, after a sign-in with an email code
//   - refresh_token
//   - client_credentials
func TestAccessTokenRFC9068(t *testing.T) {
	e := newE2E(t)
	var disc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if st := e.jsonDo("GET", e.pub.URL+"/.well-known/openid-configuration", nil, nil, &disc); st != 200 || disc.Issuer != tenant.DevIssuer {
		t.Fatalf("discovery: %d %+v", st, disc)
	}
	var jwks jose.JSONWebKeySet
	if st := e.jsonDo("GET", e.local(disc.JWKSURI), nil, nil, &jwks); st != 200 || len(jwks.Keys) == 0 {
		t.Fatalf("jwks: %d %+v", st, jwks)
	}
	// RFC 7519, section 4.1.7: the jti values are unique.
	jtis := map[string]string{}
	unique := func(t *testing.T, grant string, claims map[string]any) {
		t.Helper()
		jti, _ := claims["jti"].(string)
		if prev, ok := jtis[jti]; ok {
			t.Errorf("RFC 9068 section 2.2, jti: the %s token has the jti of the %s token", grant, prev)
		}
		jtis[jti] = grant
	}

	var refreshToken string
	var first map[string]any
	t.Run("authorization_code", func(t *testing.T) {
		e := e.with(t)
		from := time.Now()
		tok := e.signIn("ada@example.com")
		to := time.Now()
		_, idt := verifyJWT(t, jwks, tok["id_token"].(string))
		sess := e.session(t, idt["sid"])
		w := atWant{
			issuer: disc.Issuer, sub: sess.IdentityID, clientID: tenant.DevClientID,
			scope: tok["scope"].(string), expiresIn: tok["expires_in"].(float64), from: from, to: to,
			person: &personWant{
				authTime: sess.AuthenticatedAt.Unix(), acr: sess.ACR, amr: sess.AMR, sid: sess.ID,
			},
		}
		// The email code sign-in gives these values (API design, section 4).
		if sess.ACR != session.AAL1 || !slices.Equal(sess.AMR, []string{"otp"}) {
			t.Fatalf("session acr %q amr %v, want %q [otp]", sess.ACR, sess.AMR, session.AAL1)
		}
		first = checkAccessToken(t, jwks, tok["access_token"].(string), w)
		unique(t, "authorization_code", first)

		// The ID token agrees with the access token on the person and the session.
		for _, c := range []string{"sub", "auth_time", "acr", "amr", "sid"} {
			if got, want := jsonText(idt[c]), jsonText(first[c]); got != want {
				t.Errorf("ID token %s = %s, access token %s = %s", c, got, c, want)
			}
		}
		// RFC 9068, section 5: a resource server can tell an ID token from an access
		// token. The ID token has a different typ and an audience without the API.
		idHeader, _ := verifyJWT(t, jwks, tok["id_token"].(string))
		if typ, _ := idHeader.ExtraHeaders[jose.HeaderType].(string); strings.EqualFold(typ, "at+jwt") || strings.EqualFold(typ, "application/at+jwt") {
			t.Errorf("RFC 9068 section 5: the ID token has typ %q", typ)
		}
		if audContains(idt["aud"], disc.Issuer) {
			t.Errorf("RFC 9068 section 5: the aud of the ID token %v contains the default resource indicator", idt["aud"])
		}
		refreshToken, _ = tok["refresh_token"].(string)
	})

	t.Run("refresh_token", func(t *testing.T) {
		if refreshToken == "" || first == nil {
			t.Skip("the authorization_code case failed")
		}
		e := e.with(t)
		from := time.Now()
		st, tok := e.refresh(refreshToken)
		to := time.Now()
		if st != http.StatusOK {
			t.Fatalf("refresh: %d %v", st, tok)
		}
		// The refresh token grant keeps the person, the session and the time of the
		// sign-in.
		w := atWant{
			issuer: disc.Issuer, sub: first["sub"].(string), clientID: tenant.DevClientID,
			scope: tok["scope"].(string), expiresIn: tok["expires_in"].(float64), from: from, to: to,
			person: &personWant{
				authTime: int64(first["auth_time"].(float64)), acr: first["acr"].(string),
				amr: []string{"otp"}, sid: first["sid"].(string),
			},
		}
		claims := checkAccessToken(t, jwks, tok["access_token"].(string), w)
		unique(t, "refresh_token", claims)
	})

	t.Run("client_credentials", func(t *testing.T) {
		e := e.with(t)
		clientID, secret := e.serviceClient(t)
		for i := range 2 {
			from := time.Now()
			st, tok := e.clientCredentials(clientID, secret, "orders:read")
			to := time.Now()
			if st != http.StatusOK {
				t.Fatalf("client_credentials: %d %v", st, tok)
			}
			if tok["id_token"] != nil || tok["refresh_token"] != nil {
				t.Errorf("client_credentials response = %v", tok)
			}
			// RFC 9068, section 2.2 and section 5: without a resource owner, sub is
			// the client_id.
			w := atWant{
				issuer: disc.Issuer, sub: clientID, clientID: clientID,
				scope: tok["scope"].(string), expiresIn: tok["expires_in"].(float64), from: from, to: to,
			}
			if w.scope != "orders:read" {
				t.Errorf("client_credentials scope = %q", w.scope)
			}
			claims := checkAccessToken(t, jwks, tok["access_token"].(string), w)
			// Two tokens in the same second must have different jti values.
			unique(t, "client_credentials "+string(rune('1'+i)), claims)
		}
	})
}

// checkAccessToken validates one access token and returns its claims. Each error
// message gives the rule.
func checkAccessToken(t *testing.T, jwks jose.JSONWebKeySet, token string, w atWant) map[string]any {
	t.Helper()
	h, c := verifyJWT(t, jwks, token)

	// RFC 9068, section 2.1: signed, not "none", asymmetric, typ "at+jwt".
	if alg := jose.SignatureAlgorithm(h.Algorithm); alg != jose.RS256 && alg != jose.ES256 {
		t.Errorf("RFC 9068 section 2.1: alg = %q, want an asymmetric algorithm", h.Algorithm)
	}
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); typ != "at+jwt" {
		t.Errorf(`RFC 9068 section 2.1: typ = %q, want "at+jwt"`, typ)
	}

	// API design, section 4: the access token has these claims and no others.
	want := clientClaims
	if w.person != nil {
		want = personClaims
	}
	got := make([]string, 0, len(c))
	for k := range c {
		got = append(got, k)
	}
	sort.Strings(got)
	sorted := slices.Clone(want)
	sort.Strings(sorted)
	if !slices.Equal(got, sorted) {
		t.Errorf("API design section 4: claims = %v, want %v", got, sorted)
	}

	// RFC 9068, section 2.2: iss (RFC 7519, section 4.1.1) is the issuer.
	if c["iss"] != w.issuer {
		t.Errorf("RFC 9068 section 2.2, iss = %v, want %q", c["iss"], w.issuer)
	}
	// RFC 9068, section 2.2 and section 3: aud (RFC 7519, section 4.1.3). The
	// request has no "resource" parameter, thus aud is the default resource
	// indicator: the issuer.
	if !audContains(c["aud"], w.issuer) {
		t.Errorf("RFC 9068 section 3, aud = %v, want the default resource indicator %q", c["aud"], w.issuer)
	}
	// RFC 9068, section 2.2: sub (RFC 7519, section 4.1.2).
	if c["sub"] != w.sub {
		t.Errorf("RFC 9068 section 2.2, sub = %v, want %q", c["sub"], w.sub)
	}
	// RFC 9068, section 2.2: client_id (RFC 8693, section 4.3).
	if c["client_id"] != w.clientID {
		t.Errorf("RFC 9068 section 2.2, client_id = %v, want %q", c["client_id"], w.clientID)
	}
	// RFC 9068, section 2.2: iat (RFC 7519, section 4.1.6) is the time of the
	// issue.
	iat, iatOK := c["iat"].(float64)
	if !iatOK || int64(iat) < w.from.Unix()-1 || int64(iat) > w.to.Unix()+1 {
		t.Errorf("RFC 9068 section 2.2, iat = %v, want a NumericDate from %d to %d", c["iat"], w.from.Unix(), w.to.Unix())
	}
	// RFC 9068, section 2.2: exp (RFC 7519, section 4.1.4). The default lifetime
	// is 15 minutes (API design, section 4), the same as expires_in.
	exp, expOK := c["exp"].(float64)
	if !expOK || !iatOK || exp-iat != 900 || exp-iat != w.expiresIn {
		t.Errorf("RFC 9068 section 2.2, exp = %v, iat = %v, expires_in = %v: want exp - iat = 900 = expires_in", c["exp"], c["iat"], w.expiresIn)
	}
	// RFC 9068, section 2.2: jti (RFC 7519, section 4.1.7). The caller examines
	// that the values are unique.
	if jti, _ := c["jti"].(string); len(jti) < 16 {
		t.Errorf("RFC 9068 section 2.2, jti = %v, want a random string", c["jti"])
	}
	// RFC 9068, section 2.2.3: scope is the space-delimited list (RFC 8693,
	// section 4.2) of the granted scopes.
	if c["scope"] != w.scope {
		t.Errorf("RFC 9068 section 2.2.3, scope = %v, want %q", c["scope"], w.scope)
	}

	if w.person == nil {
		// RFC 9068, section 2.2.1: auth_time, acr and amr only with a resource owner.
		for _, name := range []string{"auth_time", "acr", "amr", "sid"} {
			if v, ok := c[name]; ok {
				t.Errorf("RFC 9068 section 2.2.1: a grant without a resource owner has %s = %v", name, v)
			}
		}
		return c
	}
	p := w.person
	// RFC 9068, section 2.2.1: auth_time (OIDC Core, section 2) is the time of the
	// sign-in. It is not after iat.
	if at, ok := c["auth_time"].(float64); !ok || int64(at) != p.authTime || at > iat {
		t.Errorf("RFC 9068 section 2.2.1, auth_time = %v, want %d (not after iat %v)", c["auth_time"], p.authTime, c["iat"])
	}
	// RFC 9068, section 2.2.1: acr. The values of OathID are urn:oathid:aal1 and
	// urn:oathid:aal2 (API design, section 4).
	if c["acr"] != p.acr || (p.acr != session.AAL1 && p.acr != session.AAL2) {
		t.Errorf("RFC 9068 section 2.2.1, acr = %v, want %q", c["acr"], p.acr)
	}
	// RFC 9068, section 2.2.1: amr is a JSON array of RFC 8176 values (API design,
	// section 4).
	var amr []string
	if raw, ok := c["amr"].([]any); ok {
		for _, v := range raw {
			s, _ := v.(string)
			if !slices.Contains(rfc8176, s) {
				t.Errorf("RFC 8176: the amr value %v is not registered", v)
			}
			amr = append(amr, s)
		}
	}
	if !slices.Equal(amr, p.amr) {
		t.Errorf("RFC 9068 section 2.2.1, amr = %v, want %v", c["amr"], p.amr)
	}
	// API design, section 4: sid is the session of the sign-in.
	if c["sid"] != p.sid {
		t.Errorf("API design section 4, sid = %v, want %q", c["sid"], p.sid)
	}
	return c
}

// verifyJWT does a check of the signature of a compact JWS with the JWK Set of the
// JWKS endpoint. It returns the header and the claims.
func verifyJWT(t *testing.T, jwks jose.JSONWebKeySet, token string) (jose.Header, map[string]any) {
	t.Helper()
	jws, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	if err != nil || len(jws.Signatures) != 1 {
		t.Fatalf("RFC 9068 section 2.1: the token is not a JWS with one signature: %v", err)
	}
	h := jws.Signatures[0].Header
	ks := jwks.Key(h.KeyID)
	if h.KeyID == "" || len(ks) != 1 {
		t.Fatalf("the JWKS endpoint has no key %q", h.KeyID)
	}
	if ks[0].Use != "sig" || (ks[0].Algorithm != "" && ks[0].Algorithm != h.Algorithm) {
		t.Errorf("the key %q has use %q and alg %q, the token has alg %q", h.KeyID, ks[0].Use, ks[0].Algorithm, h.Algorithm)
	}
	payload, err := jws.Verify(ks[0].Key)
	if err != nil {
		t.Fatalf("the signature is not valid: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("the claims are not a JSON object: %v", err)
	}
	return h, claims
}

// audContains tells if an "aud" value (a string or an array of strings, RFC 7519
// section 4.1.3) contains v.
func audContains(aud any, v string) bool {
	switch a := aud.(type) {
	case string:
		return a == v
	case []any:
		for _, x := range a {
			if x == v {
				return true
			}
		}
	}
	return false
}

func jsonText(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// with returns a copy of e that reports to t. A subtest must use it: a Fatal call
// on the test of a parent from a subtest stops the test binary.
func (e *e2e) with(t *testing.T) *e2e {
	c := *e
	c.t = t
	return &c
}

// session reads the session of a "sid" claim from the store.
func (e *e2e) session(t *testing.T, sid any) *store.Session {
	t.Helper()
	id, _ := sid.(string)
	s, err := e.s.Q().GetSession(context.Background(), e.tn.ID, id)
	if err != nil {
		t.Fatalf("the session %v of the ID token: %v", sid, err)
	}
	return s
}

// serviceClient makes a confidential client with the client_credentials grant
// through the Admin API, and returns its ID and its secret.
func (e *e2e) serviceClient(t *testing.T) (string, string) {
	t.Helper()
	var c struct {
		ID     string `json:"id"`
		Secret string `json:"client_secret"`
	}
	st := e.with(t).jsonDo("POST", e.adm.URL+"/admin/v1/tenants/"+e.tn.ID+"/clients", map[string]any{
		"name": "Orders worker", "grant_types": []string{"client_credentials"},
		"scopes": []string{"orders:read", "orders:write"}, "token_endpoint_auth_method": "client_secret_basic",
	}, map[string]string{"Authorization": "Bearer " + devKey}, &c)
	if st != http.StatusCreated || c.ID == "" || c.Secret == "" {
		t.Fatalf("create the client: %d %+v", st, c)
	}
	return c.ID, c.Secret
}

// clientCredentials requests a token with the client_credentials grant and
// client_secret_basic.
func (e *e2e) clientCredentials(clientID, secret, scope string) (int, map[string]any) {
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}
	basic := base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(clientID) + ":" + url.QueryEscape(secret)))
	resp, body := e.do("POST", e.pub.URL+"/oauth2/token", strings.NewReader(form.Encode()), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded", "Authorization": "Basic " + basic,
	})
	var m map[string]any
	_ = json.Unmarshal(body, &m)
	return resp.StatusCode, m
}
