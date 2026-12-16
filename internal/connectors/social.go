package connectors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/oathid/oathid/ext/social"
	"github.com/oathid/oathid/internal/store"
)

// The module IDs of the social connectors (social.Provider/v1). The type of a
// connection selects the module: oidc gives social.oidc, oauth2 gives social.oauth2.
// The presets are configurations of these two modules.
const (
	// SocialOIDC signs in a person through an OpenID Connect provider with the
	// authorization code flow, PKCE and a nonce. It examines the signature of the
	// ID token with the keys of the provider.
	SocialOIDC = "social.oidc"
	// SocialOAuth2 signs in a person through an OAuth 2.0 provider with the
	// authorization code flow and PKCE. It reads the account from the userinfo
	// endpoint of the provider.
	SocialOAuth2 = "social.oauth2"
)

// SocialModule returns the module ID for the type of a connection, or an empty
// string.
func SocialModule(connectionType string) string {
	switch connectionType {
	case "oidc":
		return SocialOIDC
	case "oauth2":
		return SocialOAuth2
	}
	return ""
}

// Upstream tells if OathID supports connections of the type: oidc, oauth2 (the
// social modules) or saml (SAML).
func Upstream(connectionType string) bool {
	return SocialModule(connectionType) != "" || connectionType == TypeSAML
}

// SocialConfig is the configuration of one connection for the modules social.oidc
// and social.oauth2: the value of social.Connection.Config. The core makes it from
// the connection and its preset (ConfigFor). It contains secrets: do not write it
// to a log.
type SocialConfig struct {
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret,omitempty"`
	Scopes       []string `json:"scopes,omitempty"`

	// Issuer is the issuer of an OpenID Connect provider.
	Issuer string `json:"issuer,omitempty"`
	// IssuerAliases are other values of the claim iss for the issuer. Google gives
	// "accounts.google.com" or "https://accounts.google.com".
	IssuerAliases []string `json:"issuer_aliases,omitempty"`
	// TenantIssuer tells that the issuer of the discovery document can contain the
	// placeholder {tenantid}. The claim iss of an ID token is then that issuer with
	// the claim tid in place of the placeholder (multi-tenant applications of
	// Microsoft Entra ID).
	TenantIssuer bool `json:"tenant_issuer,omitempty"`

	// The endpoints. An OpenID Connect connection with an authorization endpoint
	// and a token endpoint does not use the discovery document.
	AuthorizationEndpoint string `json:"authorization_endpoint,omitempty"`
	TokenEndpoint         string `json:"token_endpoint,omitempty"`
	UserinfoEndpoint      string `json:"userinfo_endpoint,omitempty"`
	JWKSURI               string `json:"jwks_uri,omitempty"`

	// ResponseMode is the response_mode parameter of the authorization request,
	// for example form_post (Sign in with Apple).
	ResponseMode string `json:"response_mode,omitempty"`
	// TokenAuth is the client authentication at the token endpoint:
	// client_secret_basic (the default) or client_secret_post.
	TokenAuth string `json:"token_auth,omitempty"`
	// Apple holds the values of the client secret JWT of Sign in with Apple. The
	// module then makes the client secret for each token request.
	Apple *AppleKey `json:"apple,omitempty"`

	// SubjectClaim is the member of the userinfo response with the subject (OAuth
	// 2.0 only). The default is "sub", else "id".
	SubjectClaim string `json:"subject_claim,omitempty"`
	// Claims gives other claim names for members of the userinfo response, for
	// example {"login": "preferred_username"}.
	Claims map[string]string `json:"claims,omitempty"`
	// UserinfoQuery are query parameters of the userinfo request, for example
	// {"fields": "id,name,email"}.
	UserinfoQuery map[string]string `json:"userinfo_query,omitempty"`
	// EmailsEndpoint gives the email addresses of the account, with the members
	// email, primary and verified (GitHub).
	EmailsEndpoint string `json:"emails_endpoint,omitempty"`
	// EmailVerifiedClaim is the claim that tells if the provider verified the email
	// address. The default is email_verified.
	EmailVerifiedClaim string `json:"email_verified_claim,omitempty"`
	// EmailAlwaysVerified tells that the provider gives only email addresses that
	// it verified.
	EmailAlwaysVerified bool `json:"email_always_verified,omitempty"`
}

// AppleKey holds the values of the client secret JWT of Sign in with Apple.
type AppleKey struct {
	TeamID     string `json:"team_id"`
	KeyID      string `json:"key_id"`
	PrivateKey string `json:"private_key"`
}

// The presets.
const (
	PresetGoogle    = "google"
	PresetApple     = "apple"
	PresetMicrosoft = "microsoft"
	PresetFacebook  = "facebook"
	PresetGitHub    = "github"
)

// Preset gives the values of a known provider.
type Preset struct {
	// Type is the type of the connection: oidc or oauth2.
	Type                  string
	Issuer                string
	AuthorizationEndpoint string
	TokenEndpoint         string
	UserinfoEndpoint      string
	Scopes                []string
	// TrustEmailVerified is the default of trust_email_verified.
	TrustEmailVerified bool
	// apply sets the differences of the provider in the configuration of the module.
	apply func(c *SocialConfig)
}

// DefaultMapping is the default map of a connection from a trait to a claim.
func DefaultMapping() map[string]string { return map[string]string{"email": "email", "name": "name"} }

// presets are the presets of the Admin API.
var presets = map[string]Preset{
	PresetGoogle: {
		Type: "oidc", Issuer: "https://accounts.google.com", Scopes: []string{"openid", "email", "profile"},
		TrustEmailVerified: true,
		apply: func(c *SocialConfig) {
			c.IssuerAliases = []string{"accounts.google.com"}
		},
	},
	PresetApple: {
		Type: "oidc", Issuer: "https://appleid.apple.com", Scopes: []string{"openid", "email", "name"},
		TrustEmailVerified: true,
		apply: func(c *SocialConfig) {
			// Apple sends the response as a form POST when the request has the scope
			// name or email.
			c.ResponseMode = "form_post"
			c.TokenAuth = "client_secret_post"
		},
	},
	PresetMicrosoft: {
		Type: "oidc", Issuer: "https://login.microsoftonline.com/common/v2.0", Scopes: []string{"openid", "email", "profile"},
		apply: func(c *SocialConfig) {
			c.TenantIssuer = true
			// The claim email of Microsoft Entra ID is not verified. The optional
			// claim xms_edov tells that the owner of the domain verified the address.
			c.EmailVerifiedClaim = "xms_edov"
		},
	},
	PresetFacebook: {
		Type:                  "oauth2",
		AuthorizationEndpoint: "https://www.facebook.com/v23.0/dialog/oauth",
		TokenEndpoint:         "https://graph.facebook.com/v23.0/oauth/access_token",
		UserinfoEndpoint:      "https://graph.facebook.com/v23.0/me",
		Scopes:                []string{"email", "public_profile"},
		apply: func(c *SocialConfig) {
			c.SubjectClaim = "id"
			c.TokenAuth = "client_secret_post"
			c.UserinfoQuery = map[string]string{"fields": "id,name,email"}
			// Facebook gives only a confirmed email address.
			c.EmailAlwaysVerified = true
		},
	},
	PresetGitHub: {
		Type:                  "oauth2",
		AuthorizationEndpoint: "https://github.com/login/oauth/authorize",
		TokenEndpoint:         "https://github.com/login/oauth/access_token",
		UserinfoEndpoint:      "https://api.github.com/user",
		Scopes:                []string{"read:user", "user:email"},
		apply: func(c *SocialConfig) {
			c.SubjectClaim = "id"
			c.TokenAuth = "client_secret_post"
			c.Claims = map[string]string{"login": "preferred_username", "avatar_url": "picture"}
			// The member email of /user is the public address. The list of the
			// addresses tells which address is the primary address and if GitHub
			// verified it.
			if c.UserinfoEndpoint != "" {
				c.EmailsEndpoint = strings.TrimRight(c.UserinfoEndpoint, "/") + "/emails"
			}
		},
	},
}

// LookupPreset returns the preset with the name.
func LookupPreset(name string) (Preset, bool) {
	p, ok := presets[name]
	if ok {
		p.Scopes = append([]string(nil), p.Scopes...)
	}
	return p, ok
}

// The names of the secrets of a connection for SecretAAD.
const (
	SecretClient     = "client_secret"
	SecretPrivateKey = "private_key"
)

// SecretAAD returns the additional data of the encryption of a secret of a
// connection with the master key. Thus a ciphertext of one connection or member
// does not decrypt as the secret of a different one.
func SecretAAD(tenantID, connectionID, name string) string {
	return tenantID + ":" + connectionID + ":" + name
}

// ConfigFor returns the configuration of the module for the connection. secret is
// the client secret and privateKey the private key of the preset apple, in clear
// text.
func ConfigFor(c *store.Connection, secret, privateKey string) SocialConfig {
	cfg := SocialConfig{
		ClientID: c.Config.ClientID, ClientSecret: secret, Scopes: append([]string(nil), c.Config.Scopes...),
		Issuer: c.Config.Issuer, AuthorizationEndpoint: c.Config.AuthorizationEndpoint,
		TokenEndpoint: c.Config.TokenEndpoint, UserinfoEndpoint: c.Config.UserinfoEndpoint,
	}
	if c.PresetName() == PresetApple && privateKey != "" {
		cfg.Apple = &AppleKey{TeamID: c.Config.AppleTeamID, KeyID: c.Config.AppleKeyID, PrivateKey: privateKey}
	}
	if p, ok := presets[c.PresetName()]; ok && p.apply != nil {
		p.apply(&cfg)
	}
	return cfg
}

// parseConfig reads the configuration of a connection.
func parseConfig(raw json.RawMessage) (SocialConfig, error) {
	var cfg SocialConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, errors.New("social: the configuration of the connection is not valid")
	}
	if cfg.ClientID == "" {
		return cfg, errors.New("social: the connection has no client ID")
	}
	return cfg, nil
}

// maxResponse is the maximum size of a response of a provider.
const maxResponse = 1 << 20

// userAgent is the User-Agent of the requests to the providers. The API of GitHub
// refuses a request without a User-Agent.
const userAgent = "OathID"

// errorCode returns the OAuth error code of a response for an error message: only
// letters, digits, "_" and "-", a maximum of 64 characters. The message must not
// contain a value of the person.
func errorCode(v any) string {
	s, _ := v.(string)
	if s == "" || len(s) > 64 {
		return ""
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return ""
		}
	}
	return s
}

// tokenRequest sends the authorization code to the token endpoint and returns the
// JSON response. The error contains only the status and the OAuth error code.
func tokenRequest(ctx context.Context, hc *http.Client, endpoint string, form url.Values, cfg SocialConfig, secret string) (map[string]any, error) {
	if cfg.TokenAuth == "client_secret_post" {
		form.Set("client_id", cfg.ClientID)
		if secret != "" {
			form.Set("client_secret", secret)
		}
	} else if secret == "" {
		form.Set("client_id", cfg.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, errors.New("social: the token endpoint is not a valid URL")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if cfg.TokenAuth != "client_secret_post" && secret != "" {
		// RFC 6749, section 2.3.1: the client ID and the secret are form-encoded
		// before the Basic encoding.
		req.SetBasicAuth(url.QueryEscape(cfg.ClientID), url.QueryEscape(secret))
	}
	resp, err := do(hc, req)
	if err != nil {
		return nil, fmt.Errorf("social: token request: %w", err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := decodeBody(resp.Body, &out); err != nil {
		return nil, fmt.Errorf("social: token response: status %d, the body is not a JSON object", resp.StatusCode)
	}
	// Some providers, for example GitHub, give an error with the status 200.
	if resp.StatusCode != http.StatusOK || out["error"] != nil {
		return nil, fmt.Errorf("social: token response: status %d, error %q", resp.StatusCode, errorCode(out["error"]))
	}
	return out, nil
}

// getJSON reads a JSON document with the access token, if it is not empty.
func getJSON(ctx context.Context, hc *http.Client, endpoint, accessToken string, query map[string]string, out any) error {
	u, err := url.Parse(endpoint)
	if err != nil {
		return errors.New("social: the URL is not valid")
	}
	if len(query) > 0 {
		q := u.Query()
		for k, v := range query {
			q.Set(k, v)
		}
		u.RawQuery = q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return errors.New("social: the URL is not valid")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if accessToken != "" {
		req.Header.Set("Authorization", "Bearer "+accessToken)
	}
	resp, err := do(hc, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponse))
		return statusError(resp.StatusCode)
	}
	if err := decodeBody(resp.Body, out); err != nil {
		return errors.New("the body is not valid JSON")
	}
	return nil
}

// statusError is the HTTP status of a response that is not 200.
type statusError int

func (e statusError) Error() string { return fmt.Sprintf("status %d", int(e)) }

// do sends the request. The error does not contain the URL, because a URL can
// contain a value of the person.
func do(hc *http.Client, req *http.Request) (*http.Response, error) {
	if hc == nil {
		return nil, errors.New("no HTTP client")
	}
	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return nil, ue.Err
		}
		return nil, err
	}
	return resp, nil
}

// decodeBody decodes a JSON body of a maximum of maxResponse bytes. Numbers stay
// json.Number, thus a large numeric ID does not lose digits.
func decodeBody(r io.Reader, out any) error {
	b, err := io.ReadAll(io.LimitReader(r, maxResponse+1))
	if err != nil {
		return err
	}
	if len(b) > maxResponse {
		return errors.New("the body is too large")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	return d.Decode(out)
}

// subjectOf returns a claim as a subject: a string, or an integer number. The
// subject has a maximum of 255 characters.
func subjectOf(v any) (string, bool) {
	var s string
	switch x := v.(type) {
	case string:
		s = x
	case json.Number:
		if _, err := x.Int64(); err != nil {
			return "", false
		}
		s = x.String()
	default:
		return "", false
	}
	if s == "" || len(s) > 255 {
		return "", false
	}
	return s, true
}

// truthy tells if a claim is true: the JSON value true or the string "true".
// Apple gives email_verified as a string.
func truthy(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.EqualFold(x, "true")
	}
	return false
}

// setEmailVerified sets the claim email_verified to true or false from the rule of
// the configuration.
func setEmailVerified(claims map[string]any, cfg SocialConfig) {
	email, _ := claims["email"].(string)
	verified := false
	switch {
	case email == "":
	case cfg.EmailAlwaysVerified:
		verified = true
	case cfg.EmailVerifiedClaim != "":
		verified = truthy(claims[cfg.EmailVerifiedClaim])
	default:
		verified = truthy(claims["email_verified"])
	}
	claims["email_verified"] = verified
}

// cache keeps the discovery documents and the key sets of the providers. They are
// public documents, thus all tenants share the cache.
type cache struct {
	mu      sync.Mutex
	entries map[string]cacheEntry
	now     func() time.Time
}

type cacheEntry struct {
	body []byte
	at   time.Time
}

// cacheTTL is the time that the cache keeps a document.
const cacheTTL = time.Hour

// maxCacheEntries is the maximum number of documents in the cache. Tenant staff give
// the URLs, thus the cache must not grow without a limit.
const maxCacheEntries = 512

func newCache() *cache { return &cache{entries: map[string]cacheEntry{}, now: time.Now} }

// put keeps the document of the URL. If the cache is full, it removes the expired
// documents, and then the oldest document. The caller holds the lock.
func (c *cache) put(u string, e cacheEntry) {
	if _, ok := c.entries[u]; !ok && len(c.entries) >= maxCacheEntries {
		oldest, at := "", time.Time{}
		for k, v := range c.entries {
			if c.now().Sub(v.at) >= cacheTTL {
				delete(c.entries, k)
				continue
			}
			if oldest == "" || v.at.Before(at) {
				oldest, at = k, v.at
			}
		}
		if len(c.entries) >= maxCacheEntries {
			delete(c.entries, oldest)
		}
	}
	c.entries[u] = e
}

// get returns the JSON document of the URL. It reads the document again if the
// cache has no copy, or if the copy is older than maxAge.
func (c *cache) get(ctx context.Context, hc *http.Client, u string, maxAge time.Duration) ([]byte, time.Time, error) {
	return c.getWith(ctx, u, maxAge, func(ctx context.Context, u string) ([]byte, error) {
		var raw json.RawMessage
		if err := getJSON(ctx, hc, u, "", nil, &raw); err != nil {
			return nil, err
		}
		return raw, nil
	})
}

// getWith returns the document of the URL. If the cache has no copy, or if the copy
// is older than maxAge, fetch reads the document again.
func (c *cache) getWith(ctx context.Context, u string, maxAge time.Duration, fetch func(ctx context.Context, u string) ([]byte, error)) ([]byte, time.Time, error) {
	c.mu.Lock()
	e, ok := c.entries[u]
	c.mu.Unlock()
	if ok && c.now().Sub(e.at) < maxAge {
		return e.body, e.at, nil
	}
	body, err := fetch(ctx, u)
	if err != nil {
		return nil, time.Time{}, err
	}
	e = cacheEntry{body: body, at: c.now()}
	c.mu.Lock()
	c.put(u, e)
	c.mu.Unlock()
	return e.body, e.at, nil
}

var _ social.Provider = (*oidcProvider)(nil)
var _ social.Provider = (*oauth2Provider)(nil)
