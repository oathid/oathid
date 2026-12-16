package connectors

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/oathid/oathid/ext/social"
	"github.com/oathid/oathid/module"
)

func init() {
	module.Register(module.SocialProviderV1, module.Info[social.Provider]{
		ID:      SocialOAuth2,
		CoreAPI: module.CoreAPIv1_1,
		New:     func(module.Context) (social.Provider, error) { return &oauth2Provider{}, nil },
	})
}

// oauth2Provider is the module social.oauth2. OAuth 2.0 has no ID token: the module
// reads the account from the userinfo endpoint with the access token. The TLS
// connection to the endpoints of the connection identifies the provider.
type oauth2Provider struct{}

// AuthorizationURL returns the authorization request with the state and the PKCE
// code challenge.
func (p *oauth2Provider) AuthorizationURL(_ context.Context, c social.Connection, s social.Start) (string, error) {
	cfg, err := parseConfig(c.Config)
	if err != nil {
		return "", err
	}
	if cfg.AuthorizationEndpoint == "" {
		return "", errors.New("social: the connection has no authorization endpoint")
	}
	u, err := url.Parse(cfg.AuthorizationEndpoint)
	if err != nil {
		return "", errors.New("social: the authorization endpoint is not a valid URL")
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", cfg.ClientID)
	q.Set("redirect_uri", s.RedirectURI)
	if len(cfg.Scopes) > 0 {
		q.Set("scope", strings.Join(cfg.Scopes, " "))
	}
	q.Set("state", s.State)
	q.Set("code_challenge", s.CodeChallenge)
	q.Set("code_challenge_method", "S256")
	if cfg.ResponseMode != "" {
		q.Set("response_mode", cfg.ResponseMode)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// Complete sends the code to the token endpoint, and reads the account from the
// userinfo endpoint.
func (p *oauth2Provider) Complete(ctx context.Context, c social.Connection, cp social.Completion) (social.Account, error) {
	cfg, err := parseConfig(c.Config)
	if err != nil {
		return social.Account{}, err
	}
	if cfg.TokenEndpoint == "" || cfg.UserinfoEndpoint == "" {
		return social.Account{}, errors.New("social: the connection has no token endpoint or no userinfo endpoint")
	}
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {cp.Code}, "redirect_uri": {cp.RedirectURI},
		"code_verifier": {cp.CodeVerifier},
	}
	tok, err := tokenRequest(ctx, c.HTTPClient, cfg.TokenEndpoint, form, cfg, cfg.ClientSecret)
	if err != nil {
		return social.Account{}, err
	}
	access, _ := tok["access_token"].(string)
	if access == "" {
		return social.Account{}, errors.New("social: the token response has no access token")
	}
	if tt, _ := tok["token_type"].(string); tt != "" && !strings.EqualFold(tt, "bearer") {
		return social.Account{}, errors.New("social: the token type is not bearer")
	}
	var info map[string]any
	if err := getJSON(ctx, c.HTTPClient, cfg.UserinfoEndpoint, access, cfg.UserinfoQuery, &info); err != nil {
		return social.Account{}, fmt.Errorf("social: userinfo: %w", err)
	}
	if info == nil {
		return social.Account{}, errors.New("social: userinfo: the body is not a JSON object")
	}
	var sub string
	var ok bool
	if cfg.SubjectClaim != "" {
		sub, ok = subjectOf(info[cfg.SubjectClaim])
	} else if sub, ok = subjectOf(info["sub"]); !ok {
		sub, ok = subjectOf(info["id"])
	}
	if !ok {
		return social.Account{}, errors.New("social: userinfo: the response has no valid subject")
	}
	claims := make(map[string]any, len(info)+2)
	for k, v := range info {
		claims[k] = v
	}
	for from, to := range cfg.Claims {
		if v, has := info[from]; has {
			claims[to] = v
		}
	}
	claims["sub"] = sub
	if cfg.EmailsEndpoint == "" {
		setEmailVerified(claims, cfg)
	} else {
		email, verified, err := primaryEmail(ctx, c, cfg.EmailsEndpoint, access)
		if err != nil {
			return social.Account{}, err
		}
		delete(claims, "email")
		claims["email_verified"] = false
		if email != "" {
			claims["email"], claims["email_verified"] = email, verified
		}
	}
	return social.Account{Subject: sub, Claims: claims}, nil
}

// primaryEmail reads the list of the email addresses of the account (GitHub) and
// returns the primary address and its verification. Without a primary address, it
// returns the first verified address.
func primaryEmail(ctx context.Context, c social.Connection, endpoint, access string) (string, bool, error) {
	var list []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := getJSON(ctx, c.HTTPClient, endpoint, access, nil, &list); err != nil {
		return "", false, fmt.Errorf("social: email addresses: %w", err)
	}
	for _, e := range list {
		if e.Primary && e.Email != "" {
			return e.Email, e.Verified, nil
		}
	}
	for _, e := range list {
		if e.Verified && e.Email != "" {
			return e.Email, true, nil
		}
	}
	return "", false, nil
}
