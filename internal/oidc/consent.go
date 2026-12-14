package oidc

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/oathid/oathid/internal/flow"
	"github.com/oathid/oathid/internal/store"
)

// consentRequest returns the consent request of an authorization request for a
// client without the first-party flag (record 0005). For a first-party client, it
// returns nil: a consent is not necessary. scopes are the requested scopes that the
// client has.
func consentRequest(c *store.Client, req *oidc.AuthRequest, scopes []string) *flow.ConsentRequest {
	if c.FirstParty {
		return nil
	}
	return &flow.ConsentRequest{
		ClientName: c.Name, PolicyVersion: c.ConsentPolicyVersion, Scopes: scopes, RedirectURI: req.RedirectURI,
		State: req.State, Force: slices.Contains(req.Prompt, oidc.PromptConsent),
	}
}

// errNoConsent is the error of a token request without a valid consent.
func errNoConsent() *oidc.Error {
	return invalidGrant("the person did not give consent to the client for these scopes")
}

// consentFor reads the consent of the identity for a client without the first-party
// flag. It returns nil and no error for a first-party client. It returns
// errNoConsent in these cases:
//   - The consent does not exist, is revoked or does not contain each scope.
//   - The database made the code or the refresh token (at the time created) before
//     the grant of the consent. The database clock gives the two times. Thus a
//     token from before a revocation does not pass after a new consent. A zero
//     created skips this check.
//
// A consent stays valid for its tokens after a new version of the policy text. Only
// a new authorization request shows the consent step again.
func consentFor(ctx context.Context, q *store.Q, t *store.Tenant, c *store.Client, identityID string, scopes []string, created time.Time) (*store.Consent, error) {
	if c.FirstParty {
		return nil, nil
	}
	cs, err := q.GetConsent(ctx, t.ID, identityID, c.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errNoConsent()
	}
	if err != nil {
		return nil, err
	}
	if !cs.Allows(scopes) || (!created.IsZero() && created.Before(cs.GrantedAt)) {
		return nil, errNoConsent()
	}
	return cs, nil
}

// consentClockSkew is the permitted difference between the clocks of two OathID
// processes. The access token check of a consent uses it.
const consentClockSkew = 2 * time.Second

// consented tells if the consent of the person lets the client of the access token
// cl use the token. A consent is not necessary for a first-party client. For a
// client without the first-party flag, these conditions apply:
//   - The consent is active and contains the scopes of the token.
//   - The token is not older than the grant of the consent, with an allowance of
//     consentClockSkew.
//
// Thus a token from before a revocation stays refused after a new consent. The limit:
// a revocation and a new consent within consentClockSkew after the issue of a token
// let the token pass. A token of a deleted client is refused.
func (p *Provider) consented(ctx context.Context, t *store.Tenant, cl accessClaims, scopes []string) (bool, error) {
	q := p.d.Store.Q()
	c, err := q.GetClient(ctx, t.ID, cl.ClientID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	cs, err := consentFor(ctx, q, t, c, cl.Subject, scopes, time.Time{})
	var oe *oidc.Error
	if errors.As(err, &oe) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return cs == nil || cl.IssuedAt >= cs.GrantedAt.Add(-consentClockSkew).Unix(), nil
}
