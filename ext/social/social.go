// Package social has the interface social.Provider/v1 of the catalog. A provider
// module signs in a person through a social or upstream identity provider with the
// authorization code flow of OAuth 2.0 or OpenID Connect.
//
// The interface has no slot: the type of a connection of the tenant selects the
// module, not the tenant settings.
//
// The package module registers the modules: module.SocialProviderV1 is this
// interface.
package social

import (
	"context"
	"encoding/json"
	"net/http"
)

// Connection is one connection of a tenant to a provider.
type Connection struct {
	// TenantID is the ID of the tenant of the connection.
	TenantID string
	// ID is the ID of the connection, for example "con_01JF7A".
	ID string
	// Config is the configuration of the connection for the module, as a JSON
	// object.
	Config json.RawMessage
	// HTTPClient sends the requests of the module to the provider. Its dialer
	// applies the outbound rule of the server: it refuses loopback, link-local,
	// private and other special addresses, except the networks of the operator
	// configuration, and always the metadata addresses of the clouds. Use this
	// client for each request: do not use a different client.
	HTTPClient *http.Client
}

// Start is the data of the start of a sign-in.
type Start struct {
	// State is the value of the "state" parameter. The core finds the flow with it
	// at the callback.
	State string
	// Nonce is the value of the "nonce" parameter of OpenID Connect. A provider
	// without OpenID Connect does not use it.
	Nonce string
	// CodeChallenge is the PKCE code challenge (RFC 7636) with the method S256.
	CodeChallenge string
	// RedirectURI is the callback URL of the connection.
	RedirectURI string
}

// Completion is the data of the callback of a sign-in.
type Completion struct {
	// Code is the authorization code from the callback.
	Code string
	// CodeVerifier is the PKCE code verifier of the code challenge of the start.
	CodeVerifier string
	// Nonce is the nonce of the start. An ID token must contain it.
	Nonce string
	// RedirectURI is the callback URL of the connection, as in the start.
	RedirectURI string
}

// Account is the account of the person at the provider.
type Account struct {
	// Subject is the identifier of the account at the provider. It does not
	// change, and it is unique for the provider.
	Subject string
	// Claims are the claims of the account. Use the names of OpenID Connect Core
	// 1.0, section 5.1, where they exist, for example "email", "email_verified"
	// and "name". The claims are personal data: do not write them to a log.
	Claims map[string]any
}

// Provider signs in a person through an identity provider. The core calls the
// methods from more than one goroutine at the same time.
type Provider interface {
	// AuthorizationURL returns the URL of the provider that starts the sign-in.
	// The core sends the browser to this URL.
	AuthorizationURL(ctx context.Context, c Connection, s Start) (string, error)
	// Complete sends the authorization code to the provider to get the tokens,
	// and returns the account. It examines the tokens, for example the signature
	// and the nonce of an ID token. The error must not contain personal data or a
	// token: the core writes it to its log.
	Complete(ctx context.Context, c Connection, cp Completion) (Account, error)
}
