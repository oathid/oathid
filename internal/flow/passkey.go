package flow

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// cachedWebAuthn is the relying party of a tenant at a tenant version, with a set of
// native origins.
type cachedWebAuthn struct {
	version int
	native  string
	wa      *webauthn.WebAuthn
}

// waUser is a person as go-webauthn sees it. The user handle is the identity ID.
type waUser struct {
	id    []byte
	name  string
	creds []webauthn.Credential
}

func (u *waUser) WebAuthnID() []byte                         { return u.id }
func (u *waUser) WebAuthnName() string                       { return u.name }
func (u *waUser) WebAuthnDisplayName() string                { return u.name }
func (u *waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// webAuthnConfig returns the relying party configuration of the tenant. The default
// RP ID is the host of the issuer. The default origins are the origins of the issuer
// and of the UI URL. The tenant value webauthn.origins replaces the default origins.
// The origins of the native apps are added to the default or tenant origins (SDK
// plan, decision D-10).
func webAuthnConfig(t *store.Tenant, native []string) *webauthn.Config {
	conf := t.Settings.WebAuthn
	rpID := conf.RPID
	if rpID == "" {
		if u, err := url.Parse(t.Issuer); err == nil {
			rpID = u.Hostname()
		}
	}
	name := conf.RPName
	if name == "" {
		name = t.Name
	}
	if name == "" {
		name = "OathID"
	}
	origins := slices.Clone(conf.Origins)
	if len(origins) == 0 {
		seen := map[string]bool{}
		for _, raw := range []string{t.Issuer, t.UIURL} {
			if o := tenant.OriginOf(raw); o != "" && !seen[o] {
				seen[o] = true
				origins = append(origins, o)
			}
		}
	}
	// An Android origin is an opaque origin. go-webauthn compares it as a string
	// with each value of RPOrigins.
	for _, o := range native {
		if !slices.Contains(origins, o) {
			origins = append(origins, o)
		}
	}
	return &webauthn.Config{RPID: rpID, RPDisplayName: name, RPOrigins: origins}
}

// webAuthn returns the relying party of the tenant for the start of a ceremony. The
// options of a ceremony do not contain the origins, thus it has only the origins of
// the tenant. It keeps one for each tenant.
func (e *Engine) webAuthn(t *store.Tenant) (*webauthn.WebAuthn, error) {
	return e.relyingParty(t, nil)
}

// webAuthnVerify returns the relying party of the tenant for the check of a
// response. Its origins also contain the Android origins of the native apps of the
// first-party clients.
func (e *Engine) webAuthnVerify(ctx context.Context, t *store.Tenant) (*webauthn.WebAuthn, error) {
	apps, err := e.d.Tenants.NativeApps(ctx, t)
	if err != nil {
		return nil, err
	}
	return e.relyingParty(t, apps.AndroidOrigins())
}

// relyingParty returns the relying party of the tenant with the native origins. It
// keeps one for each tenant and set of native origins: the relying party of the
// start, and the relying party of the check.
func (e *Engine) relyingParty(t *store.Tenant, native []string) (*webauthn.WebAuthn, error) {
	key := t.ID
	if native != nil {
		key += "\x00verify"
	}
	set := strings.Join(native, " ")
	e.mu.Lock()
	c, ok := e.wa[key]
	e.mu.Unlock()
	if ok && c.version == t.Version && c.native == set {
		return c.wa, nil
	}
	wa, err := webauthn.New(webAuthnConfig(t, native))
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.wa[key] = cachedWebAuthn{version: t.Version, native: set, wa: wa}
	e.mu.Unlock()
	return wa, nil
}

// beginLogin makes the options of a discoverable passkey sign-in and keeps the
// session data in d.
func (e *Engine) beginLogin(t *store.Tenant, d *flowData) error {
	wa, err := e.webAuthn(t)
	if err != nil {
		return err
	}
	assertion, sd, err := wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		return err
	}
	opts, err := json.Marshal(assertion.Response)
	if err != nil {
		return err
	}
	d.PasskeyGet, d.PasskeyGetOptions = sd, opts
	return nil
}

// beginRegistration makes the options of a passkey registration for the identity of
// the flow and keeps the session data in d.
func (e *Engine) beginRegistration(t *store.Tenant, d *flowData, creds []webauthn.Credential) error {
	wa, err := e.webAuthn(t)
	if err != nil {
		return err
	}
	if d.IdentityID == "" {
		return errors.New("flow: no identity for the passkey")
	}
	user := &waUser{id: []byte(d.IdentityID), name: d.Identifier, creds: creds}
	var exclude []protocol.CredentialDescriptor
	for _, c := range creds {
		exclude = append(exclude, c.Descriptor())
	}
	creation, sd, err := wa.BeginRegistration(user,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationPreferred,
		}),
		webauthn.WithExclusions(exclude),
	)
	if err != nil {
		return err
	}
	opts, err := json.Marshal(creation.Response)
	if err != nil {
		return err
	}
	d.PasskeyCreate, d.PasskeyCreateOptions = sd, opts
	return nil
}

// beginSecurityKeyRegistration makes the options of a new security key for the
// identity of the flow and keeps the session data in d. A security key is a second
// factor: the options discourage a discoverable credential and user verification.
// They do not restrict the transports or the authenticator attachment.
func (e *Engine) beginSecurityKeyRegistration(t *store.Tenant, d *flowData, creds []webauthn.Credential) error {
	wa, err := e.webAuthn(t)
	if err != nil {
		return err
	}
	if d.IdentityID == "" {
		return errors.New("flow: no identity for the security key")
	}
	user := &waUser{id: []byte(d.IdentityID), name: d.Identifier, creds: creds}
	var exclude []protocol.CredentialDescriptor
	for _, c := range creds {
		exclude = append(exclude, c.Descriptor())
	}
	creation, sd, err := wa.BeginRegistration(user,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementDiscouraged,
			RequireResidentKey: protocol.ResidentKeyNotRequired(),
			UserVerification:   protocol.VerificationDiscouraged,
		}),
		webauthn.WithExclusions(exclude),
	)
	if err != nil {
		return err
	}
	opts, err := json.Marshal(creation.Response)
	if err != nil {
		return err
	}
	d.SecurityKeyCreate, d.SecurityKeyCreateOptions = sd, opts
	return nil
}

// beginLoginFor makes the options of a sign-in with one of the WebAuthn credentials
// of an identity (a passkey or a security key) and keeps the session data in d.
// allowCredentials holds each credential with its stored transports. The options do
// not restrict the transports or the authenticator attachment, thus a phone can
// sign in across devices with the hybrid transport.
func (e *Engine) beginLoginFor(t *store.Tenant, d *flowData, creds []*store.Credential) error {
	wa, err := e.webAuthn(t)
	if err != nil {
		return err
	}
	if len(creds) == 0 {
		return errors.New("flow: no WebAuthn credential")
	}
	user := &waUser{id: []byte(d.IdentityID), name: d.Identifier}
	for _, c := range creds {
		var wc webauthn.Credential
		if err := json.Unmarshal(c.Data, &wc); err != nil {
			return err
		}
		user.creds = append(user.creds, wc)
	}
	// BeginLogin puts each credential with its transports in allowCredentials.
	assertion, sd, err := wa.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		return err
	}
	opts, err := json.Marshal(assertion.Response)
	if err != nil {
		return err
	}
	d.PasskeyGet, d.PasskeyGetOptions = sd, opts
	return nil
}
