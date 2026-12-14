package flow

import (
	"encoding/json"
	"errors"
	"net/url"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// cachedWebAuthn is the relying party of a tenant at a tenant version.
type cachedWebAuthn struct {
	version int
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
// and of the UI URL.
func webAuthnConfig(t *store.Tenant) *webauthn.Config {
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
	origins := conf.Origins
	if len(origins) == 0 {
		seen := map[string]bool{}
		for _, raw := range []string{t.Issuer, t.UIURL} {
			if o := tenant.OriginOf(raw); o != "" && !seen[o] {
				seen[o] = true
				origins = append(origins, o)
			}
		}
	}
	return &webauthn.Config{RPID: rpID, RPDisplayName: name, RPOrigins: origins}
}

// webAuthn returns the relying party of the tenant. It keeps one for each tenant.
func (e *Engine) webAuthn(t *store.Tenant) (*webauthn.WebAuthn, error) {
	e.mu.Lock()
	c, ok := e.wa[t.ID]
	e.mu.Unlock()
	if ok && c.version == t.Version {
		return c.wa, nil
	}
	wa, err := webauthn.New(webAuthnConfig(t))
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.wa[t.ID] = cachedWebAuthn{version: t.Version, wa: wa}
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
