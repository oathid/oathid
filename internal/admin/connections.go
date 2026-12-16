package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/connectors"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/store"
)

// ---- Connections (issue #35, record 0032, item 19)

// connectionAppleDoc is the member apple of a connection with the preset apple.
type connectionAppleDoc struct {
	TeamID     string  `json:"team_id,omitempty"`
	KeyID      string  `json:"key_id,omitempty"`
	PrivateKey *string `json:"private_key,omitempty"`
}

// connectionSamlDoc is the member saml of a connection of the type saml (record
// 0032, items 19 and 47).
type connectionSamlDoc struct {
	IdPMetadataURL string `json:"idp_metadata_url,omitempty"`
	IdPMetadataXML string `json:"idp_metadata_xml,omitempty"`
	// EntityID is the entity ID of the identity provider.
	EntityID string `json:"entity_id,omitempty"`
}

// connectionDoc is the write form of a connection. The client secret and the
// private key are write-only.
type connectionDoc struct {
	Type                  string              `json:"type,omitempty"`
	Preset                *string             `json:"preset,omitempty"`
	Name                  string              `json:"name"`
	Enabled               *bool               `json:"enabled,omitempty"`
	TrustEmailVerified    *bool               `json:"trust_email_verified,omitempty"`
	ClientID              string              `json:"client_id,omitempty"`
	ClientSecret          *string             `json:"client_secret,omitempty"`
	Issuer                string              `json:"issuer,omitempty"`
	AuthorizationEndpoint string              `json:"authorization_endpoint,omitempty"`
	TokenEndpoint         string              `json:"token_endpoint,omitempty"`
	UserinfoEndpoint      string              `json:"userinfo_endpoint,omitempty"`
	Scopes                []string            `json:"scopes,omitempty"`
	Mapping               map[string]string   `json:"mapping,omitempty"`
	SAML                  *connectionSamlDoc  `json:"saml,omitempty"`
	Apple                 *connectionAppleDoc `json:"apple,omitempty"`
	// Button and Domains route the sign-in to the connection (record 0032, items 31
	// and 32). Without Button, the default is true.
	Button  *bool    `json:"button,omitempty"`
	Domains []string `json:"domains,omitempty"`
}

// The limits of the members of a connection.
const (
	maxConnectionName = 100
	maxClientID       = 256
	maxClientSecret   = 4096
	maxPrivateKey     = 8192
	maxScopes         = 50
	maxMapping        = 50
	maxDomains        = 100
	// maxSAMLMetadataXML is the maximum size of idp_metadata_xml. A larger document
	// uses idp_metadata_url: OathID reads a maximum of 1 MiB there.
	maxSAMLMetadataXML = 256 << 10
	maxSAMLEntityID    = 1024
)

// traitName is the syntax of a trait name in the mapping.
var traitName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,99}$`)

// connectionType is the syntax of the field type: the connection types of the
// contract.
var connectionTypes = map[string]bool{"oidc": true, "oauth2": true, "saml": true}

// httpsURL tells if s is an absolute https URL without a fragment, of 2048
// characters or fewer. In the dev role, an http URL is also correct, for a local
// test stack (record 0032, item 70).
func httpsURL(s string, dev bool) bool {
	return len(s) <= 2048 && absURL(s, true) && (strings.HasPrefix(s, "https://") || (dev && strings.HasPrefix(s, "http://")))
}

// validate does a check of the connection with the type and the preset, and sets
// the default of trust_email_verified. hasSecret and hasKey tell if the connection
// has a client secret and a private key after the request. dev is the dev role.
func (d *connectionDoc) validate(typ, preset string, hasSecret, hasKey, dev bool) error {
	var e fieldErrs
	switch {
	case strings.TrimSpace(d.Name) == "":
		e.add("/name", "required", "give the name of the button")
	case len([]rune(d.Name)) > maxConnectionName:
		e.add("/name", "too_long", "use 100 characters or fewer")
	}
	if d.Enabled == nil {
		e.add("/enabled", "required", "give true or false")
	}
	// Without the member, the default of record 0032, item 19 applies: true for the
	// presets google and apple, else false. A merge patch with null also gives the
	// default.
	if d.TrustEmailVerified == nil {
		trust := false
		if p, ok := connectors.LookupPreset(preset); ok {
			trust = p.TrustEmailVerified
		}
		d.TrustEmailVerified = &trust
	}
	if typ == connectors.TypeSAML {
		d.validateSAML(&e, hasSecret, dev)
	} else {
		d.validateOAuth(&e, typ, preset, hasSecret, dev)
	}
	if len(d.Mapping) > maxMapping {
		e.add("/mapping", "max_items", "use 50 traits or fewer")
	}
	for trait, claim := range d.Mapping {
		ptr := "/mapping/" + strings.ReplaceAll(strings.ReplaceAll(trait, "~", "~0"), "/", "~1")
		if !traitName.MatchString(trait) || claim == "" || len(claim) > 256 {
			e.add(ptr, "invalid", "a trait name and a claim name of 1 to 256 characters")
		}
	}
	d.validateDomains(&e)
	if d.SAML != nil && typ != connectors.TypeSAML {
		e.add("/saml", "not_permitted", "only a connection of the type saml has this member")
	}
	if preset == connectors.PresetApple {
		a := d.Apple
		if a == nil {
			a = &connectionAppleDoc{}
		}
		if a.TeamID == "" || len(a.TeamID) > 64 {
			e.add("/apple/team_id", "required", "give the team ID of the Apple developer account")
		}
		if a.KeyID == "" || len(a.KeyID) > 64 {
			e.add("/apple/key_id", "required", "give the key ID of the private key")
		}
		switch {
		case a.PrivateKey != nil && len(*a.PrivateKey) > maxPrivateKey:
			e.add("/apple/private_key", "too_long", "use 8192 characters or fewer")
		case a.PrivateKey != nil:
			if _, err := connectors.ParseApplePrivateKey(*a.PrivateKey); err != nil {
				e.add("/apple/private_key", "invalid", "use the P-256 private key in the PKCS #8 PEM format (the .p8 file)")
			}
		case !hasKey:
			e.add("/apple/private_key", "required", "give the private key of the client secret JWT")
		}
	} else if d.Apple != nil {
		e.add("/apple", "not_permitted", "only a connection with the preset apple has this member")
	}
	return e.err()
}

// validateOAuth does a check of the members of an OIDC or OAuth 2 connection.
func (d *connectionDoc) validateOAuth(e *fieldErrs, typ, preset string, hasSecret, dev bool) {
	switch {
	case d.ClientID == "":
		e.add("/client_id", "required", "give the client ID at the provider")
	case len(d.ClientID) > maxClientID:
		e.add("/client_id", "too_long", "use 256 characters or fewer")
	}
	if d.ClientSecret != nil && len(*d.ClientSecret) > maxClientSecret {
		e.add("/client_secret", "too_long", "use 4096 characters or fewer")
	}
	if !hasSecret && preset != connectors.PresetApple {
		e.add("/client_secret", "required", "give the client secret at the provider")
	}
	urls := []struct {
		ptr, v   string
		required bool
	}{
		{"/issuer", d.Issuer, typ == "oidc"},
		{"/authorization_endpoint", d.AuthorizationEndpoint, typ == "oauth2"},
		{"/token_endpoint", d.TokenEndpoint, typ == "oauth2"},
		{"/userinfo_endpoint", d.UserinfoEndpoint, typ == "oauth2"},
	}
	for _, u := range urls {
		switch {
		case u.v == "" && u.required:
			e.add(u.ptr, "required", "a connection of the type "+typ+" needs this URL")
		case u.v != "" && !httpsURL(u.v, dev):
			e.add(u.ptr, "invalid_url", "the URL must be an absolute https URL")
		}
	}
	if len(d.Scopes) > maxScopes {
		e.add("/scopes", "max_items", "use 50 scopes or fewer")
	}
	seen := map[string]bool{}
	for i, s := range d.Scopes {
		switch {
		case s == "" || len(s) > 256 || strings.ContainsAny(s, " \t\r\n\"\\"):
			e.add("/scopes/"+itoa(i), "invalid", "a scope is 1 to 256 characters without spaces")
		case seen[s]:
			e.add("/scopes/"+itoa(i), "duplicate", "the scope occurs two times")
		}
		seen[s] = true
	}
}

// validateSAML does a check of the members of a SAML 2.0 connection. A document in
// idp_metadata_xml without entity_id gives the entity ID: validateSAML sets it.
// OathID reads the document at idp_metadata_url at the sign-in, thus that URL needs
// entity_id.
func (d *connectionDoc) validateSAML(e *fieldErrs, hasSecret, dev bool) {
	for _, m := range []struct {
		ptr string
		set bool
	}{
		{"/client_id", d.ClientID != ""}, {"/client_secret", hasSecret || d.ClientSecret != nil},
		{"/issuer", d.Issuer != ""}, {"/authorization_endpoint", d.AuthorizationEndpoint != ""},
		{"/token_endpoint", d.TokenEndpoint != ""}, {"/userinfo_endpoint", d.UserinfoEndpoint != ""},
		{"/scopes", len(d.Scopes) > 0},
	} {
		if m.set {
			e.add(m.ptr, "not_permitted", "a connection of the type saml does not have this member")
		}
	}
	sd := d.SAML
	if sd == nil {
		e.add("/saml", "required", "give idp_metadata_url or idp_metadata_xml")
		return
	}
	switch {
	case sd.IdPMetadataURL == "" && sd.IdPMetadataXML == "":
		e.add("/saml", "required", "give idp_metadata_url or idp_metadata_xml")
	case sd.IdPMetadataURL != "" && sd.IdPMetadataXML != "":
		e.add("/saml", "invalid", "give idp_metadata_url or idp_metadata_xml, not the two")
	case sd.IdPMetadataURL != "" && !httpsURL(sd.IdPMetadataURL, dev):
		e.add("/saml/idp_metadata_url", "invalid_url", "the URL must be an absolute https URL")
	case sd.IdPMetadataURL != "" && sd.EntityID == "":
		e.add("/saml/entity_id", "required", "give the entity ID of the identity provider")
	case len(sd.IdPMetadataXML) > maxSAMLMetadataXML:
		e.add("/saml/idp_metadata_xml", "too_long", "use 256 KiB or less, or give idp_metadata_url (a maximum of 1 MiB)")
	case sd.IdPMetadataXML != "":
		ed, err := connectors.ParseIdPMetadata([]byte(sd.IdPMetadataXML), sd.EntityID)
		if err != nil {
			e.add("/saml/idp_metadata_xml", "invalid", err.Error())
			return
		}
		if !httpsURL(connectors.SAMLSSOURL(ed), dev) {
			e.add("/saml/idp_metadata_xml", "invalid", "the single sign-on service of the identity provider must have an https URL")
			return
		}
		sd.EntityID = ed.EntityID
	}
	if len(sd.EntityID) > maxSAMLEntityID {
		e.add("/saml/entity_id", "too_long", "use 1024 characters or fewer")
	}
}

// validateDomains does a check of the members button and domains (record 0032,
// items 31 and 57). It converts each domain to lowercase and to the IDNA ASCII form.
// A connection must have a button or one or more domains.
func (d *connectionDoc) validateDomains(e *fieldErrs) {
	if len(d.Domains) > maxDomains {
		e.add("/domains", "max_items", "use 100 domains or fewer")
		return
	}
	seen := map[string]bool{}
	for i, v := range d.Domains {
		norm, err := identity.NormalizeDomain(v)
		switch {
		case err != nil:
			e.add("/domains/"+itoa(i), "invalid", "use a domain name, for example example.com, without @ and without a subdomain wildcard")
			continue
		case seen[norm]:
			e.add("/domains/"+itoa(i), "duplicate", "the domain occurs two times")
		}
		seen[norm] = true
		d.Domains[i] = norm
	}
	if d.Button != nil && !*d.Button && len(d.Domains) == 0 {
		e.add("/button", "invalid", "a connection without a button needs one or more domains")
	}
}

// checkDomains makes sure that no other connection of the tenant has a domain of the
// connection c: one domain belongs to one connection only (record 0032, item 31).
// It takes the lock of the domains of the tenant first, thus it must run in the
// transaction that writes c.
func checkDomains(ctx context.Context, q *store.Q, c *store.Connection) error {
	if len(c.Config.Domains) == 0 {
		return nil
	}
	if err := q.LockConnectionDomains(ctx, c.TenantID); err != nil {
		return err
	}
	other, domain, err := q.ConnectionDomainOwner(ctx, c.TenantID, c.ID, c.Config.Domains)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return httpx.E(httpx.ErrConflict, "the domain %s belongs to the connection %s", domain, other)
}

type connectionAppleOut struct {
	TeamID        string `json:"team_id"`
	KeyID         string `json:"key_id"`
	PrivateKeySet bool   `json:"private_key_set"`
}

type connectionOut struct {
	ID                    string              `json:"id"`
	Type                  string              `json:"type"`
	Preset                *string             `json:"preset"`
	Name                  string              `json:"name"`
	Enabled               bool                `json:"enabled"`
	TrustEmailVerified    bool                `json:"trust_email_verified"`
	ClientID              string              `json:"client_id,omitempty"`
	ClientSecretSet       bool                `json:"client_secret_set"`
	Issuer                string              `json:"issuer,omitempty"`
	AuthorizationEndpoint string              `json:"authorization_endpoint,omitempty"`
	TokenEndpoint         string              `json:"token_endpoint,omitempty"`
	UserinfoEndpoint      string              `json:"userinfo_endpoint,omitempty"`
	Scopes                []string            `json:"scopes"`
	Mapping               map[string]string   `json:"mapping"`
	Apple                 *connectionAppleOut `json:"apple,omitempty"`
	SAML                  *connectionSamlDoc  `json:"saml,omitempty"`
	Button                bool                `json:"button"`
	Domains               []string            `json:"domains"`
	CallbackURL           string              `json:"callback_url"`
	SAMLMetadataURL       string              `json:"saml_metadata_url,omitempty"`
	CreatedAt             time.Time           `json:"created_at"`
	UpdatedAt             time.Time           `json:"updated_at"`
}

// CallbackURL returns the redirect URI of a connection at its provider.
func callbackURL(t *store.Tenant, connectionID string) string {
	return strings.TrimRight(t.Issuer, "/") + "/v1/connections/" + connectionID + "/callback"
}

// connectionView returns the read form of a connection. It never contains the
// client secret or the private key.
func connectionView(t *store.Tenant, c *store.Connection) connectionOut {
	mapping := c.Config.Mapping
	if mapping == nil {
		mapping = map[string]string{}
	}
	o := connectionOut{
		ID: c.ID, Type: c.Type, Preset: c.Preset, Name: c.Name, Enabled: c.Enabled, TrustEmailVerified: c.TrustEmailVerified,
		ClientID: c.Config.ClientID, ClientSecretSet: len(c.ClientSecretEnc) > 0, Issuer: c.Config.Issuer,
		AuthorizationEndpoint: c.Config.AuthorizationEndpoint, TokenEndpoint: c.Config.TokenEndpoint,
		UserinfoEndpoint: c.Config.UserinfoEndpoint, Scopes: nz(c.Config.Scopes), Mapping: mapping,
		Button: c.Config.HasButton(), Domains: nz(c.Config.Domains),
		CallbackURL: callbackURL(t, c.ID), CreatedAt: utc(c.CreatedAt), UpdatedAt: utc(c.UpdatedAt),
	}
	if c.PresetName() == connectors.PresetApple {
		o.Apple = &connectionAppleOut{TeamID: c.Config.AppleTeamID, KeyID: c.Config.AppleKeyID, PrivateKeySet: len(c.PrivateKeyEnc) > 0}
	}
	if c.Type == connectors.TypeSAML {
		o.SAML = samlDocOf(c)
		o.SAMLMetadataURL = connectors.SAMLMetadataURL(t.Issuer, c.ID)
	}
	return o
}

// samlDocOf returns the member saml of a stored connection.
func samlDocOf(c *store.Connection) *connectionSamlDoc {
	return &connectionSamlDoc{IdPMetadataURL: c.Config.SAMLMetadataURL, IdPMetadataXML: c.Config.SAMLMetadataXML,
		EntityID: c.Config.SAMLEntityID}
}

// providerChange returns the pointer of a member whose change gives a different
// provider, or an empty string. These members identify the provider: the issuer,
// and the origins of the token endpoint and the userinfo endpoint. The subject of an
// account is unique only at one provider. Thus a connection with accounts keeps its
// provider. Else an account at the new provider can have the subject of an account
// at the previous provider. Then it signs in to the identity of that account.
func providerChange(cur *store.Connection, d connectionDoc) string {
	if cur.Config.Issuer != d.Issuer {
		return "/issuer"
	}
	// The NameID of a SAML account is unique only at one identity provider. A
	// change of the metadata (for example a new certificate) is permitted.
	if d.SAML != nil && cur.Config.SAMLEntityID != d.SAML.EntityID {
		return "/saml/entity_id"
	}
	for _, m := range []struct{ ptr, old, new string }{
		{"/token_endpoint", cur.Config.TokenEndpoint, d.TokenEndpoint},
		{"/userinfo_endpoint", cur.Config.UserinfoEndpoint, d.UserinfoEndpoint},
	} {
		if m.old != "" && originOf(m.old) != originOf(m.new) {
			return m.ptr
		}
	}
	return ""
}

// originOf returns the scheme and the host of a URL in lowercase, or an empty string.
func originOf(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

// docOf returns the write form of a stored connection, without the secrets: the
// target of a merge patch.
func docOf(c *store.Connection) connectionDoc {
	enabled, trust, button := c.Enabled, c.TrustEmailVerified, c.Config.HasButton()
	d := connectionDoc{
		Name: c.Name, Enabled: &enabled, TrustEmailVerified: &trust, ClientID: c.Config.ClientID, Issuer: c.Config.Issuer,
		AuthorizationEndpoint: c.Config.AuthorizationEndpoint, TokenEndpoint: c.Config.TokenEndpoint,
		UserinfoEndpoint: c.Config.UserinfoEndpoint, Scopes: c.Config.Scopes, Mapping: c.Config.Mapping,
		Button: &button, Domains: c.Config.Domains,
	}
	if c.PresetName() == connectors.PresetApple {
		d.Apple = &connectionAppleDoc{TeamID: c.Config.AppleTeamID, KeyID: c.Config.AppleKeyID}
	}
	if c.Type == connectors.TypeSAML {
		d.SAML = samlDocOf(c)
	}
	return d
}

// apply writes the members of the document into the connection. It encrypts a new
// client secret and a new private key with the master key.
func (a *API) applyConnection(c *store.Connection, d connectionDoc) {
	c.Name, c.Enabled, c.TrustEmailVerified = d.Name, *d.Enabled, *d.TrustEmailVerified
	cert := c.Config.SAMLCertificate
	c.Config = store.ConnectionConfig{
		ClientID: d.ClientID, Issuer: d.Issuer, AuthorizationEndpoint: d.AuthorizationEndpoint,
		TokenEndpoint: d.TokenEndpoint, UserinfoEndpoint: d.UserinfoEndpoint, Scopes: d.Scopes, Mapping: d.Mapping,
		SAMLCertificate: cert, Domains: d.Domains,
	}
	// The store keeps only the value false: nil is the default true.
	if d.Button != nil && !*d.Button {
		c.Config.Button = d.Button
	}
	if d.SAML != nil {
		c.Config.SAMLMetadataURL, c.Config.SAMLMetadataXML = d.SAML.IdPMetadataURL, d.SAML.IdPMetadataXML
		c.Config.SAMLEntityID = d.SAML.EntityID
	}
	mk := a.d.Keys.MasterKey()
	if d.ClientSecret != nil {
		c.ClientSecretEnc = mk.Seal([]byte(*d.ClientSecret), connectors.SecretAAD(c.TenantID, c.ID, connectors.SecretClient))
	}
	if d.Apple != nil {
		c.Config.AppleTeamID, c.Config.AppleKeyID = d.Apple.TeamID, d.Apple.KeyID
		if d.Apple.PrivateKey != nil {
			c.PrivateKeyEnc = mk.Seal([]byte(strings.TrimSpace(*d.Apple.PrivateKey)), connectors.SecretAAD(c.TenantID, c.ID, connectors.SecretPrivateKey))
		}
	}
}

func (a *API) listConnections(w http.ResponseWriter, r *http.Request) {
	p, err := page(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	t := tenantFrom(r.Context())
	cs, next, err := a.d.Store.Q().ListConnections(r.Context(), t.ID, p)
	if err != nil {
		fail(w, r, err)
		return
	}
	out := make([]connectionOut, 0, len(cs))
	for _, c := range cs {
		out = append(out, connectionView(t, c))
	}
	httpx.WriteJSON(w, http.StatusOK, listOf(out, next))
}

func (a *API) createConnection(w http.ResponseWriter, r *http.Request) {
	raw, err := readObject(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	var d connectionDoc
	if err := decodeInto(raw, &d); err != nil {
		fail(w, r, err)
		return
	}
	switch {
	case d.Type == "":
		fail(w, r, httpx.Invalid(httpx.FieldError{Pointer: "/type", Code: "required", Detail: "use oidc, oauth2 or saml"}))
		return
	case !connectionTypes[d.Type]:
		fail(w, r, httpx.Invalid(httpx.FieldError{Pointer: "/type", Code: "invalid_enum", Detail: "use oidc, oauth2 or saml"}))
		return
	}
	preset := ""
	if d.Preset != nil {
		preset = *d.Preset
		p, ok := connectors.LookupPreset(preset)
		if !ok {
			fail(w, r, httpx.Invalid(httpx.FieldError{Pointer: "/preset", Code: "invalid_enum",
				Detail: "use google, apple, microsoft, facebook, github or null"}))
			return
		}
		if p.Type != d.Type {
			fail(w, r, httpx.Invalid(httpx.FieldError{Pointer: "/type", Code: "invalid", Detail: "the preset " + preset + " has the type " + p.Type}))
			return
		}
		// The preset gives the values that the request does not give.
		if d.Issuer == "" {
			d.Issuer = p.Issuer
		}
		if d.AuthorizationEndpoint == "" {
			d.AuthorizationEndpoint = p.AuthorizationEndpoint
		}
		if d.TokenEndpoint == "" {
			d.TokenEndpoint = p.TokenEndpoint
		}
		if d.UserinfoEndpoint == "" {
			d.UserinfoEndpoint = p.UserinfoEndpoint
		}
		if d.Scopes == nil {
			d.Scopes = p.Scopes
		}
	} else if d.Scopes == nil && d.Type == "oidc" {
		d.Scopes = []string{"openid", "email", "profile"}
	}
	if d.Mapping == nil {
		d.Mapping = connectors.DefaultMapping()
	}
	hasKey := d.Apple != nil && d.Apple.PrivateKey != nil
	if err := d.validate(d.Type, preset, d.ClientSecret != nil && *d.ClientSecret != "", hasKey, a.d.Dev); err != nil {
		fail(w, r, err)
		return
	}
	ctx := r.Context()
	t := tenantFrom(ctx)
	c := &store.Connection{TenantID: t.ID, ID: id.New(id.Connection), Type: d.Type, Preset: d.Preset}
	if d.ClientSecret != nil && *d.ClientSecret == "" {
		d.ClientSecret = nil
	}
	a.applyConnection(c, d)
	if c.Type == connectors.TypeSAML {
		// OathID is the service provider: each connection gets its own key pair.
		key, cert, err := connectors.NewSAMLKey(connectors.SAMLMetadataURL(t.Issuer, c.ID))
		if err != nil {
			fail(w, r, err)
			return
		}
		c.Config.SAMLCertificate = cert
		c.PrivateKeyEnc = a.d.Keys.MasterKey().Seal(key, connectors.SecretAAD(c.TenantID, c.ID, connectors.SecretSAMLKey))
	}
	err = a.d.Store.Tx(ctx, func(q *store.Q) error {
		if err := checkDomains(ctx, q, c); err != nil {
			return err
		}
		if err := q.CreateConnection(ctx, c); err != nil {
			return err
		}
		return audit.Write(ctx, q, t.ID, audit.Entry{Action: "connection.created", TargetType: "connection", TargetID: c.ID,
			Details: map[string]any{"type": c.Type, "preset": c.Preset}})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	writeTagged(w, http.StatusCreated, c.Version, connectionView(t, c))
}

func (a *API) getConnection(w http.ResponseWriter, r *http.Request) {
	t := tenantFrom(r.Context())
	c, err := a.d.Store.Q().GetConnection(r.Context(), t.ID, chi.URLParam(r, "connection_id"))
	if err != nil {
		fail(w, r, err)
		return
	}
	writeTagged(w, http.StatusOK, c.Version, connectionView(t, c))
}

// stringOrNull returns the JSON string raw, an empty string for null, or a value
// that is not a valid member for a different JSON type.
func stringOrNull(raw json.RawMessage) string {
	var v *string
	if err := json.Unmarshal(raw, &v); err != nil {
		return "\x00"
	}
	if v == nil {
		return ""
	}
	return *v
}

// secretPatch tells how a merge patch changes a write-only member: keep it, set a
// new value or remove it.
type secretPatch struct {
	set    bool
	remove bool
	value  string
}

// readSecretPatch reads the write-only member name of the patch object raw.
func readSecretPatch(raw json.RawMessage, name string) (secretPatch, error) {
	var m map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &m) != nil {
		return secretPatch{}, nil
	}
	v, found := m[name]
	if !found {
		return secretPatch{}, nil
	}
	if string(v) == "null" {
		return secretPatch{remove: true}, nil
	}
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		return secretPatch{}, httpx.Invalid(httpx.FieldError{Pointer: "/" + name, Code: "invalid_type", Detail: "the value has an incorrect JSON type"})
	}
	if s == "" {
		return secretPatch{remove: true}, nil
	}
	return secretPatch{set: true, value: s}, nil
}

func (a *API) updateConnection(w http.ResponseWriter, r *http.Request) {
	match, err := ifMatch(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	patch, err := readObject(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(patch, &members); err != nil {
		fail(w, r, httpx.E(httpx.ErrInvalidRequest, "the body is not valid JSON"))
		return
	}
	secret, err := readSecretPatch(patch, "client_secret")
	if err != nil {
		fail(w, r, err)
		return
	}
	key, err := readSecretPatch(members["apple"], "private_key")
	if err != nil {
		fail(w, r, httpx.Invalid(httpx.FieldError{Pointer: "/apple/private_key", Code: "invalid_type"}))
		return
	}
	ctx := r.Context()
	t := tenantFrom(ctx)
	var c *store.Connection
	err = a.d.Store.Tx(ctx, func(q *store.Q) error {
		cur, err := q.GetConnection(ctx, t.ID, chi.URLParam(r, "connection_id"))
		if err != nil {
			return err
		}
		if err := checkMatch(match, cur.Version); err != nil {
			return err
		}
		// The type and the preset of a connection do not change.
		if v, found := members["type"]; found && stringOrNull(v) != cur.Type {
			return httpx.Invalid(httpx.FieldError{Pointer: "/type", Code: "not_permitted", Detail: "the type of a connection does not change"})
		}
		if v, found := members["preset"]; found && stringOrNull(v) != cur.PresetName() {
			return httpx.Invalid(httpx.FieldError{Pointer: "/preset", Code: "not_permitted", Detail: "the preset of a connection does not change"})
		}
		merged, err := mergePatch(docOf(cur), patch)
		if err != nil {
			return err
		}
		var d connectionDoc
		if err := decodeInto(merged, &d); err != nil {
			return err
		}
		d.Type, d.Preset, d.ClientSecret = cur.Type, cur.Preset, nil
		if d.Apple != nil {
			d.Apple.PrivateKey = nil
		}
		hasSecret := len(cur.ClientSecretEnc) > 0
		switch {
		case secret.set:
			d.ClientSecret, hasSecret = &secret.value, true
		case secret.remove:
			hasSecret = false
		}
		hasKey := len(cur.PrivateKeyEnc) > 0
		switch {
		case key.set:
			if d.Apple == nil {
				d.Apple = &connectionAppleDoc{}
			}
			d.Apple.PrivateKey, hasKey = &key.value, true
		case key.remove:
			hasKey = false
		}
		if err := d.validate(cur.Type, cur.PresetName(), hasSecret, hasKey, a.d.Dev); err != nil {
			return err
		}
		if ptr := providerChange(cur, d); ptr != "" {
			has, err := q.HasConnectionAccounts(ctx, t.ID, cur.ID)
			if err != nil {
				return err
			}
			if has {
				return httpx.Invalid(httpx.FieldError{Pointer: ptr, Code: "not_permitted",
					Detail: "a connection with accounts keeps its provider: make a new connection"})
			}
		}
		c = cur
		a.applyConnection(c, d)
		if secret.remove {
			c.ClientSecretEnc = nil
		}
		if key.remove {
			c.PrivateKeyEnc = nil
		}
		if err := checkDomains(ctx, q, c); err != nil {
			return err
		}
		if err := q.UpdateConnection(ctx, c, cur.Version); err != nil {
			return err
		}
		return audit.Write(ctx, q, t.ID, audit.Entry{Action: "connection.updated", TargetType: "connection", TargetID: c.ID,
			Details: map[string]any{"client_secret_changed": secret.set || secret.remove, "private_key_changed": key.set || key.remove}})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	writeTagged(w, http.StatusOK, c.Version, connectionView(t, c))
}

func (a *API) deleteConnection(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	cid := chi.URLParam(r, "connection_id")
	err := a.d.Store.Tx(ctx, func(q *store.Q) error {
		removed, err := q.DeleteConnection(ctx, tid, cid)
		if err != nil {
			return err
		}
		// Each removed credential has its audit event and its event, as a removal
		// through the identity.
		actor := audit.ActorFrom(ctx)
		for _, c := range removed {
			if err := audit.Write(ctx, q, tid, audit.Entry{Action: "credential.removed", TargetType: "credential", TargetID: c.ID,
				Details: map[string]any{"identity_id": c.IdentityID, "credential_type": c.Type}}); err != nil {
				return err
			}
			if err := events.Emit(ctx, q, tid, events.CredentialRemoved, c.IdentityID, map[string]any{
				"identity_id": c.IdentityID, "credential_id": c.ID, "credential_type": c.Type,
				"actor": map[string]any{"type": actor.Type, "id": strPtr(actor.ID)},
			}); err != nil {
				return err
			}
		}
		return audit.Write(ctx, q, tid, audit.Entry{Action: "connection.deleted", TargetType: "connection", TargetID: cid,
			Details: map[string]any{"credentials_removed": len(removed)}})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
