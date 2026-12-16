package store

import (
	"encoding/json"
	"slices"
	"time"
)

// Tenant is one tenant: an issuer with its own data, keys and configuration.
type Tenant struct {
	ID        string
	Slug      string
	Name      string
	Domain    *string
	Issuer    string
	UIURL     string
	Settings  TenantSettings
	Version   int
	CreatedAt time.Time
	UpdatedAt time.Time
}

// TenantSettings holds the settings of a tenant. Zero values mean the defaults.
type TenantSettings struct {
	AccessTokenTTLSeconds  int `json:"access_token_ttl_seconds,omitempty"`
	RefreshTokenTTLSeconds int `json:"refresh_token_ttl_seconds,omitempty"`
	SessionTTLSeconds      int `json:"session_ttl_seconds,omitempty"`
	FlowTTLSeconds         int `json:"flow_ttl_seconds,omitempty"`
	CodeTTLSeconds         int `json:"code_ttl_seconds,omitempty"`
	// ReauthenticationMaxAgeSeconds is the maximum age of the last authentication
	// of a session for a change of a credential or an identifier (record 0023).
	ReauthenticationMaxAgeSeconds int          `json:"reauthentication_max_age_seconds,omitempty"`
	EmailFrom                     string       `json:"email_from,omitempty"`
	DefaultLocale                 string       `json:"default_locale,omitempty"`
	Locales                       []string     `json:"locales,omitempty"`
	WebAuthn                      WebAuthnConf `json:"webauthn"`
	Hooks                         HookSettings `json:"hooks"`
	// Modules selects a module for each slot of the interface catalog: the slot name
	// to the module ID, for example "keys.driver" to "keys.local". A slot without a
	// value uses its built-in module.
	Modules map[string]string `json:"modules,omitempty"`
	// PasswordMinLength is the minimum length of a new password, in Unicode code
	// points after the NFKC normalization. 0: DefaultPasswordMinLength.
	PasswordMinLength int `json:"password_min_length,omitempty"`
	// ModuleConfig gives the configuration of the module of a slot: the slot name to
	// a JSON object. The configuration schema of the module validates it. It holds
	// no secret value.
	ModuleConfig map[string]json.RawMessage `json:"module_config,omitempty"`
	// SignInForm selects the sign-in form (issue #41): SignInFormCombined (the
	// default, also for an empty value) or SignInFormUniform.
	SignInForm string `json:"sign_in_form,omitempty"`
	// SMSCountries are the regions that can get an SMS, as ISO 3166-1 alpha-2 codes,
	// for example "GB". Empty: no region (record 0032, item 7a).
	SMSCountries []string `json:"sms_countries,omitempty"`
}

// The values of the tenant setting sign_in_form.
const (
	// SignInFormCombined is one form for sign-in and registration, with rate limits
	// against account enumeration.
	SignInFormCombined = "combined"
	// SignInFormUniform gives the same responses for a known and an unknown
	// identifier: the same status, body and time. The sign_in flow does not
	// register.
	SignInFormUniform = "uniform"
)

// UniformSignIn tells if the tenant uses the sign-in form SignInFormUniform.
func (s TenantSettings) UniformSignIn() bool { return s.SignInForm == SignInFormUniform }

// WebAuthnConf is the WebAuthn relying party of a tenant.
type WebAuthnConf struct {
	RPID    string   `json:"rp_id,omitempty"`
	RPName  string   `json:"rp_name,omitempty"`
	Origins []string `json:"origins,omitempty"`
}

// HookSettings holds the hooks of a tenant.
type HookSettings struct {
	BeforeRegistration *HookConfig `json:"before_registration,omitempty"`
	AfterRegistration  *HookConfig `json:"after_registration,omitempty"`
	BeforeToken        *HookConfig `json:"before_token,omitempty"`
	// MigrateCredential moves an account of an earlier store at its first sign-in
	// with a password (issue #43). Its request contains the password, thus its URL
	// uses https. In place of a URL, the module "directory" does the check of the
	// password with a bind to the directory module of the tenant (issue #38).
	MigrateCredential *HookConfig `json:"migrate_credential,omitempty"`
}

// HookConfig is the configuration of one hook.
type HookConfig struct {
	URL           string `json:"url"`
	TimeoutMS     int    `json:"timeout_ms,omitempty"`
	FailurePolicy string `json:"failure_policy,omitempty"`
	Secret        string `json:"secret,omitempty"`
	// Module is "directory" for a migrate_credential hook without a URL: OathID
	// does the check of the password with the directory module of the tenant. It
	// is empty for a hook with a URL.
	Module string `json:"module,omitempty"`
}

// Configured tells if the hook has a URL or a module.
func (h *HookConfig) Configured() bool { return h != nil && (h.URL != "" || h.Module != "") }

// The default lifetimes.
const (
	DefaultAccessTokenTTL  = 15 * time.Minute
	DefaultRefreshTokenTTL = 30 * 24 * time.Hour
	DefaultSessionTTL      = 30 * 24 * time.Hour
	DefaultFlowTTL         = 15 * time.Minute
	DefaultCodeTTL         = 10 * time.Minute
	// DefaultReauthenticationMaxAge is the default maximum age of the last
	// authentication of a session for a change of a credential.
	DefaultReauthenticationMaxAge = 15 * time.Minute
)

// DefaultPasswordMinLength is the default minimum length of a new password (NIST SP
// 800-63B-4 for a password as a single factor).
const DefaultPasswordMinLength = 15

func secondsOr(v int, d time.Duration) time.Duration {
	if v <= 0 {
		return d
	}
	return time.Duration(v) * time.Second
}

// AccessTokenTTL returns the lifetime of access tokens.
func (s TenantSettings) AccessTokenTTL() time.Duration {
	return secondsOr(s.AccessTokenTTLSeconds, DefaultAccessTokenTTL)
}

// RefreshTokenTTL returns the lifetime of refresh tokens from the sign-in.
func (s TenantSettings) RefreshTokenTTL() time.Duration {
	return secondsOr(s.RefreshTokenTTLSeconds, DefaultRefreshTokenTTL)
}

// SessionTTL returns the lifetime of sessions.
func (s TenantSettings) SessionTTL() time.Duration {
	return secondsOr(s.SessionTTLSeconds, DefaultSessionTTL)
}

// FlowTTL returns the lifetime of flows.
func (s TenantSettings) FlowTTL() time.Duration { return secondsOr(s.FlowTTLSeconds, DefaultFlowTTL) }

// CodeTTL returns the lifetime of email codes.
func (s TenantSettings) CodeTTL() time.Duration { return secondsOr(s.CodeTTLSeconds, DefaultCodeTTL) }

// ReauthenticationMaxAge returns the maximum age of the last authentication of a
// session for a change of a credential or an identifier.
func (s TenantSettings) ReauthenticationMaxAge() time.Duration {
	return secondsOr(s.ReauthenticationMaxAgeSeconds, DefaultReauthenticationMaxAge)
}

// MinPasswordLength returns the minimum length of a new password.
func (s TenantSettings) MinPasswordLength() int {
	if s.PasswordMinLength <= 0 {
		return DefaultPasswordMinLength
	}
	return s.PasswordMinLength
}

// Client is an OAuth client of a tenant.
type Client struct {
	TenantID                string
	ID                      string
	Name                    string
	FirstParty              bool
	RedirectURIs            []string
	PostLogoutRedirectURIs  []string
	AllowedOrigins          []string
	GrantTypes              []string
	Scopes                  []string
	TokenEndpointAuthMethod string
	SecretHash              *string
	JWKS                    json.RawMessage
	IDTokenAlg              string
	ThemeID                 *string
	// ConsentPolicyVersion is the version of the consent policy text of the client.
	// A consent applies only to this version.
	ConsentPolicyVersion string
	// IOSAppIDs are the app IDs of the iOS apps of the client: "<Team ID>.<bundle
	// ID>". Only a first-party client has native apps.
	IOSAppIDs []string
	// AndroidApps are the Android apps of the client.
	AndroidApps []AndroidApp
	Version     int
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// AndroidApp is an Android app of a client: the package name and the SHA-256
// fingerprints of the signing certificates, as in assetlinks.json ("AB:CD:...", 32
// bytes in uppercase hex).
type AndroidApp struct {
	PackageName            string   `json:"package_name"`
	SHA256CertFingerprints []string `json:"sha256_cert_fingerprints"`
}

// DefaultConsentPolicyVersion is the consent policy version of a client that does not
// set one.
const DefaultConsentPolicyVersion = "1"

// Public tells if the client is a public client.
func (c *Client) Public() bool { return c.TokenEndpointAuthMethod == "none" }

// HasGrant tells if the client may use the grant type.
func (c *Client) HasGrant(g string) bool {
	for _, v := range c.GrantTypes {
		if v == g {
			return true
		}
	}
	return false
}

// KeepScopes returns the scopes of scopes that the client can get at this time, in
// their sequence and without duplicates. The client can get a scope of its scopes.
// The scope offline_access is permitted only with the grant refresh_token. The
// token endpoint applies this rule to each stored grant, and a removal of client
// scopes applies it to the stored grants of the client.
func (c *Client) KeepScopes(scopes []string) []string {
	var out []string
	for _, s := range scopes {
		if s == "offline_access" && !c.HasGrant("refresh_token") {
			continue
		}
		if slices.Contains(c.Scopes, s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// IdentitySchema is a JSON Schema for the traits of identities.
type IdentitySchema struct {
	TenantID  string
	ID        string
	Name      string
	Schema    json.RawMessage
	CreatedAt time.Time
}

// FlowDefinition is the configuration of one flow type of a tenant.
type FlowDefinition struct {
	TenantID   string
	Type       string
	Definition FlowDefinitionDoc
	Version    int
	UpdatedAt  time.Time
}

// FlowDefinitionDoc is the stored document of a flow definition.
type FlowDefinitionDoc struct {
	Enabled             bool     `json:"enabled"`
	Methods             []string `json:"methods"`
	RegistrationEnabled bool     `json:"registration_enabled"`
	PasskeyEnrollment   string   `json:"passkey_enrollment,omitempty"`
	SchemaID            string   `json:"schema_id,omitempty"`
	// ProfileStep sets when the profile step occurs in the sign_in and registration
	// flows: ProfileStepMissingTraits or ProfileStepRegistration. A definition of an
	// earlier release has no value: it uses ProfileStepMissingTraits.
	ProfileStep string `json:"profile_step,omitempty"`
}

// The values of FlowDefinitionDoc.ProfileStep (record 0032, item 28).
const (
	// ProfileStepMissingTraits: the step occurs after each sign-in and each
	// registration, if the identity does not have a necessary trait of the schema.
	ProfileStepMissingTraits = "missing_traits"
	// ProfileStepRegistration: the step occurs after a registration only.
	ProfileStepRegistration = "registration"
)

// HasProfileStep tells if the flow type has the profile step: sign_in and
// registration.
func HasProfileStep(flowType string) bool { return flowType == "sign_in" || flowType == "registration" }

// DefaultFlowDefinition returns the default definition of a flow type.
func DefaultFlowDefinition(flowType string) FlowDefinitionDoc {
	d := FlowDefinitionDoc{Enabled: true, Methods: []string{"passkey", "email_code"}, SchemaID: DefaultSchemaID}
	switch flowType {
	case "sign_in":
		d.RegistrationEnabled = true
		d.PasskeyEnrollment = "offer"
		d.ProfileStep = ProfileStepMissingTraits
	case "registration":
		d.RegistrationEnabled = true
		d.PasskeyEnrollment = "offer"
		d.ProfileStep = ProfileStepMissingTraits
	case "verification":
		d.Methods = []string{"email_code"}
	case "settings":
		d.Methods = []string{"passkey", "security_key", "totp", "recovery_code"}
	case "recovery":
		d.Methods = []string{"email_code", "recovery_code"}
	}
	return d
}

// Theme is a theme document of a tenant or of a client.
type Theme struct {
	TenantID  string
	ID        string
	Name      string
	ClientID  *string
	Document  json.RawMessage
	Version   int
	CreatedAt time.Time
	UpdatedAt time.Time
}

// RiskPolicy is the risk policy of a tenant.
type RiskPolicy struct {
	TenantID  string
	Policy    RiskPolicyDoc
	Version   int
	UpdatedAt time.Time
}

// VelocityRule is one velocity rule of the risk policy.
type VelocityRule struct {
	WindowSeconds  int `json:"window_seconds"`
	DelayThreshold int `json:"delay_threshold"`
	BlockThreshold int `json:"block_threshold"`
}

// CodeGuessingRule limits the guesses of codes. After MaxFailures incorrect email
// codes from one IP address in LockSeconds, the risk engine blocks that IP address
// for LockSeconds. It never locks an identifier (record 0023).
type CodeGuessingRule struct {
	MaxFailures int `json:"max_failures"`
	LockSeconds int `json:"lock_seconds"`
	// FreeCodes is the number of codes for one identifier in 24 hours without a
	// wait. Nil: DefaultFreeCodes.
	FreeCodes *int `json:"free_codes,omitempty"`
	// MaxCodeWaitSeconds is the maximum wait before a new code for one identifier.
	// 0: no wait. Nil: DefaultMaxCodeWaitSeconds.
	MaxCodeWaitSeconds *int `json:"max_code_wait_seconds,omitempty"`
}

// The defaults of the code sends of the code_guessing rule.
const (
	DefaultFreeCodes          = 3
	DefaultMaxCodeWaitSeconds = 7200
)

// Free returns the number of codes for one identifier in 24 hours without a wait.
func (r CodeGuessingRule) Free() int {
	if r.FreeCodes == nil {
		return DefaultFreeCodes
	}
	return *r.FreeCodes
}

// MaxCodeWait returns the maximum wait before a new code for one identifier.
func (r CodeGuessingRule) MaxCodeWait() time.Duration {
	if r.MaxCodeWaitSeconds == nil {
		return DefaultMaxCodeWaitSeconds * time.Second
	}
	return time.Duration(*r.MaxCodeWaitSeconds) * time.Second
}

// WithDefaults returns the rule with the default values for the fields that are not
// set. A stored policy of an earlier release does not have them.
func (r CodeGuessingRule) WithDefaults() CodeGuessingRule {
	free, wait := r.Free(), int(r.MaxCodeWait()/time.Second)
	r.FreeCodes, r.MaxCodeWaitSeconds = &free, &wait
	return r
}

// RiskPolicyDoc is the stored document of a risk policy.
type RiskPolicyDoc struct {
	IPVelocity         VelocityRule     `json:"ip_velocity"`
	IdentifierVelocity VelocityRule     `json:"identifier_velocity"`
	IPIdentifiers      VelocityRule     `json:"ip_identifiers"`
	CodeGuessing       CodeGuessingRule `json:"code_guessing"`
	DelayMS            int              `json:"delay_ms"`
}

// DefaultRiskPolicy returns the default risk policy.
func DefaultRiskPolicy() RiskPolicyDoc {
	return RiskPolicyDoc{
		IPVelocity:         VelocityRule{WindowSeconds: 300, DelayThreshold: 30, BlockThreshold: 60},
		IdentifierVelocity: VelocityRule{WindowSeconds: 900, DelayThreshold: 6, BlockThreshold: 12},
		IPIdentifiers:      VelocityRule{WindowSeconds: 600, DelayThreshold: 5, BlockThreshold: 10},
		CodeGuessing:       CodeGuessingRule{MaxFailures: 10, LockSeconds: 900},
		DelayMS:            1500,
	}
}

// DefaultSchemaID is the ID of the default identity schema of each tenant.
const DefaultSchemaID = "sch_default"

// DefaultSchema is the default identity schema: an email address and a name.
const DefaultSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "properties": {
    "email": {"type": "string", "format": "email", "maxLength": 320, "x-oathid": {"identifier": "email", "verifiable": true}},
    "name": {"type": "string", "maxLength": 200}
  },
  "required": ["email"],
  "additionalProperties": false
}`

// Identity is a person of a tenant.
type Identity struct {
	TenantID    string
	ID          string
	SchemaID    string
	State       string
	Traits      json.RawMessage
	LockedUntil *time.Time
	LockCause   *string
	Version     int
	CreatedAt   time.Time
	UpdatedAt   time.Time
	Identifiers []Identifier
}

// Locked tells if the risk engine locked the identity at the time.
func (i *Identity) Locked(now time.Time) bool {
	return i.LockedUntil != nil && i.LockedUntil.After(now)
}

// Identifier is a normalized email address or phone number of an identity.
type Identifier struct {
	TenantID   string
	Type       string
	Value      string
	IdentityID string
	Verified   bool
	VerifiedAt *time.Time
	CreatedAt  time.Time
	// Source is the origin of the identifier: one of the IdentifierSource values.
	// An empty Source is unknown: a row from before migration 0009. AddIdentifier
	// writes it. Each read of an identifier from the store (FindIdentifier,
	// FindSignInIdentifier, ListIdentifiers, thus GetIdentity) reads it. Use Owned,
	// FindSignInIdentifier and ListIdentityAddresses for a decision that depends on
	// the source.
	Source string
}

// The origins of an identifier (migration 0009). An unverified identifier from a
// hook, a connection or a person gives no sign-in (record 0032, items 12 and 28).
// A person gives an unverified identifier only in the profile step. The proof of an
// unverified identifier gives it the source person (SetIdentifierVerified).
const (
	// IdentifierSourcePerson: the person gave the identifier in a flow.
	IdentifierSourcePerson = "person"
	// IdentifierSourceHook: a hook added the identifier to the traits.
	IdentifierSourceHook = "hook"
	// IdentifierSourceConnection: an upstream provider gave the identifier.
	IdentifierSourceConnection = "connection"
	// IdentifierSourceAdmin: an operator set the identifier with the Admin API.
	IdentifierSourceAdmin = "admin"
	// IdentifierSourceImport: an import gave the identifier.
	IdentifierSourceImport = "import"
)

// The types of credentials.
const (
	CredentialPasskey       = "passkey"
	CredentialSecurityKey   = "security_key"
	CredentialTOTP          = "totp"
	CredentialRecoveryCodes = "recovery_codes"
	// CredentialPassword is a password. Its data is PasswordData.
	CredentialPassword = "password"
	// CredentialConnection is the link to an account at an upstream provider. Its
	// data is ConnectionData. The table connection_accounts holds the subject of
	// the provider.
	CredentialConnection = "connection"
)

// ConnectionData is the data of a credential of the type connection.
type ConnectionData struct {
	ConnectionID string `json:"connection_id"`
}

// PasswordData is the data of a password credential: the hash in the PHC string
// format. No response contains it.
type PasswordData struct {
	Hash string `json:"hash"`
}

// Credential is a passkey, a security key, an authenticator app (TOTP), the set of
// recovery codes or the password of an identity.
type Credential struct {
	TenantID   string
	ID         string
	IdentityID string
	Type       string
	Name       *string
	WebAuthnID []byte
	Data       json.RawMessage
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

// Connection is an upstream provider of a tenant: social sign-in, OpenID Connect,
// OAuth 2.0 (issue #35) or SAML 2.0 (issue #37).
type Connection struct {
	TenantID string
	ID       string
	// Type is oidc, oauth2 or saml.
	Type string
	// Preset is google, apple, microsoft, facebook, github, or nil for a generic
	// connection.
	Preset             *string
	Name               string
	Enabled            bool
	TrustEmailVerified bool
	// Config holds the members that are not secret.
	Config ConnectionConfig
	// ClientSecretEnc is the client secret, encrypted with the master key, or nil.
	ClientSecretEnc []byte
	// PrivateKeyEnc is the private key of the preset apple, or the private key of
	// OathID as the SAML service provider of a connection of the type saml,
	// encrypted with the master key, or nil.
	PrivateKeyEnc []byte
	Version       int
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// PresetName returns the preset of the connection, or an empty string.
func (c *Connection) PresetName() string {
	if c.Preset == nil {
		return ""
	}
	return *c.Preset
}

// ConnectionConfig holds the members of a connection that are not secret.
type ConnectionConfig struct {
	ClientID              string            `json:"client_id,omitempty"`
	Issuer                string            `json:"issuer,omitempty"`
	AuthorizationEndpoint string            `json:"authorization_endpoint,omitempty"`
	TokenEndpoint         string            `json:"token_endpoint,omitempty"`
	UserinfoEndpoint      string            `json:"userinfo_endpoint,omitempty"`
	Scopes                []string          `json:"scopes,omitempty"`
	Mapping               map[string]string `json:"mapping,omitempty"`
	// AppleTeamID and AppleKeyID are the values of the client secret JWT of the
	// preset apple.
	AppleTeamID string `json:"apple_team_id,omitempty"`
	AppleKeyID  string `json:"apple_key_id,omitempty"`
	// The members of a connection of the type saml: the metadata of the identity
	// provider (a URL or the document) and its entity ID.
	SAMLMetadataURL string `json:"saml_idp_metadata_url,omitempty"`
	SAMLMetadataXML string `json:"saml_idp_metadata_xml,omitempty"`
	SAMLEntityID    string `json:"saml_entity_id,omitempty"`
	// SAMLCertificate is the certificate of OathID as the service provider (DER)
	// for the key in PrivateKeyEnc. The metadata of the connection gives it.
	SAMLCertificate []byte `json:"saml_certificate,omitempty"`
	// Button tells if the identifier step has a redirect node for the connection
	// (record 0032, item 31). Nil is the default: true.
	Button *bool `json:"button,omitempty"`
	// Domains are the email domains of the connection, in lowercase and in the IDNA
	// ASCII form (record 0032, items 31 and 32). One domain belongs to one connection
	// of the tenant only.
	Domains []string `json:"domains,omitempty"`
}

// HasButton tells if the identifier step has a redirect node for the connection.
func (c ConnectionConfig) HasButton() bool { return c.Button == nil || *c.Button }

// Session is a session of an identity.
type Session struct {
	TenantID   string
	ID         string
	IdentityID string
	TokenHash  []byte
	AMR        []string
	ACR        string
	// Methods are the OathID methods of the authentications of the session.
	Methods         []string
	AuthenticatedAt time.Time
	ExpiresAt       time.Time
	RevokedAt       *time.Time
	RevokeCause     *string
	IPAddress       *string
	UserAgent       *string
	CreatedAt       time.Time
}

// Active tells if the session is not revoked and not expired at the time.
func (s *Session) Active(now time.Time) bool {
	return s.RevokedAt == nil && s.ExpiresAt.After(now)
}

// Flow is the stored state of a flow.
type Flow struct {
	TenantID      string
	ID            string
	Type          string
	Mode          string
	State         string
	ClientID      string
	Step          *string
	ReturnTo      *string
	CSRFToken     *string
	BrowserHash   []byte
	FlowTokenHash []byte
	Data          json.RawMessage
	Result        json.RawMessage
	Version       int
	ExpiresAt     time.Time
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// AuthRequest is an OAuth authorization request.
type AuthRequest struct {
	TenantID            string
	ID                  string
	ClientID            string
	RedirectURI         string
	Scopes              []string
	State               string
	Nonce               string
	ResponseType        string
	ResponseMode        string
	CodeChallenge       string
	CodeChallengeMethod string
	Subject             *string
	SessionID           *string
	AuthTime            *time.Time
	AMR                 []string
	ACR                 string
	Done                bool
	CodeHash            []byte
	CreatedAt           time.Time
	ExpiresAt           time.Time
}

// RefreshToken is a stored refresh token. The store keeps only its hash.
type RefreshToken struct {
	TenantID   string
	ID         string
	TokenHash  []byte
	SessionID  *string
	IdentityID string
	ClientID   string
	Scopes     []string
	Audience   []string
	AuthTime   time.Time
	AMR        []string
	ACR        string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	UsedAt     *time.Time
	RevokedAt  *time.Time
}

// SigningKey is a signing key of a tenant. The private key is encrypted with the
// master key.
type SigningKey struct {
	TenantID      string
	KID           string
	Alg           string
	State         string
	PrivateKeyEnc []byte
	PublicJWK     json.RawMessage
	CreatedAt     time.Time
	ActivatedAt   *time.Time
	RetiredAt     *time.Time
}

// The states of signing keys.
const (
	KeyNext     = "next"
	KeyCurrent  = "current"
	KeyPrevious = "previous"
	KeyRetired  = "retired"
)

// Webhook is a webhook endpoint of a tenant.
type Webhook struct {
	TenantID    string
	ID          string
	URL         string
	EventTypes  []string
	Enabled     bool
	Description string
	SecretEnc   []byte
	Version     int
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// OutboxEntry is an event, an email, an SMS or a hook call that a worker will
// deliver.
type OutboxEntry struct {
	TenantID      string
	ID            string
	Kind          string
	WebhookID     *string
	Payload       json.RawMessage
	Attempts      int
	NextAttemptAt time.Time
	DeliveredAt   *time.Time
	FailedAt      *time.Time
	LastError     *string
	CreatedAt     time.Time
}

// The kinds of outbox entries.
const (
	OutboxWebhook = "webhook"
	OutboxEmail   = "email"
	OutboxHook    = "hook"
	// OutboxDecoy is an entry in place of an email that OathID must not send. It
	// has the state delivered from the insert, thus no worker sends it. It holds no
	// personal data.
	OutboxDecoy = "decoy"
	// OutboxSMS is a text message. After the delivery and after the last failed
	// attempt, the worker removes the personal data from its payload
	// (OutboxSMSPersonal).
	OutboxSMS = "sms"
)

// OutboxSMSPersonal are the members of the payload of an SMS entry with personal
// data: the phone number, the text, the code and the identity. The worker removes
// them when the entry gets no more attempts. Thus only a pending SMS entry holds
// personal data, and the erasure removes the pending entries only.
var OutboxSMSPersonal = []string{"to", "text", "code", "identity_id"}

// AuditEvent is one audit event. It holds no traits.
type AuditEvent struct {
	TenantID   string
	ID         string
	Time       time.Time
	Action     string
	ActorType  string
	ActorID    *string
	TargetType string
	TargetID   *string
	CauseCodes []string
	Details    json.RawMessage
	IPAddress  *string
	TraceID    *string
}

// APIKey is an admin API key. The store keeps only its hash.
type APIKey struct {
	ID        string
	Name      string
	Role      string
	TenantIDs []string
	// AllTenants gives the key access to all tenants (the value ["*"] of the Admin
	// API). Then TenantIDs is empty. An owner key has all tenants because of its
	// role, and AllTenants stays false.
	AllTenants bool
	KeyHash    []byte
	CreatedAt  time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
}

// IdempotentResponse is a stored response for an Idempotency-Key.
type IdempotentResponse struct {
	Scope       string
	Key         string
	RequestHash []byte
	Status      int
	Headers     json.RawMessage
	Body        []byte
	CreatedAt   time.Time
}

// Page is the cursor and limit of a list.
type Page struct {
	Limit  int
	Cursor string
}

// Norm returns the page with the default and the maximum limit.
func (p Page) Norm() Page {
	if p.Limit <= 0 {
		p.Limit = 50
	}
	if p.Limit > 200 {
		p.Limit = 200
	}
	return p
}
