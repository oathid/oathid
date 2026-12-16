package admin

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/connectors"
	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/i18n"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/modconfig"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
	"github.com/oathid/oathid/module"
)

// settingsDoc is the write form of the tenant settings. A nil value means the
// default.
type settingsDoc struct {
	AccessTokenTTLSeconds  *int `json:"access_token_ttl_seconds,omitempty"`
	RefreshTokenTTLSeconds *int `json:"refresh_token_ttl_seconds,omitempty"`
	SessionTTLSeconds      *int `json:"session_ttl_seconds,omitempty"`
	FlowTTLSeconds         *int `json:"flow_ttl_seconds,omitempty"`
	CodeTTLSeconds         *int `json:"code_ttl_seconds,omitempty"`
	// ReauthenticationMaxAgeSeconds is the maximum age of the last authentication
	// of a session for a change of a credential (record 0023).
	ReauthenticationMaxAgeSeconds *int               `json:"reauthentication_max_age_seconds,omitempty"`
	EmailFrom                     string             `json:"email_from,omitempty"`
	DefaultLocale                 string             `json:"default_locale,omitempty"`
	Locales                       []string           `json:"locales,omitempty"`
	WebAuthn                      store.WebAuthnConf `json:"webauthn"`
	Hooks                         store.HookSettings `json:"hooks"`
	// Modules selects a module for each slot of the interface catalog.
	Modules map[string]string `json:"modules,omitempty"`
	// PasswordMinLength is the minimum length of a new password, in Unicode code
	// points after the NFKC normalization.
	PasswordMinLength *int `json:"password_min_length,omitempty"`
	// ModuleConfig gives the configuration of the module of a slot.
	ModuleConfig map[string]json.RawMessage `json:"module_config,omitempty"`
	// SignInForm is combined (the default) or uniform (issue #41).
	SignInForm string `json:"sign_in_form,omitempty"`
	// SMSCountries are the regions that can get an SMS (ISO 3166-1 alpha-2).
	SMSCountries []string `json:"sms_countries,omitempty"`
	// stored holds the stored modules of the tenant for an update. The validation
	// does not examine a module that does not change: thus a tenant whose module is
	// not in the binary stays editable.
	stored map[string]string
	// storedConfig holds the stored module configuration of the tenant for an
	// update. The validation does not examine a configuration if the
	// configuration and the module of its slot do not change.
	storedConfig map[string]json.RawMessage
	// update tells that the document is an update of a tenant.
	update bool
	// dev is the dev role.
	dev bool
}

// The range of the setting password_min_length.
const (
	minPasswordMinLength = 8
	maxPasswordMinLength = 64
)

// maxLocales is the maximum number of locales of a tenant.
const maxLocales = 100

func intPtr(v int) *int {
	if v == 0 {
		return nil
	}
	return &v
}

func intOr0(v *int) int {
	if v == nil {
		return 0
	}
	return *v
}

func settingsDocOf(s store.TenantSettings) settingsDoc {
	return settingsDoc{
		AccessTokenTTLSeconds:         intPtr(s.AccessTokenTTLSeconds),
		RefreshTokenTTLSeconds:        intPtr(s.RefreshTokenTTLSeconds),
		SessionTTLSeconds:             intPtr(s.SessionTTLSeconds),
		FlowTTLSeconds:                intPtr(s.FlowTTLSeconds),
		CodeTTLSeconds:                intPtr(s.CodeTTLSeconds),
		ReauthenticationMaxAgeSeconds: intPtr(s.ReauthenticationMaxAgeSeconds),
		EmailFrom:                     s.EmailFrom,
		DefaultLocale:                 s.DefaultLocale,
		Locales:                       s.Locales,
		WebAuthn:                      s.WebAuthn,
		Hooks:                         s.Hooks,
		Modules:                       s.Modules,
		PasswordMinLength:             intPtr(s.PasswordMinLength),
		ModuleConfig:                  s.ModuleConfig,
		SignInForm:                    s.SignInForm,
		SMSCountries:                  s.SMSCountries,
	}
}

func (d settingsDoc) store() store.TenantSettings {
	return store.TenantSettings{
		AccessTokenTTLSeconds:         intOr0(d.AccessTokenTTLSeconds),
		RefreshTokenTTLSeconds:        intOr0(d.RefreshTokenTTLSeconds),
		SessionTTLSeconds:             intOr0(d.SessionTTLSeconds),
		FlowTTLSeconds:                intOr0(d.FlowTTLSeconds),
		CodeTTLSeconds:                intOr0(d.CodeTTLSeconds),
		ReauthenticationMaxAgeSeconds: intOr0(d.ReauthenticationMaxAgeSeconds),
		EmailFrom:                     d.EmailFrom,
		DefaultLocale:                 d.DefaultLocale,
		Locales:                       d.Locales,
		WebAuthn:                      d.WebAuthn,
		Hooks:                         d.Hooks,
		Modules:                       d.Modules,
		PasswordMinLength:             intOr0(d.PasswordMinLength),
		ModuleConfig:                  d.ModuleConfig,
		SignInForm:                    d.SignInForm,
		SMSCountries:                  d.SMSCountries,
	}
}

// validate does a check of the settings. It makes a secret for each hook without a
// secret.
func (d *settingsDoc) validate(e *fieldErrs) {
	for _, f := range []struct {
		name string
		v    *int
		min  int
	}{
		{"access_token_ttl_seconds", d.AccessTokenTTLSeconds, 60},
		{"refresh_token_ttl_seconds", d.RefreshTokenTTLSeconds, 300},
		{"session_ttl_seconds", d.SessionTTLSeconds, 300},
		{"flow_ttl_seconds", d.FlowTTLSeconds, 60},
		{"code_ttl_seconds", d.CodeTTLSeconds, 60},
	} {
		if f.v != nil && *f.v < f.min {
			e.add("/settings/"+f.name, "out_of_range", "the minimum is "+itoa(f.min))
		}
	}
	if v := d.ReauthenticationMaxAgeSeconds; v != nil && (*v < 60 || *v > 86400) {
		e.add("/settings/reauthentication_max_age_seconds", "out_of_range", "the value must be from 60 to 86400")
	}
	if v := d.PasswordMinLength; v != nil && (*v < minPasswordMinLength || *v > maxPasswordMinLength) {
		e.add("/settings/password_min_length", "out_of_range", "the value must be from "+itoa(minPasswordMinLength)+" to "+itoa(maxPasswordMinLength))
	}
	if len(d.EmailFrom) > 320 {
		e.add("/settings/email_from", "too_long", "")
	}
	if f := d.SignInForm; f != "" && f != store.SignInFormCombined && f != store.SignInFormUniform {
		e.add("/settings/sign_in_form", "invalid_enum", "the value must be combined or uniform")
	}
	d.validateLocales(e)
	d.validateSMSCountries(e)
	d.validateModuleConfig(e, d.validateModules(e))
	for i, o := range d.WebAuthn.Origins {
		if !isOrigin(o) {
			e.add("/settings/webauthn/origins/"+itoa(i), "invalid_origin", "an origin has a scheme, a host and an optional port")
		}
	}
	for _, h := range []struct {
		name string
		c    *store.HookConfig
	}{
		{"before_registration", d.Hooks.BeforeRegistration},
		{"after_registration", d.Hooks.AfterRegistration},
		{"before_token", d.Hooks.BeforeToken},
		{"migrate_credential", d.Hooks.MigrateCredential},
	} {
		if h.c == nil {
			continue
		}
		p := "/settings/hooks/" + h.name
		if h.c.Module != "" && h.name == "migrate_credential" && h.c.URL == "" {
			d.validateModuleHook(e, p, h.c)
			continue
		}
		switch {
		case h.c.Module != "" && h.name != "migrate_credential":
			e.add(p+"/module", "not_permitted", "only the hook migrate_credential accepts module")
		case h.c.Module != "":
			e.add(p+"/module", "invalid", "give url or module, not the two")
		}
		switch {
		case h.c.URL == "":
			e.add(p+"/url", "required", "")
		case !absURL(h.c.URL, true):
			e.add(p+"/url", "invalid_url", "the URL must be an absolute http or https URL")
		case h.name == "migrate_credential" && !d.dev && !strings.HasPrefix(h.c.URL, "https://"):
			// The request of the hook contains a password. Only the dev role accepts an
			// http URL, for local tests.
			e.add(p+"/url", "invalid_url", "the URL must be an https URL, because the request contains a password")
		}
		if h.c.TimeoutMS != 0 && (h.c.TimeoutMS < 100 || h.c.TimeoutMS > 10000) {
			e.add(p+"/timeout_ms", "out_of_range", "the value must be from 100 to 10000")
		}
		if h.c.FailurePolicy != "" && h.c.FailurePolicy != "fail_closed" && h.c.FailurePolicy != "fail_open" {
			e.add(p+"/failure_policy", "invalid_enum", "the value must be fail_closed or fail_open")
		}
		// The secret is write-only, thus the client gives it: a secret that OathID
		// makes is never visible, and the extension cannot do a check of signatures.
		if h.c.Secret == "" {
			e.add(p+"/secret", "required", "give a Standard Webhooks secret: whsec_ and Base64")
		} else if !validWebhookSecret(h.c.Secret) {
			e.add(p+"/secret", "invalid", "the secret must be whsec_ and at least 16 bytes in standard Base64")
		}
	}
}

// validateModuleHook does a check of a migrate_credential hook with a module in place
// of a URL (record 0032, item 71). The module directory needs a module in the slot
// directory. The hook makes no request, thus it has no secret: validateModuleHook
// removes a secret that the stored hook or the request gives.
func (d *settingsDoc) validateModuleHook(e *fieldErrs, p string, c *store.HookConfig) {
	switch {
	case c.Module != hooks.ModuleDirectory:
		e.add(p+"/module", "invalid_enum", "the value must be "+hooks.ModuleDirectory)
	case module.Selected(d.Modules, module.SlotDirectory) == "":
		e.add(p+"/module", "invalid", "select a module for the slot "+module.SlotDirectory+" in settings.modules")
	}
	if c.TimeoutMS != 0 && (c.TimeoutMS < 100 || c.TimeoutMS > 10000) {
		e.add(p+"/timeout_ms", "out_of_range", "the value must be from 100 to 10000")
	}
	if c.FailurePolicy != "" && c.FailurePolicy != "fail_closed" && c.FailurePolicy != "fail_open" {
		e.add(p+"/failure_policy", "invalid_enum", "the value must be fail_closed or fail_open")
	}
	c.Secret = ""
}

// validateModules does a check of the module of each slot: the slot is in the
// catalog, the binary has the module, and the module implements the interface of
// the slot. The dev role is necessary for a module that operates only in the dev
// role. It returns the slots with an error.
func (d *settingsDoc) validateModules(e *fieldErrs) map[string]bool {
	bad := map[string]bool{}
	for _, slot := range slices.Sorted(maps.Keys(d.Modules)) {
		id := d.Modules[slot]
		if prev, ok := d.stored[slot]; ok && prev == id {
			continue
		}
		p := "/settings/modules/" + pointerToken(slot)
		err := module.Check(slot, id)
		switch {
		case err == nil && connectors.DevOnly(id) && !d.dev:
			e.add(p, "not_permitted", "the module "+id+" operates only in the dev role")
		case err == nil:
			continue
		case errors.Is(err, module.ErrUnknownSlot):
			e.add(p, "invalid", "the slot does not exist: the slots are "+strings.Join(module.Slots(), ", "))
		case errors.Is(err, module.ErrUnknownModule):
			e.add(p, "not_found", "this binary has no module with this ID")
		default:
			e.add(p, "invalid", "the module does not implement "+strings.Join(module.SlotInterfaces(slot), " or "))
		}
		bad[slot] = true
	}
	return bad
}

// validateModuleConfig does a check of the configuration of each slot with the
// configuration schema of the module of the slot. It examines a slot only if its
// configuration or its module changes. badSlots are the slots with an incorrect
// module: their configuration gets no check.
func (d *settingsDoc) validateModuleConfig(e *fieldErrs, badSlots map[string]bool) {
	// A null value removes the configuration of the slot.
	for slot, raw := range d.ModuleConfig {
		if t := bytes.TrimSpace(raw); len(t) == 0 || bytes.Equal(t, []byte("null")) {
			delete(d.ModuleConfig, slot)
		}
	}
	if len(d.ModuleConfig) == 0 {
		d.ModuleConfig = nil
	}
	slots := map[string]bool{}
	for _, m := range []map[string]string{d.Modules, d.stored} {
		for slot := range m {
			slots[slot] = true
		}
	}
	for _, m := range []map[string]json.RawMessage{d.ModuleConfig, d.storedConfig} {
		for slot := range m {
			slots[slot] = true
		}
	}
	for _, slot := range slices.Sorted(maps.Keys(slots)) {
		p := "/settings/module_config/" + pointerToken(slot)
		cfg, has := d.ModuleConfig[slot]
		if has && len(module.SlotInterfaces(slot)) == 0 {
			e.add(p, "invalid", "the slot does not exist: the slots are "+strings.Join(module.Slots(), ", "))
			continue
		}
		id := module.Selected(d.Modules, slot)
		if badSlots[slot] || (d.update && id == module.Selected(d.stored, slot) && sameJSON(cfg, d.storedConfig[slot])) {
			continue
		}
		if id == "" {
			if has {
				e.add(p, "invalid", "the slot has no module: select a module in settings.modules")
			}
			continue
		}
		errs, err := modconfig.Validate(id, cfg)
		switch {
		case errors.Is(err, module.ErrUnknownModule):
			if has {
				e.add(p, "not_found", "this binary has no module "+id+": the configuration cannot get a check")
			}
		case err != nil:
			e.add(p, "invalid", "the configuration schema of the module "+id+" is not valid")
		}
		for _, fe := range errs {
			e.add(p+fe.Pointer, "invalid", fe.Detail)
		}
		// A URL of an endpoint uses https: only the dev role accepts http (record
		// 0032, items 70 and 72).
		if err == nil && !d.dev {
			for _, r := range modconfig.HostRefs(map[string]string{slot: id}, map[string]json.RawMessage{slot: cfg}) {
				// A member with an error of the schema gets no second error.
				if r.Scheme == "http" && !slices.ContainsFunc(errs, func(fe modconfig.FieldError) bool { return fe.Pointer == "/"+pointerToken(r.Member) }) {
					e.add(p+"/"+pointerToken(r.Member), "invalid", "the URL must use https: only the dev role accepts http")
				}
			}
		}
	}
}

// sameJSON tells if a and b are the same JSON value. A missing value is the same as
// an empty object.
func sameJSON(a, b json.RawMessage) bool {
	var va, vb any = map[string]any{}, map[string]any{}
	if len(a) > 0 && unmarshalNumber(a, &va) != nil {
		return false
	}
	if len(b) > 0 && unmarshalNumber(b, &vb) != nil {
		return false
	}
	return reflect.DeepEqual(va, vb)
}

// pointerToken escapes a member name for a JSON Pointer (RFC 6901).
func pointerToken(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

// validateLocales does a check of the locale settings. It sets each valid tag to its
// canonical form and removes the duplicate locales.
func (d *settingsDoc) validateLocales(e *fieldErrs) {
	const detail = "use a BCP 47 tag with a language, for example fr-CA"
	defaultOK := false
	if d.DefaultLocale != "" {
		if len(d.DefaultLocale) > i18n.MaxTagLength {
			e.add("/settings/default_locale", "too_long", "the maximum is "+itoa(i18n.MaxTagLength)+" characters")
		} else if c, ok := i18n.Canonical(d.DefaultLocale); !ok {
			e.add("/settings/default_locale", "invalid", detail)
		} else {
			d.DefaultLocale, defaultOK = c, true
		}
	}
	if len(d.Locales) > maxLocales {
		e.add("/settings/locales", "too_long", "the maximum is "+itoa(maxLocales)+" locales")
		return
	}
	localesOK := true
	seen := map[string]bool{}
	out := make([]string, 0, len(d.Locales))
	for i, l := range d.Locales {
		p := "/settings/locales/" + itoa(i)
		if len(l) > i18n.MaxTagLength {
			e.add(p, "too_long", "the maximum is "+itoa(i18n.MaxTagLength)+" characters")
			localesOK = false
			continue
		}
		c, ok := i18n.Canonical(l)
		if !ok {
			e.add(p, "invalid", detail)
			localesOK = false
			continue
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	if !localesOK {
		return
	}
	if len(out) == 0 {
		out = nil
	}
	d.Locales = out
	if defaultOK && len(out) > 0 && !seen[d.DefaultLocale] {
		e.add("/settings/default_locale", "invalid", "the default locale must be in locales")
	}
}

// smsCountryRe is the form of an ISO 3166-1 alpha-2 code.
var smsCountryRe = regexp.MustCompile(`^[A-Z]{2}$`)

// validateSMSCountries does a check of the setting sms_countries: each value is an
// ISO 3166-1 alpha-2 code of a region of the phone metadata. It removes the
// duplicate values.
func (d *settingsDoc) validateSMSCountries(e *fieldErrs) {
	if len(d.SMSCountries) > maxSMSCountries {
		e.add("/settings/sms_countries", "too_long", "the maximum is "+itoa(maxSMSCountries)+" regions")
		return
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(d.SMSCountries))
	for i, c := range d.SMSCountries {
		switch {
		case !smsCountryRe.MatchString(c):
			e.add("/settings/sms_countries/"+itoa(i), "invalid", "use an ISO 3166-1 alpha-2 code in uppercase, for example GB")
		case !identity.KnownRegion(c):
			e.add("/settings/sms_countries/"+itoa(i), "invalid", "the phone metadata has no region "+c)
		case !seen[c]:
			seen[c] = true
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		out = nil
	}
	d.SMSCountries = out
}

// maxSMSCountries is the maximum number of values of the setting sms_countries.
const maxSMSCountries = 300

func validWebhookSecret(s string) bool {
	if !strings.HasPrefix(s, "whsec_") {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, "whsec_"))
	return err == nil && len(b) >= 16 && len(b) <= 64
}

// tenantDoc is the write form of a tenant.
type tenantDoc struct {
	Slug     string      `json:"slug,omitempty"`
	Name     string      `json:"name"`
	Domain   *string     `json:"domain"`
	Issuer   string      `json:"issuer,omitempty"`
	UIURL    string      `json:"ui_url,omitempty"`
	Settings settingsDoc `json:"settings"`
}

// validate does a check of the tenant document and sets the defaults.
func (d *tenantDoc) validate(create bool) error {
	var e fieldErrs
	if create && !tenant.ValidSlug(d.Slug) {
		if d.Slug == "" {
			e.add("/slug", "required", "")
		} else {
			e.add("/slug", "invalid", "the slug must match "+tenant.SlugPattern)
		}
	}
	d.Name = strings.TrimSpace(d.Name)
	if d.Name == "" {
		e.add("/name", "required", "")
	} else if len(d.Name) > 200 {
		e.add("/name", "too_long", "")
	}
	if d.Domain != nil {
		v := strings.ToLower(strings.TrimSpace(*d.Domain))
		if v == "" {
			d.Domain = nil
		} else if !tenant.ValidDomain(v) {
			e.add("/domain", "invalid", "the domain is a host and an optional port")
		} else {
			d.Domain = &v
			if create {
				// A new tenant gets the canonical form. A change of the domain gets
				// it in updateTenant.
				if c, ok := canonicalDomain(d.Domain); ok {
					d.Domain = c
				} else {
					e.add("/domain", "invalid", "the domain is a host and an optional port")
				}
			}
		}
	}
	if d.Issuer == "" && d.Domain != nil && create {
		d.Issuer = "https://" + *d.Domain
	}
	switch {
	case d.Issuer == "":
		e.add("/issuer", "required", "the issuer is required if the domain is not set")
	case !absURL(d.Issuer, true) || strings.HasSuffix(d.Issuer, "/") || strings.Contains(d.Issuer, "?"):
		e.add("/issuer", "invalid_url", "the issuer must be an absolute http or https URL without a query and without a / at the end")
	case d.Domain == nil && !strings.HasSuffix(d.Issuer, "/t/"+d.Slug):
		e.add("/issuer", "invalid", "a tenant without a domain must have an issuer that ends with /t/"+d.Slug)
	}
	if d.UIURL == "" {
		d.UIURL = d.Issuer
	} else if !absURL(d.UIURL, true) {
		e.add("/ui_url", "invalid_url", "the URL must be an absolute http or https URL")
	}
	d.Settings.validate(&e)
	return e.err()
}

// ---- Responses

type hookOut struct {
	URL           string `json:"url,omitempty"`
	Module        string `json:"module,omitempty"`
	TimeoutMS     int    `json:"timeout_ms"`
	FailurePolicy string `json:"failure_policy"`
}

type hooksOut struct {
	BeforeRegistration *hookOut `json:"before_registration,omitempty"`
	AfterRegistration  *hookOut `json:"after_registration,omitempty"`
	BeforeToken        *hookOut `json:"before_token,omitempty"`
	MigrateCredential  *hookOut `json:"migrate_credential,omitempty"`
}

type settingsOut struct {
	AccessTokenTTLSeconds         int                        `json:"access_token_ttl_seconds"`
	RefreshTokenTTLSeconds        int                        `json:"refresh_token_ttl_seconds"`
	SessionTTLSeconds             int                        `json:"session_ttl_seconds"`
	FlowTTLSeconds                int                        `json:"flow_ttl_seconds"`
	CodeTTLSeconds                int                        `json:"code_ttl_seconds"`
	ReauthenticationMaxAgeSeconds int                        `json:"reauthentication_max_age_seconds"`
	EmailFrom                     string                     `json:"email_from,omitempty"`
	DefaultLocale                 string                     `json:"default_locale"`
	Locales                       []string                   `json:"locales"`
	WebAuthn                      store.WebAuthnConf         `json:"webauthn"`
	Hooks                         hooksOut                   `json:"hooks"`
	Modules                       map[string]string          `json:"modules"`
	PasswordMinLength             int                        `json:"password_min_length"`
	ModuleConfig                  map[string]json.RawMessage `json:"module_config"`
	SignInForm                    string                     `json:"sign_in_form"`
	SMSCountries                  []string                   `json:"sms_countries"`
}

type tenantOut struct {
	ID        string      `json:"id"`
	Slug      string      `json:"slug"`
	Name      string      `json:"name"`
	Domain    *string     `json:"domain"`
	Issuer    string      `json:"issuer"`
	UIURL     string      `json:"ui_url"`
	Settings  settingsOut `json:"settings"`
	CreatedAt time.Time   `json:"created_at"`
	UpdatedAt time.Time   `json:"updated_at"`
}

// hookView returns a hook without its secret. The secret is write-only.
func hookView(c *store.HookConfig) *hookOut {
	if c == nil {
		return nil
	}
	o := &hookOut{URL: c.URL, Module: c.Module, TimeoutMS: c.TimeoutMS, FailurePolicy: c.FailurePolicy}
	if o.TimeoutMS == 0 {
		o.TimeoutMS = 2000
	}
	if o.FailurePolicy == "" {
		o.FailurePolicy = "fail_closed"
	}
	return o
}

// modulesView returns the module of each slot: the module of the setting, or the
// built-in module of the slot.
func modulesView(mods map[string]string) map[string]string {
	out := map[string]string{}
	for _, slot := range module.Slots() {
		if id := module.Selected(mods, slot); id != "" {
			out[slot] = id
		}
	}
	return out
}

// moduleConfigView returns the module configuration of each slot that has one.
func moduleConfigView(cfg map[string]json.RawMessage) map[string]json.RawMessage {
	if cfg == nil {
		return map[string]json.RawMessage{}
	}
	return cfg
}

func secs(d time.Duration) int { return int(d / time.Second) }

// signInFormView returns the sign-in form of the tenant: the stored value, or
// combined.
func signInFormView(v string) string {
	if v == "" {
		return store.SignInFormCombined
	}
	return v
}

func tenantView(t *store.Tenant) tenantOut {
	s := t.Settings
	return tenantOut{
		ID: t.ID, Slug: t.Slug, Name: t.Name, Domain: t.Domain, Issuer: t.Issuer, UIURL: t.UIURL,
		Settings: settingsOut{
			AccessTokenTTLSeconds:         secs(s.AccessTokenTTL()),
			RefreshTokenTTLSeconds:        secs(s.RefreshTokenTTL()),
			SessionTTLSeconds:             secs(s.SessionTTL()),
			FlowTTLSeconds:                secs(s.FlowTTL()),
			CodeTTLSeconds:                secs(s.CodeTTL()),
			ReauthenticationMaxAgeSeconds: secs(s.ReauthenticationMaxAge()),
			EmailFrom:                     s.EmailFrom,
			DefaultLocale:                 i18n.DefaultFor(s.DefaultLocale),
			Locales:                       i18n.Supported(s.Locales),
			WebAuthn:                      s.WebAuthn,
			Hooks: hooksOut{
				BeforeRegistration: hookView(s.Hooks.BeforeRegistration),
				AfterRegistration:  hookView(s.Hooks.AfterRegistration),
				BeforeToken:        hookView(s.Hooks.BeforeToken),
				MigrateCredential:  hookView(s.Hooks.MigrateCredential),
			},
			Modules:           modulesView(s.Modules),
			PasswordMinLength: s.MinPasswordLength(),
			ModuleConfig:      moduleConfigView(s.ModuleConfig),
			SignInForm:        signInFormView(s.SignInForm),
			SMSCountries:      nz(s.SMSCountries),
		},
		CreatedAt: utc(t.CreatedAt), UpdatedAt: utc(t.UpdatedAt),
	}
}

// tenantSummary is the read form of a tenant for the roles without the full read
// (schema TenantSummary). It has only the fields of the owner ruling: an allowlist.
// tenantSummaryView fills each field one at a time. Thus a new field of the tenant
// does not go into the summary.
type tenantSummary struct {
	ID     string `json:"id"`
	Slug   string `json:"slug"`
	Name   string `json:"name"`
	Issuer string `json:"issuer"`
	UIURL  string `json:"ui_url"`
}

func tenantSummaryView(t *store.Tenant) tenantSummary {
	return tenantSummary{ID: t.ID, Slug: t.Slug, Name: t.Name, Issuer: t.Issuer, UIURL: t.UIURL}
}

// fullTenantRoles are the roles that read the full tenant: the members settings,
// warnings and all other members. Each other role, for example support_agent, reads
// only the summary. Thus a new role does not get the full tenant.
var fullTenantRoles = map[string]bool{RoleOwner: true, RoleTenantAdmin: true, RoleAuditor: true}

// readsFullTenant tells if the API key reads the full tenant.
func readsFullTenant(k *store.APIKey) bool {
	return k != nil && fullTenantRoles[k.Role]
}

// ---- Handlers

func (a *API) listTenants(w http.ResponseWriter, r *http.Request) {
	p, err := page(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	k := apiKeyFrom(r.Context())
	var ts []*store.Tenant
	var next string
	switch {
	case permitsAllTenants(k):
		ts, next, err = a.d.Store.Q().ListTenants(r.Context(), p)
	case len(k.TenantIDs) == 0:
		// A key without tenants gets an empty list.
	default:
		ts, next, err = a.d.Store.Q().ListTenantsIn(r.Context(), k.TenantIDs, p)
	}
	if err != nil {
		fail(w, r, err)
		return
	}
	if !readsFullTenant(k) {
		out := make([]tenantSummary, 0, len(ts))
		for _, t := range ts {
			out = append(out, tenantSummaryView(t))
		}
		httpx.WriteJSON(w, http.StatusOK, listOf(out, next))
		return
	}
	out := make([]tenantOut, 0, len(ts))
	for _, t := range ts {
		out = append(out, tenantView(t))
	}
	httpx.WriteJSON(w, http.StatusOK, listOf(out, next))
}

func (a *API) createTenant(w http.ResponseWriter, r *http.Request) {
	raw, err := readObject(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	var d tenantDoc
	if err := decodeInto(raw, &d); err != nil {
		fail(w, r, err)
		return
	}
	d.Settings.dev = a.d.Dev
	if err := d.validate(true); err != nil {
		fail(w, r, err)
		return
	}
	ctx := r.Context()
	t := &store.Tenant{Slug: d.Slug, Name: d.Name, Domain: d.Domain, Issuer: d.Issuer, UIURL: d.UIURL, Settings: d.Settings.store()}
	err = a.d.Store.Tx(ctx, func(q *store.Q) error {
		if err := tenant.Create(ctx, q, a.d.Keys, t); err != nil {
			return err
		}
		return audit.Write(ctx, q, t.ID, audit.Entry{Action: "tenant.created", TargetType: "tenant", TargetID: t.ID,
			Details: map[string]any{"slug": t.Slug}})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	a.invalidateTenants()
	writeTagged(w, http.StatusCreated, t.Version, tenantView(t))
}

// tenantRead is the response of the read of one tenant: the tenant and its
// warnings. The other responses have no warnings.
type tenantRead struct {
	tenantOut
	Warnings []string `json:"warnings"`
}

func (a *API) getTenant(w http.ResponseWriter, r *http.Request) {
	t := tenantFrom(r.Context())
	if !readsFullTenant(apiKeyFrom(r.Context())) {
		// The summary has no ETag. The version of the tenant changes with each
		// change, also of a field that is not in the summary, for example the member
		// settings. Thus the ETag can show such a change. The role cannot update a
		// tenant, thus it does not use the ETag.
		httpx.WriteJSON(w, http.StatusOK, tenantSummaryView(t))
		return
	}
	warnings, err := a.tenantWarnings(r.Context(), t)
	if err != nil {
		fail(w, r, err)
		return
	}
	writeTagged(w, http.StatusOK, t.Version, tenantRead{tenantOut: tenantView(t), Warnings: warnings})
}

func (a *API) updateTenant(w http.ResponseWriter, r *http.Request) {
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
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	var t *store.Tenant
	err = a.d.Store.Tx(ctx, func(q *store.Q) error {
		cur, err := q.GetTenant(ctx, tid)
		if err != nil {
			return err
		}
		if err := checkMatch(match, cur.Version); err != nil {
			return err
		}
		target := tenantDoc{Name: cur.Name, Domain: cur.Domain, Issuer: cur.Issuer, UIURL: cur.UIURL, Settings: settingsDocOf(cur.Settings)}
		merged, err := mergePatch(target, patch)
		if err != nil {
			return err
		}
		var d tenantDoc
		if err := decodeInto(merged, &d); err != nil {
			return err
		}
		d.Slug = cur.Slug
		d.Settings.stored, d.Settings.storedConfig = cur.Settings.Modules, cur.Settings.ModuleConfig
		d.Settings.update, d.Settings.dev = true, a.d.Dev
		if err := d.validate(false); err != nil {
			return err
		}
		if err := a.checkHostChange(ctx, cur, &d); err != nil {
			return err
		}
		// While a flow definition has the method sms_code, the tenant must have at
		// least one SMS region (record 0032, item 44).
		if len(d.Settings.SMSCountries) == 0 {
			if err := q.LockKey(ctx, smsLockKey(tid)); err != nil {
				return err
			}
			uses, err := smsFlowTypes(ctx, q, tid)
			if err != nil {
				return err
			}
			if len(uses) > 0 {
				return httpx.Invalid(httpx.FieldError{Pointer: "/settings/sms_countries", Code: "required",
					Detail: "the flow definitions " + strings.Join(uses, ", ") + " have the method sms_code: give at least one region"})
			}
		}
		// The keys of the tenant stay in the key driver that made them. A change of
		// the driver must have a transition of the keys, which OathID does not have.
		if was, now := module.Selected(cur.Settings.Modules, module.SlotKeyDriver), module.Selected(d.Settings.Modules, module.SlotKeyDriver); was != now {
			return httpx.Invalid(httpx.FieldError{Pointer: "/settings/modules/" + module.SlotKeyDriver, Code: "not_permitted",
				Detail: "the key driver of a tenant cannot change after the creation of the tenant"})
		}
		prevDomain, prevIssuer := cur.Domain, cur.Issuer
		t = cur
		t.Name, t.Domain, t.Issuer, t.UIURL, t.Settings = d.Name, d.Domain, d.Issuer, d.UIURL, d.Settings.store()
		if err := q.UpdateTenant(ctx, t, cur.Version); err != nil {
			return err
		}
		// A change of the domain or the issuer changes the hosts of the tenant. The
		// audit event records the earlier and the new values. The store keeps the
		// canonical form of the domain.
		var details map[string]any
		if !sameDomain(prevDomain, t.Domain) || prevIssuer != t.Issuer {
			details = map[string]any{"previous_domain": prevDomain, "domain": t.Domain, "previous_issuer": prevIssuer, "issuer": t.Issuer}
		}
		return audit.Write(ctx, q, t.ID, audit.Entry{Action: "tenant.updated", TargetType: "tenant", TargetID: t.ID, Details: details})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	a.invalidateTenants()
	writeTagged(w, http.StatusOK, t.Version, tenantView(t))
}

// checkHostChange does the checks of a change of the domain or the issuer of the
// tenant cur to the values of d. Only the role owner can change them. They select
// the host of the tenant, as at the create of a tenant, and only the role owner can
// make a new tenant. A domain with the same canonical form as the stored domain is
// not a change. The store applies the host rules to each write of a tenant
// (store.HostError).
func (a *API) checkHostChange(ctx context.Context, cur *store.Tenant, d *tenantDoc) error {
	domainChanged := !sameDomain(cur.Domain, d.Domain)
	issuerChanged := d.Issuer != cur.Issuer
	if !domainChanged && !issuerChanged {
		return nil
	}
	if k := apiKeyFrom(ctx); k == nil || k.Role != RoleOwner {
		var e fieldErrs
		if domainChanged {
			e.add("/domain", "not_permitted", "only the role owner can change the domain of a tenant")
		}
		if issuerChanged {
			e.add("/issuer", "not_permitted", "only the role owner can change the issuer of a tenant")
		}
		return e.err()
	}
	return nil
}

func (a *API) deleteTenant(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t := tenantFrom(ctx)
	err := a.d.Store.Tx(ctx, func(q *store.Q) error {
		if err := q.DeleteTenant(ctx, t.ID); err != nil {
			return err
		}
		// The event stays after the delete, for the forensic record of the install.
		return audit.Write(ctx, q, t.ID, audit.Entry{Action: "tenant.deleted", TargetType: "tenant", TargetID: t.ID,
			Details: map[string]any{"slug": t.Slug}})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	a.invalidateTenants()
	a.d.Keys.Invalidate(t.ID)
	w.WriteHeader(http.StatusNoContent)
}

func itoa(n int) string { return strconv.Itoa(n) }
