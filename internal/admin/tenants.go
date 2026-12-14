package admin

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/i18n"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
	"github.com/oathid/oathid/module"
)

var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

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
	// stored holds the stored modules of the tenant for an update. The validation
	// does not examine a module that does not change: thus a tenant whose module is
	// not in the binary stays editable.
	stored map[string]string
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
	d.validateLocales(e)
	d.validateModules(e)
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
	} {
		if h.c == nil {
			continue
		}
		p := "/settings/hooks/" + h.name
		switch {
		case h.c.URL == "":
			e.add(p+"/url", "required", "")
		case !absURL(h.c.URL, true):
			e.add(p+"/url", "invalid_url", "the URL must be an absolute http or https URL")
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

// validateModules does a check of the module of each slot: the slot is in the
// catalog, the binary has the module, and the module implements the interface of
// the slot.
func (d *settingsDoc) validateModules(e *fieldErrs) {
	slots := make([]string, 0, len(d.Modules))
	for slot := range d.Modules {
		slots = append(slots, slot)
	}
	sort.Strings(slots)
	for _, slot := range slots {
		if prev, ok := d.stored[slot]; ok && prev == d.Modules[slot] {
			continue
		}
		p := "/settings/modules/" + pointerToken(slot)
		err := module.Check(slot, d.Modules[slot])
		switch {
		case err == nil:
		case errors.Is(err, module.ErrUnknownSlot):
			e.add(p, "invalid", "the slot does not exist: the slots are "+strings.Join(module.Slots(), ", "))
		case errors.Is(err, module.ErrUnknownModule):
			e.add(p, "not_found", "this binary has no module with this ID")
		default:
			e.add(p, "invalid", "the module does not implement "+strings.Join(module.SlotInterfaces(slot), " or "))
		}
	}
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

func validDomain(d string) bool {
	if d == "" || len(d) > 253 || strings.ContainsAny(d, "/?#@ \t") {
		return false
	}
	u, err := url.Parse("http://" + d)
	return err == nil && u.Host == d && u.Hostname() != ""
}

// validate does a check of the tenant document and sets the defaults.
func (d *tenantDoc) validate(create bool) error {
	var e fieldErrs
	if create && !slugRe.MatchString(d.Slug) {
		if d.Slug == "" {
			e.add("/slug", "required", "")
		} else {
			e.add("/slug", "invalid", "the slug must match ^[a-z0-9][a-z0-9-]{1,62}$")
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
		} else if !validDomain(v) {
			e.add("/domain", "invalid", "the domain is a host and an optional port")
		} else {
			d.Domain = &v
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
	URL           string `json:"url"`
	TimeoutMS     int    `json:"timeout_ms"`
	FailurePolicy string `json:"failure_policy"`
}

type hooksOut struct {
	BeforeRegistration *hookOut `json:"before_registration,omitempty"`
	AfterRegistration  *hookOut `json:"after_registration,omitempty"`
	BeforeToken        *hookOut `json:"before_token,omitempty"`
}

type settingsOut struct {
	AccessTokenTTLSeconds         int                `json:"access_token_ttl_seconds"`
	RefreshTokenTTLSeconds        int                `json:"refresh_token_ttl_seconds"`
	SessionTTLSeconds             int                `json:"session_ttl_seconds"`
	FlowTTLSeconds                int                `json:"flow_ttl_seconds"`
	CodeTTLSeconds                int                `json:"code_ttl_seconds"`
	ReauthenticationMaxAgeSeconds int                `json:"reauthentication_max_age_seconds"`
	EmailFrom                     string             `json:"email_from,omitempty"`
	DefaultLocale                 string             `json:"default_locale"`
	Locales                       []string           `json:"locales"`
	WebAuthn                      store.WebAuthnConf `json:"webauthn"`
	Hooks                         hooksOut           `json:"hooks"`
	Modules                       map[string]string  `json:"modules"`
	PasswordMinLength             int                `json:"password_min_length"`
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
	o := &hookOut{URL: c.URL, TimeoutMS: c.TimeoutMS, FailurePolicy: c.FailurePolicy}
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

func secs(d time.Duration) int { return int(d / time.Second) }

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
			},
			Modules:           modulesView(s.Modules),
			PasswordMinLength: s.MinPasswordLength(),
		},
		CreatedAt: utc(t.CreatedAt), UpdatedAt: utc(t.UpdatedAt),
	}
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
	if len(k.TenantIDs) == 0 {
		ts, next, err = a.d.Store.Q().ListTenants(r.Context(), p)
	} else {
		ts, next, err = a.d.Store.Q().ListTenantsIn(r.Context(), k.TenantIDs, p)
	}
	if err != nil {
		fail(w, r, err)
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

func (a *API) getTenant(w http.ResponseWriter, r *http.Request) {
	t := tenantFrom(r.Context())
	writeTagged(w, http.StatusOK, t.Version, tenantView(t))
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
		d.Settings.stored = cur.Settings.Modules
		if err := d.validate(false); err != nil {
			return err
		}
		// The keys of the tenant stay in the key driver that made them. A change of
		// the driver must have a transition of the keys, which OathID does not have.
		if was, now := module.Selected(cur.Settings.Modules, module.SlotKeyDriver), module.Selected(d.Settings.Modules, module.SlotKeyDriver); was != now {
			return httpx.Invalid(httpx.FieldError{Pointer: "/settings/modules/" + module.SlotKeyDriver, Code: "not_permitted",
				Detail: "the key driver of a tenant cannot change after the creation of the tenant"})
		}
		t = cur
		t.Name, t.Domain, t.Issuer, t.UIURL, t.Settings = d.Name, d.Domain, d.Issuer, d.UIURL, d.Settings.store()
		if err := q.UpdateTenant(ctx, t, cur.Version); err != nil {
			return err
		}
		return audit.Write(ctx, q, t.ID, audit.Entry{Action: "tenant.updated", TargetType: "tenant", TargetID: t.ID})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	a.invalidateTenants()
	writeTagged(w, http.StatusOK, t.Version, tenantView(t))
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
