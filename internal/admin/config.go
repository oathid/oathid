package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/theme"
)

// ---- Identity schemas

var schemaIDRe = regexp.MustCompile(`^sch_[0-9A-Za-z_]+$`)

type schemaOut struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Schema    json.RawMessage `json:"schema"`
	CreatedAt time.Time       `json:"created_at"`
}

func schemaView(s *store.IdentitySchema) schemaOut {
	return schemaOut{ID: s.ID, Name: s.Name, Schema: s.Schema, CreatedAt: utc(s.CreatedAt)}
}

func (a *API) listSchemas(w http.ResponseWriter, r *http.Request) {
	p, err := page(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	ss, next, err := a.d.Store.Q().ListSchemas(r.Context(), tenantFrom(r.Context()).ID, p)
	if err != nil {
		fail(w, r, err)
		return
	}
	out := make([]schemaOut, 0, len(ss))
	for _, s := range ss {
		out = append(out, schemaView(s))
	}
	httpx.WriteJSON(w, http.StatusOK, listOf(out, next))
}

func (a *API) createSchema(w http.ResponseWriter, r *http.Request) {
	raw, err := readObject(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	var body struct {
		ID     string          `json:"id"`
		Name   string          `json:"name"`
		Schema json.RawMessage `json:"schema"`
	}
	if err := decodeInto(raw, &body); err != nil {
		fail(w, r, err)
		return
	}
	var e fieldErrs
	if body.ID != "" && (!schemaIDRe.MatchString(body.ID) || len(body.ID) > 128) {
		e.add("/id", "invalid", "the schema ID must match ^sch_[0-9A-Za-z_]+$")
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		e.add("/name", "required", "")
	} else if len(body.Name) > 200 {
		e.add("/name", "too_long", "")
	}
	switch {
	case isNull(body.Schema):
		e.add("/schema", "required", "")
	case !isObject(body.Schema):
		e.add("/schema", "invalid_type", "the schema must be a JSON object")
	default:
		if err := identity.CompileSchema(body.Schema); err != nil {
			e.add("/schema", "invalid_schema", "the schema is not a valid JSON Schema")
		}
	}
	if err := e.err(); err != nil {
		fail(w, r, err)
		return
	}
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	s := &store.IdentitySchema{TenantID: tid, ID: body.ID, Name: body.Name, Schema: body.Schema}
	if s.ID == "" {
		s.ID = id.New(id.Schema)
	}
	err = a.d.Store.Tx(ctx, func(q *store.Q) error {
		if err := q.CreateSchema(ctx, s); err != nil {
			return err
		}
		return audit.Write(ctx, q, tid, audit.Entry{Action: "schema.created", TargetType: "schema", TargetID: s.ID})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, schemaView(s))
}

func (a *API) getSchema(w http.ResponseWriter, r *http.Request) {
	s, err := a.d.Store.Q().GetSchema(r.Context(), tenantFrom(r.Context()).ID, chi.URLParam(r, "schema_id"))
	if err != nil {
		fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, schemaView(s))
}

// ---- Flow definitions

var flowTypes = map[string]bool{"sign_in": true, "registration": true, "verification": true, "recovery": true, "settings": true}

// settingsMethods are the methods of the settings flow: the credentials that a
// person can manage.
var settingsMethods = map[string]bool{"passkey": true, "security_key": true, "totp": true, "recovery_code": true}

type flowDefOut struct {
	Type                string    `json:"type"`
	Enabled             bool      `json:"enabled"`
	Methods             []string  `json:"methods"`
	RegistrationEnabled bool      `json:"registration_enabled"`
	PasskeyEnrollment   string    `json:"passkey_enrollment,omitempty"`
	ProfileStep         string    `json:"profile_step,omitempty"`
	SchemaID            string    `json:"schema_id,omitempty"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// flowDefView returns the flow definition. A default definition (version 0) shows
// the creation time of the tenant as its update time.
func flowDefView(d *store.FlowDefinition, t *store.Tenant) flowDefOut {
	updated := d.UpdatedAt
	if d.Version == 0 || updated.IsZero() {
		updated = t.CreatedAt
	}
	out := flowDefOut{
		Type: d.Type, Enabled: d.Definition.Enabled, Methods: nz(d.Definition.Methods),
		RegistrationEnabled: d.Definition.RegistrationEnabled, PasskeyEnrollment: d.Definition.PasskeyEnrollment,
		SchemaID: d.Definition.SchemaID, UpdatedAt: utc(updated),
	}
	// A definition of an earlier release has no profile_step: it uses the default.
	if store.HasProfileStep(d.Type) {
		out.ProfileStep = d.Definition.ProfileStep
		if out.ProfileStep == "" {
			out.ProfileStep = store.ProfileStepMissingTraits
		}
	}
	return out
}

func flowType(r *http.Request) (string, error) {
	ft := chi.URLParam(r, "flow_type")
	if !flowTypes[ft] {
		return "", httpx.E(httpx.ErrNotFound, "the flow type must be sign_in, registration, verification, recovery or settings")
	}
	return ft, nil
}

func (a *API) getFlowDefinition(w http.ResponseWriter, r *http.Request) {
	ft, err := flowType(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	t := tenantFrom(r.Context())
	d, err := a.d.Store.Q().GetFlowDefinition(r.Context(), t.ID, ft)
	if err != nil {
		fail(w, r, err)
		return
	}
	writeTagged(w, http.StatusOK, d.Version, flowDefView(d, t))
}

func (a *API) putFlowDefinition(w http.ResponseWriter, r *http.Request) {
	ft, err := flowType(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	match, err := ifMatch(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	raw, err := readObject(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	var body struct {
		Enabled             *bool    `json:"enabled"`
		Methods             []string `json:"methods"`
		RegistrationEnabled *bool    `json:"registration_enabled"`
		PasskeyEnrollment   *string  `json:"passkey_enrollment"`
		ProfileStep         *string  `json:"profile_step"`
		SchemaID            *string  `json:"schema_id"`
	}
	if err := decodeInto(raw, &body); err != nil {
		fail(w, r, err)
		return
	}
	doc := store.DefaultFlowDefinition(ft)
	var e fieldErrs
	if body.Enabled == nil {
		e.add("/enabled", "required", "")
	} else {
		doc.Enabled = *body.Enabled
	}
	if body.Methods == nil {
		e.add("/methods", "required", "")
	} else if len(body.Methods) == 0 {
		e.add("/methods", "min_items", "the flow must have at least one method")
	}
	seen := map[string]bool{}
	for i, m := range body.Methods {
		switch {
		case ft == "settings" && !settingsMethods[m]:
			e.add("/methods/"+itoa(i), "invalid_enum", "the value must be passkey, security_key, totp or recovery_code")
		case ft == "recovery" && m != "email_code" && m != "recovery_code":
			e.add("/methods/"+itoa(i), "invalid_enum", "the value must be email_code or recovery_code")
		case ft != "settings" && ft != "recovery" && m != "passkey" && m != "email_code" && m != "password" && m != "sms_code" && m != "magic_link":
			e.add("/methods/"+itoa(i), "invalid_enum", "the value must be passkey, email_code, password, sms_code or magic_link")
		case ft == "verification" && m != "email_code" && m != "sms_code":
			e.add("/methods/"+itoa(i), "not_permitted", "the verification flow permits only email_code and sms_code")
		case seen[m]:
			e.add("/methods/"+itoa(i), "duplicate", "")
		}
		seen[m] = true
	}
	doc.Methods = body.Methods
	if body.RegistrationEnabled != nil {
		doc.RegistrationEnabled = *body.RegistrationEnabled
	}
	if body.PasskeyEnrollment != nil {
		if *body.PasskeyEnrollment != "offer" && *body.PasskeyEnrollment != "skip" {
			e.add("/passkey_enrollment", "invalid_enum", "the value must be offer or skip")
		}
		doc.PasskeyEnrollment = *body.PasskeyEnrollment
	}
	if body.ProfileStep != nil {
		switch {
		case !store.HasProfileStep(ft):
			e.add("/profile_step", "not_permitted", "only the sign_in and registration flows have the profile step")
		case *body.ProfileStep != store.ProfileStepMissingTraits && *body.ProfileStep != store.ProfileStepRegistration:
			e.add("/profile_step", "invalid_enum", "the value must be missing_traits or registration")
		default:
			doc.ProfileStep = *body.ProfileStep
		}
	}
	if body.SchemaID != nil {
		doc.SchemaID = *body.SchemaID
	}
	if err := e.err(); err != nil {
		fail(w, r, err)
		return
	}
	ctx := r.Context()
	t := tenantFrom(ctx)
	var d *store.FlowDefinition
	err = a.d.Store.Tx(ctx, func(q *store.Q) error {
		cur, err := q.GetFlowDefinition(ctx, t.ID, ft)
		if err != nil {
			return err
		}
		if err := checkMatch(match, cur.Version); err != nil {
			return err
		}
		if doc.SchemaID != "" {
			if _, err := q.GetSchema(ctx, t.ID, doc.SchemaID); errors.Is(err, store.ErrNotFound) {
				return httpx.Invalid(httpx.FieldError{Pointer: "/schema_id", Code: "not_found", Detail: "the schema does not exist"})
			} else if err != nil {
				return err
			}
		}
		if slices.Contains(doc.Methods, "sms_code") {
			if err := checkSMSMethod(ctx, q, t.ID, doc.SchemaID); err != nil {
				return err
			}
		}
		if store.HasProfileStep(ft) {
			if err := checkProfileSchema(ctx, q, t.ID, doc.SchemaID); err != nil {
				return err
			}
		}
		cur.Definition = doc
		if err := q.PutFlowDefinition(ctx, cur, cur.Version); err != nil {
			return err
		}
		d = cur
		return audit.Write(ctx, q, t.ID, audit.Entry{Action: "flow_definition.updated", TargetType: "flow_definition", TargetID: ft})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	writeTagged(w, http.StatusOK, d.Version, flowDefView(d, t))
}

// smsLockKey is the key of the lock of the SMS configuration of a tenant: the
// setting sms_countries and the method sms_code of the flow definitions. A change
// of one of them takes the lock, thus two changes cannot together give the method
// sms_code without a region.
func smsLockKey(tenantID string) string { return "sms_config:" + tenantID }

// smsFlowTypes returns the flow types of the tenant whose definition has the method
// sms_code.
func smsFlowTypes(ctx context.Context, q *store.Q, tenantID string) ([]string, error) {
	var out []string
	for _, ft := range []string{"sign_in", "registration", "verification"} {
		d, err := q.GetFlowDefinition(ctx, tenantID, ft)
		if err != nil {
			return nil, err
		}
		if slices.Contains(d.Definition.Methods, "sms_code") {
			out = append(out, ft)
		}
	}
	return out, nil
}

// checkSMSMethod does the checks of the method sms_code in a flow definition:
//
//   - The tenant setting sms_countries has at least one region (record 0032, item
//     7a). Else no phone number can get an SMS.
//   - The identity schema of the flow has a trait that is a phone identifier
//     ("x-oathid": {"identifier": "phone"}). Else no identity can have a phone
//     number, and each registration with a phone number fails.
//
// Call it in a transaction: it takes the lock of the SMS configuration of the
// tenant.
func checkSMSMethod(ctx context.Context, q *store.Q, tenantID, schemaID string) error {
	if err := q.LockKey(ctx, smsLockKey(tenantID)); err != nil {
		return err
	}
	t, err := q.GetTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	if len(t.Settings.SMSCountries) == 0 {
		return httpx.Invalid(httpx.FieldError{Pointer: "/methods", Code: "not_permitted",
			Detail: "the method sms_code needs at least one region in the tenant setting sms_countries"})
	}
	if schemaID == "" {
		schemaID = store.DefaultSchemaID
	}
	sch, err := q.GetSchema(ctx, tenantID, schemaID)
	if err != nil {
		return err
	}
	if trait, err := identity.IdentifierTrait(sch, identity.TypePhone); err != nil || trait == "" {
		return httpx.Invalid(httpx.FieldError{Pointer: "/methods", Code: "not_permitted",
			Detail: "the method sms_code needs an identity schema with a phone trait: \"x-oathid\": {\"identifier\": \"phone\"}"})
	}
	return nil
}

// checkProfileSchema makes sure that the identity schema of a sign_in or
// registration flow definition has no necessary trait of the type object or array.
// The profile step shows an input for each necessary trait that an identity does not
// have, and it cannot show such a trait (record 0032, item 57).
func checkProfileSchema(ctx context.Context, q *store.Q, tenantID, schemaID string) error {
	if schemaID == "" {
		schemaID = store.DefaultSchemaID
	}
	sch, err := q.GetSchema(ctx, tenantID, schemaID)
	if err != nil {
		return err
	}
	names, err := identity.StructuredNecessary(sch)
	if err != nil {
		return httpx.Invalid(httpx.FieldError{Pointer: "/schema_id", Code: "invalid_schema",
			Detail: "OathID cannot read the properties of the schema"})
	}
	if len(names) > 0 {
		return httpx.Invalid(httpx.FieldError{Pointer: "/schema_id", Code: "not_permitted",
			Detail: "the profile step cannot show a necessary trait of the type object or array: " + strings.Join(names, ", ")})
	}
	return nil
}

// ---- Themes

type legalLink struct {
	Key  string `json:"key"`
	Text string `json:"text,omitempty"`
	URL  string `json:"url"`
}

// themeDoc is the write form of a theme. TokensDark is nil if the theme has no
// colors for the dark scheme.
type themeDoc struct {
	Name       string                       `json:"name"`
	ClientID   *string                      `json:"client_id"`
	Tokens     map[string]string            `json:"tokens"`
	TokensDark map[string]string            `json:"tokens_dark,omitempty"`
	LogoURL    *string                      `json:"logo_url"`
	LegalLinks []legalLink                  `json:"legal_links"`
	Languages  []string                     `json:"languages"`
	Texts      map[string]map[string]string `json:"texts"`
}

// themeStored is the document column of a theme.
type themeStored struct {
	Tokens     map[string]string            `json:"tokens"`
	TokensDark map[string]string            `json:"tokens_dark,omitempty"`
	LogoURL    *string                      `json:"logo_url"`
	LegalLinks []legalLink                  `json:"legal_links"`
	Languages  []string                     `json:"languages"`
	Texts      map[string]map[string]string `json:"texts"`
}

func (d *themeDoc) norm() {
	if d.Tokens == nil {
		d.Tokens = map[string]string{}
	}
	if d.LegalLinks == nil {
		d.LegalLinks = []legalLink{}
	}
	if d.Languages == nil {
		d.Languages = []string{}
	}
	if d.Texts == nil {
		d.Texts = map[string]map[string]string{}
	}
}

func themeDocOf(t *store.Theme) themeDoc {
	var s themeStored
	_ = json.Unmarshal(t.Document, &s)
	d := themeDoc{Name: t.Name, ClientID: t.ClientID, Tokens: s.Tokens, TokensDark: s.TokensDark, LogoURL: s.LogoURL,
		LegalLinks: s.LegalLinks, Languages: s.Languages, Texts: s.Texts}
	d.norm()
	return d
}

func (d *themeDoc) validate(r *http.Request, q *store.Q, tenantID string) error {
	var e fieldErrs
	d.Name = strings.TrimSpace(d.Name)
	if d.Name == "" {
		e.add("/name", "required", "")
	} else if len(d.Name) > 200 {
		e.add("/name", "too_long", "")
	}
	if d.LogoURL != nil && !absURL(*d.LogoURL, true) {
		e.add("/logo_url", "invalid_url", "the URL must be an absolute http or https URL")
	}
	for i, l := range d.LegalLinks {
		p := "/legal_links/" + itoa(i)
		if strings.TrimSpace(l.Key) == "" {
			e.add(p+"/key", "required", "")
		}
		if l.URL == "" {
			e.add(p+"/url", "required", "")
		} else if !absURL(l.URL, true) {
			e.add(p+"/url", "invalid_url", "the URL must be an absolute http or https URL")
		}
	}
	for i, l := range d.Languages {
		if l == "" || len(l) > 35 || strings.ContainsAny(l, " \t/") {
			e.add("/languages/"+itoa(i), "invalid", "the value must be a language tag")
		}
	}
	d.norm()
	// The colors must have the contrast of WCAG 2.2 level AA (record 0023).
	e = append(e, theme.Check(d.Tokens, d.TokensDark)...)
	if d.ClientID != nil {
		if _, err := q.GetClient(r.Context(), tenantID, *d.ClientID); errors.Is(err, store.ErrNotFound) {
			e.add("/client_id", "not_found", "the client does not exist")
		} else if err != nil {
			return err
		}
	}
	return e.err()
}

func (d *themeDoc) apply(t *store.Theme) error {
	doc, err := json.Marshal(themeStored{Tokens: d.Tokens, TokensDark: d.TokensDark, LogoURL: d.LogoURL, LegalLinks: d.LegalLinks,
		Languages: d.Languages, Texts: d.Texts})
	if err != nil {
		return err
	}
	t.Name, t.ClientID, t.Document = d.Name, d.ClientID, doc
	return nil
}

type themeOut struct {
	ID string `json:"id"`
	themeDoc
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func themeView(t *store.Theme) themeOut {
	return themeOut{ID: t.ID, themeDoc: themeDocOf(t), CreatedAt: utc(t.CreatedAt), UpdatedAt: utc(t.UpdatedAt)}
}

func (a *API) listThemes(w http.ResponseWriter, r *http.Request) {
	p, err := page(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	ts, next, err := a.d.Store.Q().ListThemes(r.Context(), tenantFrom(r.Context()).ID, p)
	if err != nil {
		fail(w, r, err)
		return
	}
	out := make([]themeOut, 0, len(ts))
	for _, t := range ts {
		out = append(out, themeView(t))
	}
	httpx.WriteJSON(w, http.StatusOK, listOf(out, next))
}

func (a *API) createTheme(w http.ResponseWriter, r *http.Request) {
	raw, err := readObject(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	var d themeDoc
	if err := decodeInto(raw, &d); err != nil {
		fail(w, r, err)
		return
	}
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	t := &store.Theme{TenantID: tid, ID: id.New(id.Theme)}
	err = a.d.Store.Tx(ctx, func(q *store.Q) error {
		if err := d.validate(r, q, tid); err != nil {
			return err
		}
		if err := d.apply(t); err != nil {
			return err
		}
		if err := q.CreateTheme(ctx, t); err != nil {
			return err
		}
		return audit.Write(ctx, q, tid, audit.Entry{Action: "theme.created", TargetType: "theme", TargetID: t.ID})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	writeTagged(w, http.StatusCreated, t.Version, themeView(t))
}

func (a *API) getTheme(w http.ResponseWriter, r *http.Request) {
	t, err := a.d.Store.Q().GetTheme(r.Context(), tenantFrom(r.Context()).ID, chi.URLParam(r, "theme_id"))
	if err != nil {
		fail(w, r, err)
		return
	}
	writeTagged(w, http.StatusOK, t.Version, themeView(t))
}

func (a *API) updateTheme(w http.ResponseWriter, r *http.Request) {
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
	var t *store.Theme
	err = a.d.Store.Tx(ctx, func(q *store.Q) error {
		cur, err := q.GetTheme(ctx, tid, chi.URLParam(r, "theme_id"))
		if err != nil {
			return err
		}
		if err := checkMatch(match, cur.Version); err != nil {
			return err
		}
		merged, err := mergePatch(themeDocOf(cur), patch)
		if err != nil {
			return err
		}
		var d themeDoc
		if err := decodeInto(merged, &d); err != nil {
			return err
		}
		if err := d.validate(r, q, tid); err != nil {
			return err
		}
		t = cur
		if err := d.apply(t); err != nil {
			return err
		}
		if err := q.UpdateTheme(ctx, t, cur.Version); err != nil {
			return err
		}
		return audit.Write(ctx, q, tid, audit.Entry{Action: "theme.updated", TargetType: "theme", TargetID: t.ID})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	writeTagged(w, http.StatusOK, t.Version, themeView(t))
}

func (a *API) deleteTheme(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	thid := chi.URLParam(r, "theme_id")
	err := a.d.Store.Tx(ctx, func(q *store.Q) error {
		if err := q.DeleteTheme(ctx, tid, thid); err != nil {
			return err
		}
		return audit.Write(ctx, q, tid, audit.Entry{Action: "theme.deleted", TargetType: "theme", TargetID: thid})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- Risk policy

type riskOut struct {
	store.RiskPolicyDoc
	UpdatedAt time.Time `json:"updated_at"`
}

func riskView(p *store.RiskPolicy, t *store.Tenant) riskOut {
	updated := p.UpdatedAt
	if p.Version == 0 || updated.IsZero() {
		updated = t.CreatedAt
	}
	doc := p.Policy
	doc.CodeGuessing = doc.CodeGuessing.WithDefaults()
	return riskOut{RiskPolicyDoc: doc, UpdatedAt: utc(updated)}
}

func (a *API) getRiskPolicy(w http.ResponseWriter, r *http.Request) {
	t := tenantFrom(r.Context())
	p, err := a.d.Store.Q().GetRiskPolicy(r.Context(), t.ID)
	if err != nil {
		fail(w, r, err)
		return
	}
	writeTagged(w, http.StatusOK, p.Version, riskView(p, t))
}

type ruleIn struct {
	WindowSeconds  *int `json:"window_seconds"`
	DelayThreshold *int `json:"delay_threshold"`
	BlockThreshold *int `json:"block_threshold"`
}

func minOne(e *fieldErrs, ptr string, v *int) int {
	if v == nil {
		e.add(ptr, "required", "")
		return 0
	}
	if *v < 1 {
		e.add(ptr, "out_of_range", "the minimum is 1")
	}
	return *v
}

// inRange returns an optional value that must be from 0 to maxValue. An absent value
// gives def.
func inRange(e *fieldErrs, ptr string, v *int, def, maxValue int) *int {
	if v == nil {
		return &def
	}
	if *v < 0 || *v > maxValue {
		e.add(ptr, "out_of_range", fmt.Sprintf("the value must be from 0 to %d", maxValue))
	}
	return v
}

func (ri *ruleIn) rule(e *fieldErrs, ptr string) store.VelocityRule {
	if ri == nil {
		e.add(ptr, "required", "")
		return store.VelocityRule{}
	}
	return store.VelocityRule{
		WindowSeconds:  minOne(e, ptr+"/window_seconds", ri.WindowSeconds),
		DelayThreshold: minOne(e, ptr+"/delay_threshold", ri.DelayThreshold),
		BlockThreshold: minOne(e, ptr+"/block_threshold", ri.BlockThreshold),
	}
}

func (a *API) putRiskPolicy(w http.ResponseWriter, r *http.Request) {
	match, err := ifMatch(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	raw, err := readObject(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	var body struct {
		IPVelocity         *ruleIn `json:"ip_velocity"`
		IdentifierVelocity *ruleIn `json:"identifier_velocity"`
		IPIdentifiers      *ruleIn `json:"ip_identifiers"`
		CodeGuessing       *struct {
			MaxFailures        *int `json:"max_failures"`
			LockSeconds        *int `json:"lock_seconds"`
			FreeCodes          *int `json:"free_codes"`
			MaxCodeWaitSeconds *int `json:"max_code_wait_seconds"`
		} `json:"code_guessing"`
		DelayMS *int `json:"delay_ms"`
	}
	if err := decodeInto(raw, &body); err != nil {
		fail(w, r, err)
		return
	}
	var e fieldErrs
	doc := store.RiskPolicyDoc{
		IPVelocity:         body.IPVelocity.rule(&e, "/ip_velocity"),
		IdentifierVelocity: body.IdentifierVelocity.rule(&e, "/identifier_velocity"),
		IPIdentifiers:      body.IPIdentifiers.rule(&e, "/ip_identifiers"),
	}
	if body.CodeGuessing == nil {
		e.add("/code_guessing", "required", "")
	} else {
		doc.CodeGuessing.MaxFailures = minOne(&e, "/code_guessing/max_failures", body.CodeGuessing.MaxFailures)
		doc.CodeGuessing.LockSeconds = minOne(&e, "/code_guessing/lock_seconds", body.CodeGuessing.LockSeconds)
		// Optional: an absent value is the default.
		doc.CodeGuessing.FreeCodes = inRange(&e, "/code_guessing/free_codes", body.CodeGuessing.FreeCodes, store.DefaultFreeCodes, 1000000)
		doc.CodeGuessing.MaxCodeWaitSeconds = inRange(&e, "/code_guessing/max_code_wait_seconds", body.CodeGuessing.MaxCodeWaitSeconds, store.DefaultMaxCodeWaitSeconds, 86400)
	}
	switch {
	case body.DelayMS == nil:
		e.add("/delay_ms", "required", "")
	case *body.DelayMS < 0 || *body.DelayMS > 10000:
		e.add("/delay_ms", "out_of_range", "the value must be from 0 to 10000")
	default:
		doc.DelayMS = *body.DelayMS
	}
	if err := e.err(); err != nil {
		fail(w, r, err)
		return
	}
	ctx := r.Context()
	t := tenantFrom(ctx)
	var p *store.RiskPolicy
	err = a.d.Store.Tx(ctx, func(q *store.Q) error {
		cur, err := q.GetRiskPolicy(ctx, t.ID)
		if err != nil {
			return err
		}
		if err := checkMatch(match, cur.Version); err != nil {
			return err
		}
		cur.Policy = doc
		if err := q.PutRiskPolicy(ctx, cur, cur.Version); err != nil {
			return err
		}
		p = cur
		return audit.Write(ctx, q, t.ID, audit.Entry{Action: "risk_policy.updated", TargetType: "risk_policy", TargetID: t.ID})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	writeTagged(w, http.StatusOK, p.Version, riskView(p, t))
}
