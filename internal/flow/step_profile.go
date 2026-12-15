package flow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/store"
)

// The step profile (issue #40, record 0032, items 27, 28, 57, 67 and 68). The
// identity schema of the flow definition has necessary traits: the keyword required
// of the schema gives them. After a sign-in or a registration, the step shows an
// input for each necessary trait that the identity does not have. The member
// profile_step of the flow definition sets when the step occurs.
//
// The step has two forms:
//   - The step of an identity: the identity exists. The values go into its traits.
//     The identity moves to the schema of the flow definition.
//   - The step of a pending registration: the identity does not exist at this time.
//     After the step, the kind of the registration (registerPendingKind) makes the
//     identity with the values. The schema refuses an identity without a necessary
//     trait, thus a registration without such a trait uses this form.

const stepProfile = "profile"

// pendingRegistration is the kind of the pending registration of the identifier
// step: the email address or the phone number with a code.
const pendingRegistration = "registration"

var msgProfileIntro = message{Key: "info.profile", Text: "Complete your profile to continue.", Type: "info"}

func init() {
	registerStep(stepProfile, stepDef{handle: handleProfile, build: buildProfile, view: viewProfile})
	registerPendingKind(pendingRegistration, finishRegistration)
}

// profileState is the state of the profile step of a flow.
type profileState struct {
	// Done tells that the person completed the step. The step does not occur again
	// in the flow.
	Done bool `json:"done,omitempty"`
	// Kind is the kind of a pending registration: the identity does not exist at
	// this time. It is empty for the step of an identity.
	Kind string `json:"kind,omitempty"`
	// SchemaID is the identity schema of the pending registration.
	SchemaID string `json:"schema_id,omitempty"`
	// Traits are the traits of the pending registration before the step.
	Traits json.RawMessage `json:"traits,omitempty"`
	// Result are the traits of the pending registration with the values of the
	// step. The kind uses them for the identity.
	Result json.RawMessage `json:"result,omitempty"`
	// Source is the source of the identifiers from the traits of the pending
	// registration: a store.IdentifierSource value.
	Source string `json:"source,omitempty"`
	// Link tells that a sign-in link proved the identifier of the pending
	// registration (link.go). The factor of the identity then has the method
	// magic_link (codeMethod).
	Link bool `json:"link,omitempty"`
}

// pending tells if the step is the step of a pending registration.
func (p *profileState) pending() bool { return p != nil && p.Kind != "" }

// done tells if the person completed the step in the flow.
func (p *profileState) done() bool { return p != nil && p.Done }

// pendingKinds holds the function of each kind of pending registration. The
// function makes the identity after the profile step. Its traits are the traits of
// the registration with the values of the step. The identity schema validated them.
var pendingKinds = map[string]func(o *op, traits json.RawMessage) error{}

// registerPendingKind adds a kind of pending registration. It panics if the kind is
// registered two times, because that is a programming error.
func registerPendingKind(kind string, finish func(o *op, traits json.RawMessage) error) {
	if _, dup := pendingKinds[kind]; dup {
		panic(fmt.Sprintf("flow: pending kind %q is registered two times", kind))
	}
	pendingKinds[kind] = finish
}

// profileView is the data of the profile step for one render.
type profileView struct {
	// fields are the necessary traits that the identity does not have.
	fields []identity.Property
}

// profileTarget is the identity or the pending registration of the profile step.
type profileTarget struct {
	// ident is the identity. It is nil for a pending registration.
	ident  *store.Identity
	schema *store.IdentitySchema
	traits json.RawMessage
	// fields are the necessary traits of the schema that the traits do not have.
	// It is empty if the step cannot complete them (profileFields).
	fields []identity.Property
}

// flowSchemaID returns the identity schema of the flow definition.
func (d *flowData) flowSchemaID() string {
	if d.Def.SchemaID != "" {
		return d.Def.SchemaID
	}
	return store.DefaultSchemaID
}

// profileFields returns the necessary traits of the schema that the traits do not
// have. It returns no traits if no value of the step can make the traits valid. This
// occurs if the traits have a different error in the schema. It also occurs if a
// necessary trait has a type that the step cannot show. profileFields logs the
// cause, because the tenant can correct the schema. The log has no traits.
func profileFields(ctx context.Context, t *store.Tenant, f *store.Flow, sch *store.IdentitySchema, traits json.RawMessage) []identity.Property {
	missing, ok, err := identity.Missing(sch, traits)
	if err != nil {
		slog.WarnContext(ctx, "profile step: identity schema not readable", "tenant", t.ID, "flow", f.ID, "schema", sch.ID, "err", err)
		return nil
	}
	if !ok {
		slog.WarnContext(ctx, "profile step: the identity schema refuses the traits of the identity", "tenant", t.ID, "flow", f.ID, "schema", sch.ID)
		return nil
	}
	for _, p := range missing {
		if profileType(p) == "" {
			slog.WarnContext(ctx, "profile step: the step cannot show the type of a necessary trait", "tenant", t.ID, "flow", f.ID, "schema", sch.ID)
			return nil
		}
	}
	return missing
}

// profileType returns the type of the value of a trait in the profile step: string,
// number, integer or boolean. A trait without a type in the schema is a string. A
// list of types with "string" is a string. If the step cannot show the trait,
// profileType returns an empty string. An example is an object or an array.
func profileType(p identity.Property) string {
	switch t := p.ValueType(); t {
	case "string", "number", "integer", "boolean":
		return t
	case "":
		if len(p.Types) == 0 || slices.Contains(p.Types, "string") {
			return "string"
		}
	}
	return ""
}

// keepsIdentifiers tells if the schema sch gives the same identifiers from the
// traits of the identity as the identity has. Else a move of the identity to the
// schema removes or adds an identifier, and the profile step does not occur. An
// added identifier can belong to a different identity.
func keepsIdentifiers(sch *store.IdentitySchema, ident *store.Identity) bool {
	if sch.ID == ident.SchemaID {
		return true
	}
	ids, err := identity.Identifiers(sch, ident.Traits)
	if err != nil || len(ids) != len(ident.Identifiers) {
		return false
	}
	for _, have := range ident.Identifiers {
		if !slices.ContainsFunc(ids, func(i store.Identifier) bool { return i.Type == have.Type && i.Value == have.Value }) {
			return false
		}
	}
	return true
}

// loadProfileTarget reads the identity or the pending registration of the profile
// step. It also finds the necessary traits that the traits do not have. With lock,
// the row of the identity stays locked until the end of the transaction.
func loadProfileTarget(ctx context.Context, q *store.Q, t *store.Tenant, f *store.Flow, d *flowData, lock bool) (*profileTarget, error) {
	if d.Profile.pending() {
		sch, err := q.GetSchema(ctx, t.ID, d.Profile.SchemaID)
		if err != nil {
			return nil, err
		}
		return &profileTarget{schema: sch, traits: d.Profile.Traits, fields: profileFields(ctx, t, f, sch, d.Profile.Traits)}, nil
	}
	get := q.GetIdentity
	if lock {
		get = q.GetIdentityForUpdate
	}
	ident, err := get(ctx, t.ID, d.IdentityID)
	if err != nil {
		return nil, err
	}
	sch, err := q.GetSchema(ctx, t.ID, d.flowSchemaID())
	if errors.Is(err, store.ErrNotFound) {
		slog.WarnContext(ctx, "profile step: identity schema not found", "tenant", t.ID, "flow", f.ID, "schema", d.flowSchemaID())
		return &profileTarget{ident: ident, traits: ident.Traits}, nil
	}
	if err != nil {
		return nil, err
	}
	tg := &profileTarget{ident: ident, schema: sch, traits: ident.Traits}
	if !keepsIdentifiers(sch, ident) {
		slog.WarnContext(ctx, "profile step: the identity schema changes the identifiers of the identity", "tenant", t.ID,
			"flow", f.ID, "schema", sch.ID)
		return tg, nil
	}
	tg.fields = profileFields(ctx, t, f, sch, ident.Traits)
	return tg, nil
}

// askProfile goes to the profile step after the authentication of a sign-in, before
// the session. The step occurs if the identity does not have a necessary trait of
// the schema of the flow definition. With profile_step = registration, the step
// does not occur after a sign-in. A registration gets the step before the identity
// (awaitProfile). The step occurs one time in a flow. askProfile returns true if the
// flow goes to the step.
func (o *op) askProfile() (bool, error) {
	if !store.HasProfileStep(o.f.Type) || o.d.IdentityID == "" || !o.d.Auth.authenticated() || o.d.Profile.done() ||
		o.d.Profile.pending() {
		return false, nil
	}
	if o.d.Def.ProfileStep == store.ProfileStepRegistration && !o.d.Registered {
		return false, nil
	}
	tg, err := loadProfileTarget(o.ctx, o.q, o.t, o.f, o.d, false)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil || len(tg.fields) == 0 || tg.ident.State != "active" {
		return false, err
	}
	o.d.Profile = &profileState{}
	next := stepProfile
	o.f.Step = &next
	o.dirty = true
	return true, nil
}

// awaitProfile goes to the profile step for a registration that waits for its
// identity (record 0032, item 28). The step occurs if the traits do not have a
// necessary trait of the schema schemaID. The step occurs for each value of
// profile_step, because the schema refuses an identity without the trait. kind
// names the function that makes the identity after the step (registerPendingKind).
// awaitProfile returns true if the flow goes to the step. Else the caller makes the
// identity with the traits immediately.
//
// An upstream registration (issue #35) calls it before it makes the identity.
func (o *op) awaitProfile(kind, schemaID string, traits json.RawMessage) (bool, error) {
	if _, ok := pendingKinds[kind]; !ok {
		return false, fmt.Errorf("flow: unknown pending kind %q", kind)
	}
	if !store.HasProfileStep(o.f.Type) {
		return false, nil
	}
	sch, err := o.q.GetSchema(o.ctx, o.t.ID, schemaID)
	if errors.Is(err, store.ErrNotFound) {
		// The caller gets the error of the missing schema when it makes the identity.
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if len(profileFields(o.ctx, o.t, o.f, sch, traits)) == 0 {
		return false, nil
	}
	o.d.Profile = &profileState{Kind: kind, SchemaID: schemaID, Traits: traits}
	next := stepProfile
	o.f.Step = &next
	o.dirty = true
	return true, nil
}

// viewProfile reads the necessary traits that the identity or the pending
// registration does not have.
func viewProfile(v *viewCtx) error {
	if v.d.Profile == nil {
		return nil
	}
	tg, err := loadProfileTarget(v.ctx, v.e.d.Store.Q(), v.t, v.f, v.d, false)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	v.d.profileView = &profileView{fields: tg.fields}
	return nil
}

// profileInput returns the input type and the HTML attributes of the input of a
// trait (record 0032, items 28 and 57).
func profileInput(p identity.Property) (string, map[string]string) {
	switch t := profileType(p); {
	case t == "boolean":
		return "checkbox", nil
	case t == "integer":
		return "text", map[string]string{"inputmode": "numeric"}
	case t == "number":
		return "text", map[string]string{"inputmode": "decimal"}
	case p.Format == "email":
		return "email", nil
	case p.Format == "phone" || p.Identifier == identity.TypePhone:
		return "tel", nil
	}
	return "text", nil
}

// buildProfile adds the nodes of the profile step: the text, one input for each
// missing trait and the button. The label of an input is the label of the same
// trait in the settings group profile. The member required of a checkbox is false,
// because an empty checkbox gives the value false.
func buildProfile(f *store.Flow, d *flowData, s *step) {
	m := msgProfileIntro
	s.Nodes = append(s.Nodes, node{Type: "text", Name: "profile_intro", Text: &m})
	if d.profileView != nil {
		for _, p := range d.profileView.fields {
			typ, attrs := profileInput(p)
			s.Nodes = append(s.Nodes, inputNode("traits."+p.Name, typ, typ != "checkbox", profileLabel(p), attrs))
		}
	}
	s.Nodes = append(s.Nodes, buttonNode("action", "submit", lblContinue))
}

// maxSafeInteger is the largest integer that a JSON number keeps without a loss:
// 2^53 - 1 (record 0032, item 68).
const maxSafeInteger = 1<<53 - 1

var (
	// numberText is the text of a number trait: an optional minus sign, digits and
	// an optional decimal point with digits. No decimal comma and no exponent.
	numberText = regexp.MustCompile(`^-?[0-9]+(\.[0-9]+)?$`)
	// integerText is the text of an integer trait: an optional minus sign and
	// digits.
	integerText = regexp.MustCompile(`^-?[0-9]+$`)
)

// profileValue returns the JSON value of a trait from the value raw of its input.
// found tells that the submit has the input. The result ok is false if the value is
// not correct for the type of the trait. No value and an empty text give nil. For a
// checkbox, no value gives false.
func profileValue(p identity.Property, raw json.RawMessage, found bool) (v any, ok bool) {
	typ := profileType(p)
	if typ == "boolean" {
		if !found {
			return false, true
		}
		var b bool
		if json.Unmarshal(raw, &b) == nil {
			return b, true
		}
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return nil, false
		}
		switch s {
		case "true", "on":
			return true, true
		case "false", "off", "":
			return false, true
		}
		return nil, false
	}
	if !found {
		return nil, true
	}
	number := typ == "number" || typ == "integer"
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		// A number input can also send a JSON number. Its text has the same rules.
		var n json.Number
		if !number || json.Unmarshal(raw, &n) != nil {
			return nil, false
		}
		text = n.String()
	}
	text = strings.TrimSpace(text)
	switch {
	case text == "":
		return nil, true
	case typ == "integer":
		if !integerText.MatchString(text) {
			return nil, false
		}
		n, err := strconv.ParseInt(text, 10, 64)
		if err != nil || n > maxSafeInteger || n < -maxSafeInteger {
			return nil, false
		}
		return n, true
	case typ == "number":
		if !numberText.MatchString(text) {
			return nil, false
		}
		n, err := strconv.ParseFloat(text, 64)
		if err != nil || math.IsInf(n, 0) {
			return nil, false
		}
		return n, true
	}
	return text, true
}

// decodeTraits returns the traits as a map. The numbers keep their text.
func decodeTraits(raw json.RawMessage) (map[string]any, error) {
	traits := map[string]any{}
	if len(raw) == 0 {
		return traits, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&traits); err != nil {
		return nil, err
	}
	if traits == nil {
		traits = map[string]any{}
	}
	return traits, nil
}

// handleProfile processes a submit at the profile step: the traits.* inputs with
// the action submit. Each value must be correct for the type of its trait, and the
// identity schema validates the traits with the values. Each input that is not
// correct gets the message error.traits_invalid. The step changes only the traits
// that it shows.
func handleProfile(o *op, values map[string]json.RawMessage) error {
	if raw, found := values["action"]; found {
		var a string
		if err := json.Unmarshal(raw, &a); err != nil || a != "submit" {
			return invalidValue("action")
		}
	}
	p := o.d.Profile
	if p == nil || p.Done || !store.HasProfileStep(o.f.Type) {
		return httpx.E(httpx.ErrFlowNotActive, "")
	}
	if p.pending() {
		if _, ok := pendingKinds[p.Kind]; !ok {
			return httpx.E(httpx.ErrFlowNotActive, "")
		}
	} else if !o.d.Auth.authenticated() || o.d.IdentityID == "" {
		return httpx.E(httpx.ErrFlowNotActive, "")
	}
	tg, err := loadProfileTarget(o.ctx, o.q, o.t, o.f, o.d, true)
	if errors.Is(err, store.ErrNotFound) {
		if p.pending() {
			// The schema of the registration is not available.
			o.status = http.StatusBadRequest
			o.fb.step = append(o.fb.step, msgRegistrationFailed)
			return nil
		}
		return failFlow(o.ctx, o.q, o.t, o.f, o.d, "identity_inactive")
	}
	if err != nil {
		return err
	}
	if tg.ident != nil && tg.ident.State != "active" {
		return failFlow(o.ctx, o.q, o.t, o.f, o.d, "identity_inactive")
	}
	if len(tg.fields) == 0 {
		// The identity got the traits after the step started, or the schema changed:
		// the flow continues without a change.
		return o.profileDone(tg, nil)
	}
	traits, err := decodeTraits(tg.traits)
	if err != nil {
		return err
	}
	bad := map[string]bool{}
	for _, f := range tg.fields {
		raw, found := values["traits."+f.Name]
		v, ok := profileValue(f, raw, found)
		if !ok || v == nil {
			bad[f.Name] = true
			continue
		}
		traits[f.Name] = v
	}
	raw, err := json.Marshal(traits)
	if err != nil {
		return err
	}
	// The identity schema validates the traits with the values. After an incorrect
	// value above, the check marks only the other inputs, because the traits do not
	// have that value.
	if _, err := identity.Prepare(tg.schema, identity.CreateParams{Traits: raw}); err != nil {
		var he *httpx.Error
		if !errors.As(err, &he) || he.Code != httpx.ErrValidationFailed {
			return err
		}
		markProfileErrors(he, tg.fields, bad, len(bad) > 0)
	}
	if len(bad) == 0 {
		if err := o.profileDone(tg, raw); err != nil {
			var he *httpx.Error
			if !errors.As(err, &he) || (he.Code != httpx.ErrValidationFailed && he.Code != httpx.ErrIdentifierTaken) {
				return err
			}
			markProfileErrors(he, tg.fields, bad, false)
		}
	}
	if len(bad) == 0 {
		return nil
	}
	o.status = http.StatusBadRequest
	for _, f := range tg.fields {
		if bad[f.Name] {
			o.fb.node("traits."+f.Name, msgTraitsInvalid)
		}
	}
	return nil
}

// markProfileErrors marks the inputs that the error names. An error that does not
// name one input, for example a taken identifier, marks each input of an
// identifier, else each input. With onlyInputs, such an error marks nothing.
func markProfileErrors(he *httpx.Error, fields []identity.Property, bad map[string]bool, onlyInputs bool) {
	other := he.Code == httpx.ErrIdentifierTaken
	for _, fe := range he.Fields {
		name, _, _ := strings.Cut(strings.TrimPrefix(fe.Pointer, "/traits/"), "/")
		if !strings.HasPrefix(fe.Pointer, "/traits/") ||
			!slices.ContainsFunc(fields, func(p identity.Property) bool { return p.Name == name }) {
			other = true
			continue
		}
		bad[name] = true
	}
	if !other || onlyInputs {
		return
	}
	marked := false
	for _, f := range fields {
		if he.Code != httpx.ErrIdentifierTaken || f.Identifier != "" {
			bad[f.Name], marked = true, true
		}
	}
	if !marked {
		for _, f := range fields {
			bad[f.Name] = true
		}
	}
}

// profileDone continues the flow after the profile step. traits are the traits with
// the values of the step, or nil if the step changes nothing. For an identity, the
// identity gets the traits and the schema of the flow definition. Then OathID makes
// the session, and the flow completes. For a pending registration, the kind makes
// the identity. The error validation_failed or identifier_taken tells that the
// traits are not correct. Then nothing changed.
func (o *op) profileDone(tg *profileTarget, traits json.RawMessage) error {
	p := o.d.Profile
	o.dirty = true
	if p.pending() {
		if traits == nil {
			traits = p.Traits
		}
		return pendingKinds[p.Kind](o, traits)
	}
	if traits != nil {
		ident := tg.ident
		ident.Traits, ident.SchemaID = traits, tg.schema.ID
		// A new identifier from the traits stays unverified, with the source person
		// (record 0032, item 28). The savepoint keeps the transaction usable after an
		// error.
		err := o.q.Savepoint(o.ctx, func(q *store.Q) error {
			return identity.Update(o.identityCtx(), q, ident, ident.Version, store.IdentifierSourcePerson)
		})
		if err != nil {
			return err
		}
	}
	p.Done = true
	if o.d.SessionID == "" {
		if err := o.authenticate(o.d.IdentityID); err != nil {
			return err
		}
	}
	return o.complete()
}

// registrationTraits returns the identity schema of a registration of the
// identifier step and its traits: the identifier and the optional name. It also
// returns the trait of the identifier. If the schema has no trait for the identifier
// type, trait is empty, and OathID refuses the registration.
func (o *op) registrationTraits() (schemaID, trait string, traits map[string]any, err error) {
	schemaID = o.d.flowSchemaID()
	trait, err = o.identifierTrait(schemaID, o.d.identifierType())
	if err != nil || trait == "" {
		return schemaID, "", nil, err
	}
	traits = map[string]any{trait: o.d.Identifier}
	if o.d.Name != "" {
		traits["name"] = o.d.Name
	}
	return schemaID, trait, traits, nil
}

// finishRegistration continues a registration of the identifier step after the
// profile step. If the person selected a password, the step password_create
// follows. Else OathID makes the identity.
func finishRegistration(o *op, traits json.RawMessage) error {
	if !o.d.Registration || !o.d.CodeVerified {
		return httpx.E(httpx.ErrFlowNotActive, "")
	}
	p := o.d.Profile
	p.Result = traits
	o.dirty = true
	if o.d.PasswordChosen {
		next := stepPasswordCreate
		o.f.Step = &next
		return nil
	}
	return o.createRegistration(p.SchemaID, traits, p.Source, "")
}
