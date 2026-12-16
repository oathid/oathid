package flow

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/i18n"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/store"
)

// The groups profile and email of the settings step (issue #18). The person changes
// the traits that are not identifiers, and the email address. A change of the
// traits does not have to have a recent authentication. A change of the email
// address must have a recent authentication and a code to the new address.

// The labels and messages of the groups profile and email.
var (
	lblSave          = label{Key: "button.save", Text: "Save"}
	lblNewEmail      = label{Key: "field.new_email", Text: "New email address"}
	lblChangeEmail   = label{Key: "button.change_email", Text: "Change the email address"}
	msgProfileSaved  = message{Key: "success.profile_saved", Text: "The profile is saved.", Type: "success"}
	msgEmailChanged  = message{Key: "success.email_changed", Text: "The email address is changed.", Type: "success"}
	msgTraitsInvalid = message{Key: "error.traits_invalid", Text: "The value is not correct.", Type: "error"}
	msgEmailTaken    = message{Key: "error.email_taken", Text: "You cannot use this email address.", Type: "error"}
)

// maxEmailChangeSends is the maximum number of emails to new addresses in one flow:
// the first code and the resends. Thus a loop of change_email and cancel cannot send
// many emails to addresses of other persons.
const maxEmailChangeSends = maxResends + 1

// emailChange is the state of a change of the email address in a settings flow.
type emailChange struct {
	// Email is the new address that waits for its code. It is empty if no change
	// waits.
	Email string `json:"email,omitempty"`
	// Sends is the number of emails to new addresses in the flow.
	Sends int `json:"sends,omitempty"`
}

// pending tells if a new address waits for its code.
func (c *emailChange) pending() bool { return c != nil && c.Email != "" }

// codeAddress returns the address of the code step: the new address of a pending
// email change, else the identifier of the flow.
func (d *flowData) codeAddress() string {
	if d.EmailChange.pending() {
		return d.EmailChange.Email
	}
	return d.Identifier
}

// profileField is one input of the profile group.
type profileField struct {
	prop  identity.Property
	value string
}

// accountView is the data of the groups profile and email for one render.
type accountView struct {
	profile []profileField
	// emailGroup tells that the identity schema has an email identifier.
	emailGroup bool
	email      string
}

// editable tells if the profile group has an input for the property: a string
// trait that is not an identifier.
func editable(p identity.Property) bool { return p.Identifier == "" && p.Type == "string" }

// accountData reads the identity of the flow, its schema and the properties of the
// schema.
func accountData(o *op) (*store.Identity, []identity.Property, error) {
	ident, err := o.q.GetIdentityForUpdate(o.ctx, o.t.ID, o.d.IdentityID)
	if err != nil {
		return nil, nil, err
	}
	if ident.State != "active" {
		return nil, nil, httpx.E(httpx.ErrUnauthenticated, "")
	}
	sch, err := o.q.GetSchema(o.ctx, o.t.ID, ident.SchemaID)
	if err != nil {
		return nil, nil, err
	}
	props, err := identity.Properties(sch)
	return ident, props, err
}

// traitsOf returns the traits of the identity as a map.
func traitsOf(ident *store.Identity) map[string]any {
	var traits map[string]any
	if json.Unmarshal(ident.Traits, &traits) != nil || traits == nil {
		traits = map[string]any{}
	}
	return traits
}

// viewAccount reads the data of the groups profile and email.
func viewAccount(v *viewCtx) error {
	q := v.e.d.Store.Q()
	ident, err := q.GetIdentity(v.ctx, v.t.ID, v.d.IdentityID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	sch, err := q.GetSchema(v.ctx, v.t.ID, ident.SchemaID)
	if err != nil {
		return err
	}
	props, err := identity.Properties(sch)
	if err != nil {
		// A schema that OathID cannot read hides the groups, and the other groups
		// stay available.
		slog.WarnContext(v.ctx, "identity schema not readable", "tenant", v.t.ID, "schema", sch.ID, "err", err)
		return nil
	}
	traits := traitsOf(ident)
	a := &accountView{email: emailOf(ident)}
	for _, p := range props {
		switch {
		case p.Identifier == "email":
			a.emailGroup = true
		case editable(p):
			value, _ := traits[p.Name].(string)
			a.profile = append(a.profile, profileField{prop: p, value: value})
		}
	}
	v.d.settings.account = a
	return nil
}

// profileLabel returns the label of the input of a trait: the key field.<name>, and
// the title of the property as the text.
func profileLabel(p identity.Property) label {
	text := p.Title
	if text == "" {
		text = p.Name
		if p.Name == "name" {
			text = "Name"
		}
	}
	return label{Key: "field." + p.Name, Text: text}
}

// buildAccountGroups adds the groups profile and email of the settings step.
func buildAccountGroups(d *flowData, s *step) {
	if d.settings == nil || d.settings.account == nil {
		return
	}
	a := d.settings.account
	if len(a.profile) > 0 {
		for _, f := range a.profile {
			typ, attrs := "text", map[string]string{}
			if f.prop.Format == "email" {
				typ, attrs["autocomplete"] = "email", "email"
			}
			if f.prop.Name == "name" {
				attrs["autocomplete"] = "name"
			}
			n := inputNode("traits."+f.prop.Name, typ, f.prop.Required, profileLabel(f.prop), attrs)
			n.Group, n.Value = "profile", f.value
			s.Nodes = append(s.Nodes, n)
		}
		b := buttonNode("action", "save_profile", lblSave)
		b.Group = "profile"
		s.Nodes = append(s.Nodes, b)
	}
	if a.emailGroup {
		n := inputNode("email", "email", true, lblNewEmail, map[string]string{"autocomplete": "email"})
		n.Group, n.Value = "email", a.email
		b := buttonNode("action", "change_email", lblChangeEmail)
		b.Group = "email"
		s.Nodes = append(s.Nodes, n, b)
	}
}

// identityCtx returns the context of the op with the identity of the flow as the
// actor of the audit events and the events.
func (o *op) identityCtx() context.Context {
	return audit.WithActor(o.ctx, o.credentialActor())
}

// saveProfile writes the traits of the profile group. The identity schema validates
// the new traits. Each input that is not correct gets the message
// error.traits_invalid. An empty value removes the trait.
func (o *op) saveProfile(values map[string]json.RawMessage) error {
	ident, props, err := accountData(o)
	if err != nil {
		return err
	}
	traits := traitsOf(ident)
	before := traitsOf(ident)
	var fields []identity.Property
	bad := map[string]bool{}
	for _, p := range props {
		if !editable(p) {
			continue
		}
		fields = append(fields, p)
		raw, found := values["traits."+p.Name]
		if !found {
			continue
		}
		var v string
		if err := json.Unmarshal(raw, &v); err != nil {
			bad[p.Name] = true
			continue
		}
		if v = strings.TrimSpace(v); v == "" {
			delete(traits, p.Name)
		} else {
			traits[p.Name] = v
		}
	}
	for _, p := range fields {
		if _, ok := traits[p.Name]; p.Required && !ok {
			bad[p.Name] = true
		}
	}
	if len(bad) == 0 && reflect.DeepEqual(traits, before) {
		m := msgProfileSaved
		return o.toSettings(&m)
	}
	if len(bad) == 0 {
		raw, err := json.Marshal(traits)
		if err != nil {
			return err
		}
		ident.Traits = raw
		err = identity.Update(o.identityCtx(), o.q, ident, ident.Version, store.IdentifierSourcePerson)
		var he *httpx.Error
		if errors.As(err, &he) && he.Code == httpx.ErrValidationFailed {
			for _, fe := range he.Fields {
				name, _, _ := strings.Cut(strings.TrimPrefix(fe.Pointer, "/traits/"), "/")
				matched := false
				for _, p := range fields {
					if p.Name == name && strings.HasPrefix(fe.Pointer, "/traits/") {
						bad[p.Name], matched = true, true
					}
				}
				// An error that is not on one input marks each input.
				if !matched {
					for _, p := range fields {
						bad[p.Name] = true
					}
				}
			}
		} else if err != nil {
			return err
		}
	}
	if len(bad) > 0 {
		if err := o.toSettings(nil); err != nil {
			return err
		}
		o.status = http.StatusBadRequest
		for _, p := range fields {
			if bad[p.Name] {
				o.fb.node("traits."+p.Name, msgTraitsInvalid)
			}
		}
		return nil
	}
	m := msgProfileSaved
	return o.toSettings(&m)
}

// emailProperty returns the name of the email identifier property of the schema,
// or an empty string.
func emailProperty(props []identity.Property) string {
	for _, p := range props {
		if p.Identifier == "email" {
			return p.Name
		}
	}
	return ""
}

// newEmail reads the value email of a change_email submit. It returns the normalized
// address, or the message for the node email. The response does not tell if a
// different identity has the address: the code step makes sure that the person
// controls it first.
func (o *op) newEmail(values map[string]json.RawMessage) (string, *message, error) {
	raw, ok := str(values, "email")
	if !ok {
		return "", nil, invalidValue("email")
	}
	ident, props, err := accountData(o)
	if err != nil {
		return "", nil, err
	}
	if emailProperty(props) == "" {
		return "", nil, invalidValue("action")
	}
	email, err := identity.NormalizeEmail(raw)
	if err != nil {
		return "", &msgIdentifierInvalid, nil
	}
	// Each email identifier of the identity is taken, also an unverified identifier
	// that gets no code and no notice (emailOf). A change to it cannot complete.
	if slices.ContainsFunc(ident.Identifiers, func(idf store.Identifier) bool {
		return idf.Type == identity.TypeEmail && idf.Value == email
	}) {
		return "", &msgEmailTaken, nil
	}
	return email, nil, nil
}

// settingsError returns to the settings step with the status 400 and the message m
// on the node name.
func (o *op) settingsError(name string, m message) error {
	if err := o.toSettings(nil); err != nil {
		return err
	}
	o.status = http.StatusBadRequest
	o.fb.node(name, m)
	return nil
}

// checkEmailChange does a check of a change_email submit before the check of the
// recent authentication. Thus the person corrects an address that is not valid
// before the step_up step. done is true if the submit gets a message.
func (o *op) checkEmailChange(values map[string]json.RawMessage) (done bool, err error) {
	_, msg, err := o.newEmail(values)
	if err != nil || msg == nil {
		return false, err
	}
	o.status = http.StatusBadRequest
	o.fb.node("email", *msg)
	return true, nil
}

// startEmailChange sends a code to the new address and goes to the code step. The
// caller made sure that the authentication of the session is recent.
func (o *op) startEmailChange(values map[string]json.RawMessage) error {
	email, msg, err := o.newEmail(values)
	if err != nil {
		return err
	}
	if msg != nil {
		return o.settingsError("email", *msg)
	}
	if o.d.EmailChange == nil {
		o.d.EmailChange = &emailChange{}
	}
	if o.d.EmailChange.Sends >= maxEmailChangeSends {
		if err := o.toSettings(nil); err != nil {
			return err
		}
		o.status = http.StatusBadRequest
		o.fb.step = append(o.fb.step, msgResendLimit)
		return nil
	}
	if minutes, err := o.codeSendWait(email, o.d.IdentityID); err != nil || minutes > 0 {
		if err != nil {
			return err
		}
		if err := o.toSettings(nil); err != nil {
			return err
		}
		o.status = http.StatusBadRequest
		o.fb.step = append(o.fb.step, msgCodeWait(minutes))
		return nil
	}
	o.d.EmailChange.Email = email
	o.d.EmailChange.Sends++
	o.d.Attempts, o.d.NoCode = 0, false
	if err := o.issueCode(true); err != nil {
		return err
	}
	next := stepCode
	o.f.Step = &next
	o.dirty = true
	return nil
}

// handleEmailChangeCode processes a submit at the code step of an email change: the
// code of the new address, the resend action or the cancel action.
func handleEmailChangeCode(o *op, values map[string]json.RawMessage) error {
	if raw, found := values["action"]; found {
		var a string
		if err := json.Unmarshal(raw, &a); err != nil || (a != "resend" && a != "submit" && a != "cancel") {
			return invalidValue("action")
		}
		switch a {
		case "resend":
			return o.resendEmailChange()
		case "cancel":
			o.d.EmailChange.Email = ""
			o.consumeCode()
			return settingsCancel(o)
		}
	}
	code, ok := str(values, "code")
	if !ok {
		return invalidValue("code")
	}
	return o.emailChangeCode(code)
}

// resendEmailChange sends a new code to the new address after resendInterval, in the
// limit of maxEmailChangeSends.
func (o *op) resendEmailChange() error {
	// A block of the source can start after the risk engine evaluated this submit.
	if until, err := o.e.d.Risk.SourceBlocked(o.ctx, o.q, o.t, o.emailChangeRiskInput()); err != nil || until != nil {
		if until != nil {
			o.problem = o.rateLimited(until)
		}
		return err
	}
	if o.d.EmailChange.Sends >= maxEmailChangeSends || (o.d.CodeSentAt != nil && o.now.Sub(*o.d.CodeSentAt) < resendInterval) {
		o.status = http.StatusBadRequest
		o.fb.step = append(o.fb.step, msgResendLimit)
		return nil
	}
	if minutes, err := o.codeSendWait(o.d.EmailChange.Email, o.d.IdentityID); err != nil || minutes > 0 {
		if minutes > 0 {
			o.status = http.StatusBadRequest
			o.fb.step = append(o.fb.step, msgResendWait(minutes))
		}
		return err
	}
	o.d.EmailChange.Sends++
	o.dirty = true
	return o.issueCode(true)
}

// emailChangeCode does a check of the code of the new address. The incorrect codes
// count in the risk engine for the identity of the flow and for the source. They do
// not count for the new address: the person who sends them does not control that
// address at this time. As in the other code steps, no lock stops the codes (record
// 0023): the incorrect codes add a delay for the identity, and too many incorrect
// codes from one source block the code submits of that source.
func (o *op) emailChangeCode(v string) error {
	email := o.d.EmailChange.Email
	if o.d.CodeExpires == nil || o.now.After(*o.d.CodeExpires) {
		o.status = http.StatusBadRequest
		o.fb.node("code", msgCodeExpired)
		return nil
	}
	in := o.emailChangeRiskInput()
	if _, err := o.q.GetIdentity(o.ctx, o.t.ID, o.d.IdentityID); errors.Is(err, store.ErrNotFound) {
		return httpx.E(httpx.ErrUnauthenticated, "")
	} else if err != nil {
		return err
	}
	// A block of the source can start after the risk engine evaluated this submit.
	if until, err := o.e.d.Risk.SourceBlocked(o.ctx, o.q, o.t, in); err != nil || until != nil {
		if until != nil {
			o.problem = o.rateLimited(until)
		}
		return err
	}
	ok := len(o.d.CodeHash) > 0 && validCode(v) &&
		subtle.ConstantTimeCompare(id.Hash(o.f.ID+":"+v), o.d.CodeHash) == 1
	if !ok {
		o.d.Attempts++
		o.dirty = true
		until, err := o.e.d.Risk.CodeFailure(o.ctx, o.q, o.t, in)
		if err != nil {
			return err
		}
		// After maxCodeAttempts incorrect tries, the code stops: the flow gets the state
		// failed.
		failed := o.d.Attempts >= maxCodeAttempts
		if failed {
			if err := failFlow(o.ctx, o.q, o.t, o.f, o.d, "too_many_attempts"); err != nil {
				return err
			}
		}
		if until != nil {
			o.problem = o.rateLimited(until)
			return nil
		}
		o.status = http.StatusBadRequest
		if !failed {
			o.fb.node("code", msgCodeInvalid)
		}
		return nil
	}
	o.consumeCode()
	return o.changeEmail(email)
}

// emailChangeRiskInput is the risk input of the code step of a change of the email
// address: the incorrect codes count for the identity, not for the new address.
func (o *op) emailChangeRiskInput() risk.Input {
	in := o.riskInput()
	in.Identifier = ""
	in.CodeKey = o.d.IdentityID
	return in
}

// changeEmail sets the new address after its correct code. The address must be free
// in the tenant: the identifier is unique. The previous address gets a notice.
func (o *op) changeEmail(email string) error {
	o.d.EmailChange.Email = ""
	o.dirty = true
	ident, props, err := accountData(o)
	if err != nil {
		return err
	}
	// The person controls the address, thus the message tells no more than
	// necessary.
	if idf, err := o.q.FindIdentifier(o.ctx, o.t.ID, "email", email); err == nil && idf.IdentityID == ident.ID {
		return o.settingsError("email", msgEmailTaken)
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if _, err := o.q.FindSignInIdentifier(o.ctx, o.t.ID, "email", email); err == nil {
		return o.settingsError("email", msgEmailTaken)
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	prop := emailProperty(props)
	if prop == "" {
		return o.toSettings(nil)
	}
	old := emailOf(ident)
	traits := traitsOf(ident)
	traits[prop] = email
	raw, err := json.Marshal(traits)
	if err != nil {
		return err
	}
	ident.Traits = raw
	// The person proved the address with the code. An unverified identifier of the
	// address that a hook or a connection added to a different identity goes away
	// (record 0032, item 12). The savepoint keeps that identifier if the update
	// fails.
	err = o.q.Savepoint(o.ctx, func(q *store.Q) error {
		if _, err := identity.RemoveUnproved(o.identityCtx(), q, o.t.ID, "email", email, o.f.ID, false); err != nil {
			return err
		}
		return identity.Update(o.identityCtx(), q, ident, ident.Version, store.IdentifierSourcePerson)
	})
	var he *httpx.Error
	if errors.As(err, &he) && he.Code == httpx.ErrValidationFailed {
		return o.settingsError("email", msgTraitsInvalid)
	}
	if errors.As(err, &he) && he.Code == httpx.ErrIdentifierTaken {
		// A different flow took the address after the checks.
		return o.settingsError("email", msgEmailTaken)
	}
	if err != nil {
		return err
	}
	if err := o.q.SetIdentifierVerified(o.ctx, o.t.ID, ident.ID, "email", email, o.now); err != nil {
		return err
	}
	o.d.setIdentifier(identity.TypeEmail, email)
	if old != "" {
		if err := o.sendEmailChanged(old, email); err != nil {
			return err
		}
	}
	m := msgEmailChanged
	return o.toSettings(&m)
}

// sendEmailChanged writes the notice to the previous address to the outbox, in the
// locale of the flow. The notice shows the new address with most of the local part hidden.
func (o *op) sendEmailChanged(old, email string) error {
	from := o.t.Settings.EmailFrom
	if from == "" {
		from = "OathID <no-reply@localhost>"
	}
	msg, err := i18n.Render(i18n.ChannelEmail, i18n.KindEmailChanged, o.d.Locale, i18n.EmailChangedData{
		NewAddress: identity.MaskEmail(email),
	})
	if err != nil {
		return err
	}
	return events.SendEmail(o.ctx, o.q, o.t.ID, events.Email{
		From: from, To: old, Subject: msg.Subject, Text: msg.Text, Kind: i18n.KindEmailChanged, IdentityID: o.d.IdentityID,
	})
}
