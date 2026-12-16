package flow

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/password"
	"github.com/oathid/oathid/internal/store"
)

// The password method (issue #34). A tenant enables it when it adds the method
// password to the sign_in or the registration flow. The steps:
//
//   - password: the password of a known identifier. In the sign_in flow without
//     registration, an unknown identifier also gets this step, and each password is
//     incorrect. For an unknown identifier, a disabled identity and an identity
//     without a password, the step does a check against a dummy hash. Thus the
//     response and its time do not tell which case it is. With the
//     migrate_credential hook, an unknown identifier also gets this step, and the
//     hook examines its password (migrate.go). The time of the hook call can then
//     show that the identifier is not in the store. The step_up step of the
//     settings and step_up flows also offers this step, if a recent sign-in is
//     sufficient for the flow (passwordStepUp).
//   - password_create: a new password. A registration shows it after the code to the
//     new identifier. The recovery flow shows it after the authentication (the
//     password reset). The settings flow shows it after set_password or
//     change_password.
//
// No password goes into a log, a metric, an audit event, an error or the flow data.
func init() {
	registerStep(stepPassword, stepDef{handle: handlePassword, build: buildPassword})
	registerStep(stepPasswordCreate, stepDef{handle: handlePasswordCreate, build: buildPasswordCreate, view: viewPasswordCreate})
}

// The labels and messages of the password method.
var (
	lblPasswordButton     = label{Key: "button.password", Text: "Sign in with a password"}
	lblPasswordRegister   = label{Key: "button.password_register", Text: "Register with a password"}
	lblPassword           = label{Key: "field.password", Text: "Password"}
	lblNewPassword        = label{Key: "field.new_password", Text: "New password"}
	lblSignIn             = label{Key: "button.sign_in", Text: "Sign in"}
	lblSkip               = label{Key: "button.skip", Text: "Not now"}
	lblPasswordSet        = label{Key: "button.password_set", Text: "Set a password"}
	lblPasswordChange     = label{Key: "button.password_change", Text: "Change the password"}
	msgPasswordInvalid    = message{Key: "error.password_invalid", Text: "The identifier or the password is not correct.", Type: "error"}
	msgPasswordBreached   = message{Key: "error.password_breached", Text: "This password is in a list of breached passwords. Use a different password.", Type: "error"}
	msgPasswordIdentifier = message{Key: "error.password_identifier", Text: "Do not use your email address or phone number in the password.", Type: "error"}
	msgPasswordSaved      = message{Key: "success.password_saved", Text: "The password is saved.", Type: "success"}
)

// verifyPassword is the verification of a password. Tests replace it to count the
// verifications.
var verifyPassword = password.Verify

// passwordLengthContext is the context of the length hint and the length error.
func passwordLengthContext(minLen int) map[string]any {
	return map[string]any{"min": minLen, "max": password.MaxLength}
}

// msgPasswordLength is the error of a new password with a length out of the range.
func msgPasswordLength(minLen int) message {
	return message{Key: "error.password_length", Text: "Use {min} to {max} characters.", Type: "error", Context: passwordLengthContext(minLen)}
}

// identifierHidden returns the hidden input with the identifier of the flow. A
// password manager keeps the identifier and the password as a pair. The server
// ignores its value at the submit.
func identifierHidden(d *flowData) node {
	n := inputNode("identifier", "hidden", false, identifierLabel(d), map[string]string{"autocomplete": "username"})
	n.Value = d.Identifier
	return n
}

// buildPassword adds the nodes of the password step.
func buildPassword(f *store.Flow, d *flowData, s *step) {
	s.Nodes = append(s.Nodes,
		identifierHidden(d),
		inputNode("password", "password", true, lblPassword, map[string]string{"autocomplete": "current-password"}),
		buttonNode("action", "submit", lblSignIn),
		buttonNode("action", "back", lblBack),
	)
}

// viewPasswordCreate reads the minimum length of a new password of the tenant.
func viewPasswordCreate(v *viewCtx) error {
	v.d.passwordMin = v.t.Settings.MinPasswordLength()
	return nil
}

// buildPasswordCreate adds the nodes of the password_create step.
func buildPasswordCreate(f *store.Flow, d *flowData, s *step) {
	minLen := d.passwordMin
	if minLen <= 0 {
		minLen = store.DefaultPasswordMinLength
	}
	in := inputNode("password", "password", true, lblNewPassword, map[string]string{
		"autocomplete": "new-password", "minlength": strconv.Itoa(minLen), "maxlength": strconv.Itoa(password.MaxLength),
	})
	// The text of a label has the values of its context (flow.yaml, Label).
	in.Hint = &label{Key: "hint.password_length", Text: "Use " + strconv.Itoa(minLen) + " to " + strconv.Itoa(password.MaxLength) + " characters.",
		Context: passwordLengthContext(minLen)}
	s.Nodes = append(s.Nodes, identifierHidden(d), in, buttonNode("action", "submit", lblContinue))
	switch f.Type {
	case typeRecovery:
		s.Nodes = append(s.Nodes, buttonNode("action", "skip", lblSkip))
	case typeSettings:
		s.Nodes = append(s.Nodes, buttonNode("action", "cancel", lblCancel))
	}
}

// signInMethods returns the methods of the sign_in flow of the tenant.
func signInMethods(ctx context.Context, q *store.Q, tenantID string) ([]string, error) {
	def, err := q.GetFlowDefinition(ctx, tenantID, typeSignIn)
	if err != nil {
		return nil, err
	}
	return def.Definition.Methods, nil
}

// passwordSignIn tells if the sign_in flow of the tenant has the password method.
// Then the recovery flow shows the password_create step, and the settings flow shows the
// password group.
func (o *op) passwordSignIn() (bool, error) {
	methods, err := signInMethods(o.ctx, o.q, o.t.ID)
	return slices.Contains(methods, methodPassword), err
}

// lookupIdentity returns the identity of an identifier of the type typ, or nil. An
// unknown identifier does the same reads as a known identifier. An unverified
// identifier from a hook or a connection gives no sign-in: the identifier is unknown.
func (o *op) lookupIdentity(typ, value string) (*store.Identity, error) {
	idf, err := o.q.FindSignInIdentifier(o.ctx, o.t.ID, typ, value)
	known := ""
	switch {
	case err == nil:
		known = idf.IdentityID
	case !errors.Is(err, store.ErrNotFound):
		return nil, err
	}
	return o.readIdentity(known)
}

// passwordIdentifier processes the identifier step with the password method. In the
// sign_in flow, a known identifier goes to the password step. Without registration,
// with the sign-in form uniform, and with the migrate_credential hook, an unknown
// identifier also goes to the password step. Else an unknown identifier registers: the
// code step to the new address, then the password_create step. In the registration
// flow, the code step follows as for the email code.
func (o *op) passwordIdentifier(raw, name string) error {
	if o.f.Type == typeSignIn {
		// A known identifier gets no code here, thus the regions of the SMS do not
		// apply. The registration of an unknown number does the check (identifier).
		typ, value, ok := o.parseIdentifier(raw, methodPassword, false)
		if !ok {
			return nil
		}
		ident, err := o.lookupIdentity(typ, value)
		if err != nil {
			return err
		}
		if ident != nil || !o.d.Def.RegistrationEnabled || o.uniform() || o.migrateHook() {
			o.d.setIdentifier(typ, value)
			o.d.IdentityID = ""
			if ident != nil && ident.State == "active" {
				o.d.IdentityID = ident.ID
			}
			o.d.PasskeyGet, o.d.PasskeyGetOptions = nil, nil
			next := stepPassword
			o.f.Step = &next
			o.dirty = true
			return nil
		}
	}
	o.d.PasswordChosen = true
	return o.identifier(raw, name)
}

// handlePassword processes a submit at the password step: a password, or the back
// action. The step also follows the button method = password of the step_up step.
func handlePassword(o *op, values map[string]json.RawMessage) error {
	if raw, found := values["action"]; found {
		var a string
		if err := json.Unmarshal(raw, &a); err != nil || (a != "submit" && a != "back") {
			return invalidValue("action")
		}
		if a == "back" {
			// After the step_up step, and after the step second_factor of a held code
			// (proof.go), the back action returns to that step.
			if flowKinds[o.f.Type].choiceStep == stepStepUp || o.d.HeldProof != nil {
				return o.toChoice()
			}
			return o.passwordBack()
		}
	}
	pw, ok := str(values, "password")
	if !ok {
		return invalidValue("password")
	}
	return o.passwordFactor(pw)
}

// passwordBack returns to the identifier step, with new passkey options.
func (o *op) passwordBack() error {
	o.d.IdentityID, o.d.PasswordChosen = "", false
	o.d.setIdentifier("", "")
	if o.f.Type == typeSignIn && o.d.has(methodPasskey) {
		if err := o.e.beginLogin(o.t, o.d); err != nil {
			slog.WarnContext(o.ctx, "passkey options not available", "tenant", o.t.ID, "err", err)
		}
	}
	next := stepIdentifier
	o.f.Step = &next
	o.dirty = true
	return nil
}

// passwordCredential returns the password credential of an active identity and its
// hash, or nil. It reads the identity and the credentials also for an empty
// identity ID, thus a known and an unknown identifier do the same work.
func (o *op) passwordCredential(identityID string) (*store.Credential, string, error) {
	ident, err := o.readIdentity(identityID)
	if err != nil {
		return nil, "", err
	}
	creds, err := o.q.ListCredentials(o.ctx, o.t.ID, identityID)
	if err != nil {
		return nil, "", err
	}
	if ident == nil || ident.State != "active" {
		return nil, "", nil
	}
	for _, c := range creds {
		if c.Type != store.CredentialPassword {
			continue
		}
		var pd store.PasswordData
		if err := json.Unmarshal(c.Data, &pd); err != nil || pd.Hash == "" {
			slog.WarnContext(o.ctx, "password credential without a hash", "tenant", o.t.ID, "credential", c.ID)
			return nil, "", nil
		}
		return c, pd.Hash, nil
	}
	return nil, "", nil
}

// passwordFactor does a check of the password of the identifier of the flow. An
// incorrect password counts for the identifier and for the source in the risk
// engine. The message is the same for each failure. The migrate_credential hook gets
// the password of an unknown identifier after the risk engine evaluated the submit.
func (o *op) passwordFactor(pw string) error {
	in := o.riskInput()
	in.PasswordSubmit = true
	// A block of the source can start after the risk engine evaluated this submit.
	if until, err := o.e.d.Risk.PasswordBlocked(o.ctx, o.q, o.t, in); err != nil || until != nil {
		if until != nil {
			o.problem = o.rateLimited(until)
		}
		return err
	}
	if o.d.IdentityID == "" && o.migrateHook() {
		if done, err := o.migrateCredential(pw); done || err != nil {
			return err
		}
	}
	cred, hash, err := o.passwordCredential(o.d.IdentityID)
	if err != nil {
		return err
	}
	credID := ""
	if cred != nil {
		credID = cred.ID
	} else {
		hash = password.Dummy()
	}
	ok, err := verifyPassword(o.ctx, pw, hash)
	if errors.Is(err, password.ErrMalformed) {
		// The error and the log line contain neither the hash nor the password.
		slog.WarnContext(o.ctx, "password hash not valid", "tenant", o.t.ID, "credential", credID)
		ok, err = false, nil
	}
	if err != nil {
		return err
	}
	if !ok || cred == nil {
		until, err := o.e.d.Risk.PasswordFailure(o.ctx, o.q, o.t, in)
		if err != nil {
			return err
		}
		if until != nil {
			o.problem = o.rateLimited(until)
			return nil
		}
		o.status = http.StatusBadRequest
		o.fb.step = append(o.fb.step, msgPasswordInvalid)
		return nil
	}
	data := cred.Data
	// A hash of an earlier algorithm or with earlier parameters gets a new hash at this
	// time, because OathID has the password only during a sign-in.
	if password.NeedsRehash(hash) {
		h, err := password.Hash(o.ctx, pw)
		if err != nil {
			return err
		}
		if data, err = json.Marshal(store.PasswordData{Hash: h}); err != nil {
			return err
		}
	}
	if err := o.q.UpdateCredentialUse(o.ctx, o.t.ID, cred.ID, data, o.now); err != nil {
		return err
	}
	o.addFactor(methodPassword, []string{"pwd"}, false)
	return o.factorDone()
}

// handlePasswordCreate processes a submit at the password_create step: a new
// password, the skip action (recovery flow) or the cancel action (settings flow).
func handlePasswordCreate(o *op, values map[string]json.RawMessage) error {
	if raw, found := values["action"]; found {
		var a string
		if err := json.Unmarshal(raw, &a); err != nil {
			return invalidValue("action")
		}
		switch {
		case a == "submit":
		case a == "skip" && o.f.Type == typeRecovery:
			return o.recoveryFinish(nil)
		case a == "cancel" && o.f.Type == typeSettings:
			return o.toSettings(nil)
		default:
			return invalidValue("action")
		}
	}
	switch o.f.Type {
	case typeSignIn, typeRegistration:
		if !o.d.Registration || !o.d.CodeVerified {
			return httpx.E(httpx.ErrFlowNotActive, "")
		}
	case typeRecovery, typeSettings:
		// The session of the recovery or of the settings flow.
		if o.d.IdentityID == "" || o.d.SessionID == "" {
			return httpx.E(httpx.ErrFlowNotActive, "")
		}
		if o.f.Type == typeSettings {
			// The person can stay at this step longer than the maximum age. Then the
			// flow goes to the step_up step, and the person gives the password after
			// it.
			recent, err := o.recentAuthentication()
			if err != nil {
				return err
			}
			if !recent {
				return o.requireRecentAuthentication(map[string]json.RawMessage{"action": json.RawMessage(`"change_password"`)})
			}
		}
	default:
		return httpx.E(httpx.ErrFlowNotActive, "")
	}
	pw, ok := str(values, "password")
	if !ok {
		return invalidValue("password")
	}
	if msg, err := o.checkNewPassword(pw); err != nil || msg != nil {
		if msg != nil {
			o.status = http.StatusBadRequest
			o.fb.node("password", *msg)
		}
		return err
	}
	hash, err := password.Hash(o.ctx, pw)
	if err != nil {
		return err
	}
	switch o.f.Type {
	case typeRecovery:
		// Each new password of the recovery flow is a password reset.
		if _, err := o.savePassword(hash); err != nil {
			return err
		}
		if err := o.passwordChanged(passwordReset); err != nil {
			return err
		}
		m := msgPasswordSaved
		return o.recoveryFinish(&m)
	case typeSettings:
		replaced, err := o.savePassword(hash)
		if err != nil {
			return err
		}
		// The first password of the identity is not a change.
		if replaced {
			if err := o.passwordChanged(passwordReplaced); err != nil {
				return err
			}
		}
		m := msgPasswordSaved
		return o.toSettings(&m)
	}
	return o.register(hash)
}

// checkNewPassword does the checks of a new password: the length, the identifiers of
// the person and the list of breached passwords. It returns the error message of the
// node password, or nil.
func (o *op) checkNewPassword(pw string) (*message, error) {
	normalized := password.Normalize(pw)
	minLen := o.t.Settings.MinPasswordLength()
	if n := utf8.RuneCountInString(normalized); n < minLen || n > password.MaxLength {
		m := msgPasswordLength(minLen)
		return &m, nil
	}
	identifiers := []string{o.d.Identifier}
	if o.d.IdentityID != "" {
		idfs, err := o.q.ListIdentifiers(o.ctx, o.t.ID, o.d.IdentityID)
		if err != nil {
			return nil, err
		}
		for _, idf := range idfs {
			identifiers = append(identifiers, idf.Value)
		}
	}
	if containsIdentifier(normalized, identifiers) {
		m := msgPasswordIdentifier
		return &m, nil
	}
	breached, err := o.e.d.Breached.Breached(o.ctx, pw, normalized)
	if err != nil {
		return nil, err
	}
	if breached {
		m := msgPasswordBreached
		return &m, nil
	}
	return nil, nil
}

// containsIdentifier tells if a normalized password contains one of the identifiers,
// without regard to case. A phone number (E.164) also counts without its plus sign.
func containsIdentifier(normalized string, identifiers []string) bool {
	lower := strings.ToLower(normalized)
	for _, v := range identifiers {
		v = strings.ToLower(password.Normalize(strings.TrimSpace(v)))
		if v == "" {
			continue
		}
		if strings.Contains(lower, v) {
			return true
		}
		if digits, ok := strings.CutPrefix(v, "+"); ok && digits != "" && strings.Contains(lower, digits) {
			return true
		}
	}
	return false
}

// savePassword keeps the new password hash of the identity of the flow. It replaces
// the earlier password, and writes the audit events and the events of the
// credentials. replaced tells that the identity had a password before. It adds the
// new password before it removes the earlier password. Thus a refusal of
// mayWriteCredential (addPassword) occurs before a removal.
func (o *op) savePassword(hash string) (replaced bool, err error) {
	// The row lock of the identity makes the replacement safe against a second flow.
	if _, err := o.q.GetIdentityForUpdate(o.ctx, o.t.ID, o.d.IdentityID); err != nil {
		return false, err
	}
	creds, err := o.q.ListCredentials(o.ctx, o.t.ID, o.d.IdentityID)
	if err != nil {
		return false, err
	}
	if err := o.addPassword(hash); err != nil {
		return false, err
	}
	for _, c := range creds {
		if c.Type != store.CredentialPassword {
			continue
		}
		if err := o.q.DeleteCredential(o.ctx, o.t.ID, o.d.IdentityID, c.ID); err != nil {
			return false, err
		}
		if err := o.credentialChanged(false, c); err != nil {
			return false, err
		}
		replaced = true
	}
	return replaced, nil
}

// The kinds of a password change, in the audit event identity.password_changed.
const (
	passwordReset    = "reset"
	passwordReplaced = "changed"
	passwordRemoved  = "removed"
)

// passwordChanged runs after a password reset (the recovery flow), and after a change
// or a removal of a password (the settings flow). It revokes each other active
// session of the identity, with its refresh tokens, and keeps the session of the
// flow (record 0032, OWASP ASVS V3.3.3). No tenant value changes this. The
// revocation is the revocation of DELETE /v1/sessions/{session_id}: each revoked
// session gets the audit event and the event of a sign-out. Then it writes the audit
// event identity.password_changed.
func (o *op) passwordChanged(kind string) error {
	if o.d.IdentityID == "" || o.d.SessionID == "" {
		return errors.New("flow: password change without a session")
	}
	actor := o.credentialActor()
	ctx := audit.WithActor(o.ctx, actor)
	var others []string
	p := store.Page{Limit: 200}
	for {
		ss, next, err := o.q.ListSessions(ctx, o.t.ID, o.d.IdentityID, true, p)
		if err != nil {
			return err
		}
		for _, s := range ss {
			if s.ID != o.d.SessionID {
				others = append(others, s.ID)
			}
		}
		if next == "" {
			break
		}
		p.Cursor = next
	}
	revoked := 0
	for _, sid := range others {
		err := o.e.revokeOwnSession(ctx, o.q, o.t, o.d.IdentityID, sid, o.now)
		var he *httpx.Error
		if errors.As(err, &he) && he.Code == httpx.ErrNotFound {
			// The session ended after the list.
			continue
		}
		if err != nil {
			return err
		}
		revoked++
	}
	return audit.Write(ctx, o.q, o.t.ID, audit.Entry{
		Action: "identity.password_changed", TargetType: "identity", TargetID: o.d.IdentityID, Actor: actor,
		Details: map[string]any{"flow_id": o.f.ID, "change": kind, "sessions_revoked": revoked},
	})
}

// addPassword adds a password credential to the identity of the flow. A refusal
// of mayWriteCredential returns an error, and the submit writes nothing.
func (o *op) addPassword(hash string) error {
	if ok, err := o.mayWriteCredential(o.d.IdentityID); err != nil || !ok {
		if err != nil {
			return err
		}
		return httpx.E(httpx.ErrFlowNotActive, "")
	}
	data, err := json.Marshal(store.PasswordData{Hash: hash})
	if err != nil {
		return err
	}
	c := &store.Credential{TenantID: o.t.ID, ID: id.New(id.Credential), IdentityID: o.d.IdentityID, Type: store.CredentialPassword, Data: data}
	if err := o.q.CreateCredential(o.ctx, c); err != nil {
		return err
	}
	return o.credentialChanged(true, c)
}

// startPasswordCreate goes to the password_create step of the settings flow. The
// sign_in flow must have the password method.
func (o *op) startPasswordCreate() error {
	ok, err := o.passwordSignIn()
	if err != nil {
		return err
	}
	if !ok {
		return invalidValue("action")
	}
	next := stepPasswordCreate
	o.f.Step = &next
	o.dirty = true
	return nil
}
