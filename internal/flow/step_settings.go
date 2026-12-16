package flow

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/connectors"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/store"
)

func init() {
	registerStep(stepSettings, stepDef{handle: handleSettings, build: buildSettings, view: viewSettings})
}

// settingsView is the data of the settings step for one render. The flow does not
// store it.
type settingsView struct {
	creds []*store.Credential
	// account is the data of the profile and email groups.
	account  *accountView
	consents []*store.Consent
	// password tells that the sign_in flow of the tenant has the password method.
	// Only then does the step show the password group.
	password bool
	// connectionNames are the names of the connections of the credentials of the
	// type connection, by credential ID.
	connectionNames map[string]string
}

// viewSettings reads the credentials and the consents of the identity, the data of
// the profile and email groups, and the connections of the group connection.
func viewSettings(v *viewCtx) error {
	creds, err := v.e.d.Store.Q().ListCredentials(v.ctx, v.t.ID, v.d.IdentityID)
	if err != nil {
		return err
	}
	consents, err := v.e.d.Store.Q().ListConsents(v.ctx, v.t.ID, v.d.IdentityID)
	if err != nil {
		return err
	}
	methods, err := signInMethods(v.ctx, v.e.d.Store.Q(), v.t.ID)
	if err != nil {
		return err
	}
	names, err := viewLinks(v, creds)
	if err != nil {
		return err
	}
	v.d.settings = &settingsView{creds: creds, consents: consents, password: slices.Contains(methods, methodPassword),
		connectionNames: names}
	return viewAccount(v)
}

// credentialName returns the name of a credential, or the default name of its type.
func credentialName(c *store.Credential) string {
	if c.Name != nil && *c.Name != "" {
		return *c.Name
	}
	switch c.Type {
	case store.CredentialSecurityKey:
		return "Security key"
	case store.CredentialTOTP:
		return "Authenticator app"
	case store.CredentialPassword:
		return "Password"
	case store.CredentialConnection:
		return "Connection"
	}
	return "Passkey"
}

// credentialNodes returns the text node and the remove button of a credential.
func credentialNodes(c *store.Credential, group string) []node {
	var last any
	if c.LastUsedAt != nil {
		last = c.LastUsedAt.UTC().Format(time.RFC3339)
	}
	text := node{Type: "text", Name: "credential." + c.ID, Group: group, Text: credentialText(map[string]any{
		"credential_id": c.ID, "type": c.Type, "name": credentialName(c),
		"created_at": c.CreatedAt.UTC().Format(time.RFC3339), "last_used_at": last,
	})}
	remove := buttonNode("remove_credential", c.ID, lblRemove)
	remove.Group = group
	return []node{text, remove}
}

// buildSettings adds the nodes of the settings step: the groups profile, email,
// passkey, security_key, totp, recovery_codes, password, connection, consent and
// delete, and the done button.
func buildSettings(f *store.Flow, d *flowData, s *step) {
	buildAccountGroups(d, s)
	var creds []*store.Credential
	var consents []*store.Consent
	if d.settings != nil {
		creds, consents = d.settings.creds, d.settings.consents
	}
	group := func(typ string) {
		for _, c := range creds {
			if c.Type == typ {
				s.Nodes = append(s.Nodes, credentialNodes(c, typ)...)
			}
		}
	}
	createNode := func(name string, opts json.RawMessage, l label) {
		s.Nodes = append(s.Nodes, node{
			Type: "passkey", Name: name, Group: name, Ceremony: "create", Mediation: "optional", Options: opts, Label: &l,
		})
	}
	group(store.CredentialPasskey)
	if d.has(methodPasskey) && len(d.PasskeyCreateOptions) > 0 {
		createNode("passkey", d.PasskeyCreateOptions, lblPasskeyCreate)
	}
	group(store.CredentialSecurityKey)
	if d.has(methodSecurityKey) && len(d.SecurityKeyCreateOptions) > 0 {
		createNode("security_key", d.SecurityKeyCreateOptions, lblSecurityKeyCreate)
	}
	hasTOTP, mfa, recovery, left := false, false, false, 0
	for _, c := range creds {
		switch c.Type {
		case store.CredentialTOTP:
			hasTOTP, mfa = true, true
		case store.CredentialSecurityKey:
			mfa = true
		case store.CredentialRecoveryCodes:
			recovery = true
			left += recoveryLeft(c)
		}
	}
	group(store.CredentialTOTP)
	if d.has(methodTOTP) && !hasTOTP {
		b := buttonNode("action", "add_totp", lblTOTPAdd)
		b.Group = "totp"
		s.Nodes = append(s.Nodes, b)
	}
	if d.has(methodRecoveryCode) && (mfa || (recovery && left > 0)) {
		b := buttonNode("action", "new_recovery_codes", lblRecoveryCodesNew)
		b.Group = "recovery_codes"
		s.Nodes = append(s.Nodes,
			node{Type: "text", Name: "recovery_codes_left", Group: "recovery_codes", Text: recoveryCodesLeftText(left)}, b)
	}
	if d.settings != nil && d.settings.password {
		buildPasswordGroup(creds, s)
	}
	buildConnectionGroup(d, creds, s)
	s.Nodes = append(s.Nodes, consentNodes(consents)...)
	buildDeleteGroup(s)
	s.Nodes = append(s.Nodes, buttonNode("action", "done", lblDone))
}

// handleSettings processes a submit at the settings step. A recent authentication is
// necessary for each change of a credential, but not for a revocation of a consent.
func handleSettings(o *op, values map[string]json.RawMessage) error {
	if _, found := values["revoke_consent"]; found {
		return o.revokeConsent(values)
	}
	if raw, found := values["action"]; found {
		var a string
		if err := json.Unmarshal(raw, &a); err != nil {
			return invalidValue("action")
		}
		switch a {
		case "done":
			return o.complete()
		case "save_profile":
			// A change of the traits does not have to have a recent authentication.
			return o.saveProfile(values)
		case "change_email":
			if done, err := o.checkEmailChange(values); done || err != nil {
				return err
			}
		case "delete_account":
			// The deletion must have a recent authentication, as a change of a
			// credential.
		case "add_totp":
			if !o.d.has(methodTOTP) {
				return invalidValue("action")
			}
		case "new_recovery_codes":
			if !o.d.has(methodRecoveryCode) {
				return invalidValue("action")
			}
		case "set_password", "change_password":
			if ok, err := o.passwordSignIn(); err != nil || !ok {
				if err != nil {
					return err
				}
				return invalidValue("action")
			}
		default:
			return invalidValue("action")
		}
	} else if _, found := values["remove_credential"]; found {
		if _, ok := str(values, "remove_credential"); !ok {
			return invalidValue("remove_credential")
		}
	} else if _, found := values["passkey"]; found {
		if !o.d.has(methodPasskey) {
			return invalidValue("passkey")
		}
	} else if _, found := values["security_key"]; found {
		if !o.d.has(methodSecurityKey) {
			return invalidValue("security_key")
		}
	} else {
		return invalidValue("action")
	}
	return o.requireRecentAuthentication(values)
}

// applySettings applies a change of the settings step. The caller made sure that
// the authentication of the session is recent.
func applySettings(o *op, values map[string]json.RawMessage) error {
	switch a, _ := str(values, "action"); a {
	case "change_email":
		return o.startEmailChange(values)
	case "delete_account":
		return o.toDeleteAccount()
	case "set_password", "change_password":
		return o.startPasswordCreate()
	}
	if raw, found := values["passkey"]; found {
		return o.addSettingsWebAuthn(raw, store.CredentialPasskey)
	}
	if raw, found := values["security_key"]; found {
		return o.addSettingsWebAuthn(raw, store.CredentialSecurityKey)
	}
	if cid, ok := str(values, "remove_credential"); ok {
		return o.removeCredential(cid)
	}
	switch a, _ := str(values, "action"); a {
	case "add_totp":
		return o.startTOTPEnroll()
	case "new_recovery_codes":
		m, err := o.loadMethods()
		if err != nil {
			return err
		}
		if !m.mfa() && m.recoveryLeft == 0 {
			return invalidValue("action")
		}
		return o.makeRecoveryCodes()
	}
	return invalidValue("action")
}

// credentialActor is the actor of a change by the person.
func (o *op) credentialActor() audit.Actor {
	return audit.Actor{Type: audit.ActorIdentity, ID: o.d.IdentityID, IP: o.ip}
}

// credentialChanged writes the audit event and the event of a new or a removed
// credential.
func (o *op) credentialChanged(added bool, c *store.Credential) error {
	action, typ := "credential.added", events.CredentialAdded
	if !added {
		action, typ = "credential.removed", events.CredentialRemoved
	}
	details := map[string]any{"identity_id": o.d.IdentityID, "credential_type": c.Type}
	// The link of an account at a provider, and its removal, name the connection.
	if c.Type == store.CredentialConnection {
		var data store.ConnectionData
		if json.Unmarshal(c.Data, &data) == nil && data.ConnectionID != "" {
			details["connection_id"] = data.ConnectionID
		}
	}
	if err := audit.Write(o.ctx, o.q, o.t.ID, audit.Entry{
		Action: action, TargetType: "credential", TargetID: c.ID, Actor: o.credentialActor(), Details: details,
	}); err != nil {
		return err
	}
	return events.Emit(o.ctx, o.q, o.t.ID, typ, o.d.IdentityID, map[string]any{
		"identity_id": o.d.IdentityID, "credential_id": c.ID, "credential_type": c.Type,
		"actor": map[string]any{"type": audit.ActorIdentity, "id": o.d.IdentityID},
	})
}

// addSettingsWebAuthn registers a new passkey or a new security key of the
// identity. The credential keeps the transports of the registration response. The
// first second factor of the identity also makes the recovery codes.
func (o *op) addSettingsWebAuthn(raw json.RawMessage, typ string) error {
	nodeName, sd := "passkey", o.d.PasskeyCreate
	if typ == store.CredentialSecurityKey {
		nodeName, sd = "security_key", o.d.SecurityKeyCreate
	}
	fail := func(reason error) error {
		slog.InfoContext(o.ctx, "credential registration failed", "tenant", o.t.ID, "flow", o.f.ID, "type", typ, "err", reason)
		if err := o.toSettings(nil); err != nil {
			return err
		}
		o.status = http.StatusBadRequest
		o.fb.node(nodeName, msgPasskeyInvalid)
		return nil
	}
	if sd == nil {
		return fail(errors.New("no registration session"))
	}
	wa, err := o.e.webAuthnVerify(o.ctx, o.t)
	if err != nil {
		return err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(raw)
	if err != nil {
		return fail(err)
	}
	user := &waUser{id: []byte(o.d.IdentityID), name: o.d.Identifier}
	wc, err := wa.CreateCredential(user, *sd, parsed)
	if err != nil {
		return fail(err)
	}
	// Each path that adds a credential holds the row lock of the identity (proof.go).
	if _, err := o.q.GetIdentityForUpdate(o.ctx, o.t.ID, o.d.IdentityID); err != nil {
		return err
	}
	if ok, err := o.mayWriteCredential(o.d.IdentityID); err != nil || !ok {
		if err != nil {
			return err
		}
		return fail(errCredentialRefused)
	}
	if _, err := o.q.GetCredentialByWebAuthnID(o.ctx, o.t.ID, wc.ID); err == nil {
		return fail(errors.New("the passkey is already registered"))
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	data, err := json.Marshal(wc)
	if err != nil {
		return err
	}
	c := &store.Credential{
		TenantID: o.t.ID, ID: id.New(id.Credential), IdentityID: o.d.IdentityID, Type: typ,
		WebAuthnID: wc.ID, Data: data,
	}
	if err := o.q.CreateCredential(o.ctx, c); err != nil {
		return err
	}
	if err := o.credentialChanged(true, c); err != nil {
		return err
	}
	return o.secondFactorAdded(typ)
}

// secondFactorAdded continues after a new credential. After the first second factor
// (an authenticator app or a security key), the identity gets recovery codes and the
// flow shows them. Else the flow returns to the settings step.
func (o *op) secondFactorAdded(typ string) error {
	if typ == store.CredentialTOTP || typ == store.CredentialSecurityKey {
		// The row lock of the identity stops a second set from a second flow.
		if _, err := o.q.GetIdentityForUpdate(o.ctx, o.t.ID, o.d.IdentityID); err != nil {
			return err
		}
		m, err := o.loadMethods()
		if err != nil {
			return err
		}
		if m.recoveryLeft == 0 && o.d.has(methodRecoveryCode) {
			return o.makeRecoveryCodes()
		}
	}
	m := msgCredentialAdded
	return o.toSettings(&m)
}

// removeCredential removes a credential of the identity. It refuses the removal of
// the last sign-in method of the identity (lastSignInMethod). The removal of a link
// to a connection removes the account at the provider from the identity: the
// foreign key removes its row in connection_accounts. The next sign-in with that
// account is an upstream sign-in without a link (record 0032, item 30).
func (o *op) removeCredential(credentialID string) error {
	// The row lock of the identity makes the count of the passkeys safe against a
	// removal in a second flow.
	if _, err := o.q.GetIdentityForUpdate(o.ctx, o.t.ID, o.d.IdentityID); err != nil {
		return err
	}
	if ok, err := o.mayWriteCredential(o.d.IdentityID); err != nil || !ok {
		if err != nil {
			return err
		}
		return invalidValue("remove_credential")
	}
	creds, err := o.q.ListCredentials(o.ctx, o.t.ID, o.d.IdentityID)
	if err != nil {
		return err
	}
	var target *store.Credential
	for _, c := range creds {
		if c.ID == credentialID {
			target = c
		}
	}
	if target == nil || target.Type == store.CredentialRecoveryCodes {
		return invalidValue("remove_credential")
	}
	if target.Type == store.CredentialPasskey || target.Type == store.CredentialPassword ||
		target.Type == store.CredentialConnection {
		last, err := o.lastSignInMethod(creds, target)
		if err != nil {
			return err
		}
		if last {
			if err := o.toSettings(nil); err != nil {
				return err
			}
			o.status = http.StatusBadRequest
			o.fb.step = append(o.fb.step, msgLastMethod)
			return nil
		}
	}
	if err := o.q.DeleteCredential(o.ctx, o.t.ID, o.d.IdentityID, target.ID); err != nil {
		return err
	}
	if err := o.credentialChanged(false, target); err != nil {
		return err
	}
	if target.Type == store.CredentialPassword {
		if err := o.passwordChanged(passwordRemoved); err != nil {
			return err
		}
	}
	// Without a second factor, MFA is off: the recovery codes go too.
	secondFactors := 0
	for _, c := range creds {
		if c.ID != target.ID && (c.Type == store.CredentialTOTP || c.Type == store.CredentialSecurityKey) {
			secondFactors++
		}
	}
	if secondFactors == 0 {
		for _, c := range creds {
			if c.Type != store.CredentialRecoveryCodes {
				continue
			}
			if err := o.q.DeleteCredential(o.ctx, o.t.ID, o.d.IdentityID, c.ID); err != nil {
				return err
			}
			if err := o.credentialChanged(false, c); err != nil {
				return err
			}
		}
	}
	m := msgCredentialGone
	return o.toSettings(&m)
}

// lastSignInMethod tells if the passkey, the password or the link to a connection
// target is the last sign-in method of the identity (record 0032, item 79). Then the target can sign in, and no
// other method can sign in. A target that cannot sign in is not the last sign-in
// method. It reads the sign_in flow and the identifiers of the identity at the time
// of the removal. It does not use the identifier that the flow copied at its start.
// These methods can sign in:
//
//   - A passkey, if the sign_in flow has the passkey method
//   - A password (passwordSignInWith)
//   - A link to an enabled connection (connectionSignIn)
//   - An email code (emailSignInWith)
//   - An SMS code (smsSignInWith)
func (o *op) lastSignInMethod(creds []*store.Credential, target *store.Credential) (bool, error) {
	def, err := o.q.GetFlowDefinition(o.ctx, o.t.ID, typeSignIn)
	if err != nil {
		return false, err
	}
	idfs, err := o.q.ListIdentifiers(o.ctx, o.t.ID, o.d.IdentityID)
	if err != nil {
		return false, err
	}
	signIn := &flowData{Def: def.Definition}
	pwOK := passwordSignInWith(signIn, idfs)
	// credentialSignIn tells if the passkey, the password or the link to a
	// connection c can sign in. The identifier step refuses a passkey without the
	// passkey method.
	credentialSignIn := func(c *store.Credential) (bool, error) {
		switch c.Type {
		case store.CredentialPasskey:
			return signIn.has(methodPasskey), nil
		case store.CredentialPassword:
			return pwOK, nil
		case store.CredentialConnection:
			return o.connectionSignIn(c)
		}
		return false, nil
	}
	if ok, err := credentialSignIn(target); err != nil || !ok {
		return false, err
	}
	for _, c := range creds {
		if c.ID == target.ID {
			continue
		}
		if ok, err := credentialSignIn(c); err != nil || ok {
			return false, err
		}
	}
	return !emailSignInWith(signIn, idfs) && !o.smsSignInWith(signIn, idfs), nil
}

// passwordSignInWith tells if a password of the identity can sign in with the
// sign_in flow signIn. These conditions must be true:
//
//   - The flow has the password method.
//   - The identity has an owned identifier (store.Identifier.Owned) of a type that
//     the identifier input of the flow accepts (acceptsEmail, acceptsPhone).
//
// The identifier step of a password sign-in uses the same rules (parseIdentifier,
// store.FindSignInIdentifier). Thus an unverified email address from a hook, a
// connection or the profile step does not make the password a sign-in method. A
// phone number makes the password a sign-in method only if the flow also has the
// method sms_code.
func passwordSignInWith(signIn *flowData, idfs []store.Identifier) bool {
	if !signIn.has(methodPassword) {
		return false
	}
	for _, idf := range idfs {
		if !idf.Owned() {
			continue
		}
		if (idf.Type == identity.TypeEmail && signIn.acceptsEmail()) || (idf.Type == identity.TypePhone && signIn.acceptsPhone()) {
			return true
		}
	}
	return false
}

// connectionSignIn tells if the identity can sign in with the credential c of the
// type connection: its connection is enabled and has a supported type.
func (o *op) connectionSignIn(c *store.Credential) (bool, error) {
	var data store.ConnectionData
	if json.Unmarshal(c.Data, &data) != nil || data.ConnectionID == "" {
		return false, nil
	}
	conn, err := o.q.GetConnection(o.ctx, o.t.ID, data.ConnectionID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return conn.Enabled && connectors.Upstream(conn.Type), nil
}

// smsSignInWith tells if the identity can sign in with an SMS code with the sign_in
// flow signIn. The flow must have the method sms_code. The identity must have a
// verified phone number of a region in the list sms_countries of the tenant. A code
// to an unverified phone number alone signs in only to an identity without a
// credential and without a verified identifier (proof.go). Thus an unverified phone
// number is not a sign-in method of an identity with a credential.
func (o *op) smsSignInWith(signIn *flowData, idfs []store.Identifier) bool {
	if !signIn.has(methodSMSCode) {
		return false
	}
	for _, idf := range idfs {
		if idf.Type == identity.TypePhone && idf.Verified && slices.Contains(o.t.Settings.SMSCountries, identity.PhoneRegion(idf.Value)) {
			return true
		}
	}
	return false
}

// buildConnectionGroup adds the nodes of the group connection (record 0032, item 30).
// First come the text and the remove button of each link to a connection. Then come
// the redirect nodes link_connection of the connections of the view.
func buildConnectionGroup(d *flowData, creds []*store.Credential, s *step) {
	for _, c := range creds {
		if c.Type != store.CredentialConnection {
			continue
		}
		nodes := credentialNodes(c, "connection")
		if d.settings != nil && d.settings.connectionNames[c.ID] != "" {
			nodes[0].Text.Context["name"] = d.settings.connectionNames[c.ID]
		}
		s.Nodes = append(s.Nodes, nodes...)
	}
	s.Nodes = append(s.Nodes, linkNodes(d)...)
}

// buildPasswordGroup adds the nodes of the password group: the password with the
// change and remove buttons, or the button that sets a password.
func buildPasswordGroup(creds []*store.Credential, s *step) {
	for _, c := range creds {
		if c.Type != store.CredentialPassword {
			continue
		}
		nodes := credentialNodes(c, "password")
		change := buttonNode("action", "change_password", lblPasswordChange)
		change.Group = "password"
		s.Nodes = append(s.Nodes, nodes[0], change, nodes[1])
		return
	}
	b := buttonNode("action", "set_password", lblPasswordSet)
	b.Group = "password"
	s.Nodes = append(s.Nodes, b)
}

// emailSignInWith tells if the identity can sign in with an email code with the
// sign_in flow signIn. The flow must have the method email_code or magic_link. The
// identity must have a verified email address, as for an SMS code (smsSignInWith).
func emailSignInWith(signIn *flowData, idfs []store.Identifier) bool {
	if !slices.ContainsFunc(signIn.Def.Methods, isEmail) {
		return false
	}
	for _, idf := range idfs {
		if idf.Type == identity.TypeEmail && idf.Verified {
			return true
		}
	}
	return false
}
