package flow

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/oathid/oathid/ext/social"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

// The account linking (issue #39, record 0032, items 29, 30, 53 and 56). OathID never
// links an account at a provider automatically, also with a verified email address.
// The person signs in with a method of the identity first. Two ways:
//
//   - In the sign_in flow: after error.connection_account_exists, the flow keeps the
//     account at the provider (flowData.Linkable). After a sign-in to the identity of
//     the address (with the second factor of the identity, if it has one), the step
//     link_connection asks for the link. A sign-in to a different identity removes
//     the kept account: a link to a different identity is not possible. The end of
//     the flow and a move to a different browser (dropBrowserState) also remove it.
//   - In the settings flow, in browser mode only: the group connection has a redirect
//     node link_connection for each enabled connection with a button. The identity
//     must not have an account at the connection. A recent sign-in is necessary for
//     the start, as for each change of a credential (record 0023). The callback
//     links the account and the step settings shows the result.
//
// One account at a provider gives one identity: the primary key of
// connection_accounts. No log contains the subject, the address or the claims.

// stepLinkConnection asks for the link of the kept account after a sign-in.
const stepLinkConnection = "link_connection"

func init() {
	registerStep(stepLinkConnection, stepDef{handle: handleLinkConnection, build: buildLinkConnection})
}

// linkableAccount is the account at a provider that the sign_in flow keeps after
// error.connection_account_exists. Subject and Account are personal data: no log
// contains them.
type linkableAccount struct {
	ConnectionID string `json:"connection_id"`
	// Name is the name of the connection for the texts.
	Name    string `json:"name"`
	Subject string `json:"subject"`
	// Account is the address that the provider gave for the account: the identifier
	// of the identity that stopped the registration. The step link_connection shows
	// it.
	Account string `json:"account"`
	// IdentityID is the identity of that identifier. Only a sign-in to this identity
	// gets the step link_connection.
	IdentityID string `json:"identity_id"`
}

// The texts of the account linking.
func msgConnectionAccountExists(name string) message {
	return message{Key: "error.connection_account_exists",
		Text: "An account with this email address exists. Sign in with a different method.", Type: "error",
		Context: map[string]any{"name": name}}
}

func msgConnectionLinkHint(name string) message {
	return message{Key: "info.connection_link_hint", Text: "Sign in with your other method. Then you can link {name}.",
		Type: "info", Context: map[string]any{"name": name}}
}

func msgConnectionLinked(name string) message {
	return message{Key: "success.connection_linked", Text: "{name} is linked.", Type: "success",
		Context: map[string]any{"name": name}}
}

func msgConnectionLinkedOther(name string) message {
	return message{Key: "error.connection_linked_other", Text: "This {name} account belongs to a different account.",
		Type: "error", Context: map[string]any{"name": name}}
}

// lblConnectionLink is the label of a button or a redirect node that links the
// connection with the name.
func lblConnectionLink(name string) label {
	return label{Key: "button.connection_link", Text: "Link " + name, Context: map[string]any{"name": name}}
}

// linkHintNodes returns the text node connection_link_hint of the identifier step of
// a sign_in flow that keeps an account for a link, else no node.
func linkHintNodes(f *store.Flow, d *flowData) []node {
	if f.Type != typeSignIn || d.Linkable == nil {
		return nil
	}
	m := msgConnectionLinkHint(d.Linkable.Name)
	return []node{{Type: "text", Name: "connection_link_hint", Text: &m}}
}

// askLink goes to the step link_connection after the authentication of a sign-in, if
// the flow keeps an account for the identity of the flow. askLink removes a kept
// account of a different identity, because the person did not sign in to the
// identity of the address. It also removes the kept account if the identity has an
// account at the connection: as in the settings flow, an identity has one account at
// each connection. askLink returns true if the flow goes to the step.
func (o *op) askLink() (bool, error) {
	k := o.d.Linkable
	if k == nil {
		return false, nil
	}
	drop := o.f.Type != typeSignIn || o.d.IdentityID == "" || k.IdentityID != o.d.IdentityID
	if !drop {
		has, err := o.hasAccountAt(k.ConnectionID)
		if err != nil {
			return false, err
		}
		drop = has
	}
	if drop {
		o.d.Linkable, o.dirty = nil, true
		return false, nil
	}
	next := stepLinkConnection
	o.f.Step = &next
	o.dirty = true
	return true, nil
}

// hasAccountAt tells if the identity of the flow has an account at the connection.
func (o *op) hasAccountAt(connectionID string) (bool, error) {
	ids, err := o.q.ListIdentityConnections(o.ctx, o.t.ID, o.d.IdentityID)
	if err != nil {
		return false, err
	}
	return slices.Contains(ids, connectionID), nil
}

// buildLinkConnection adds the nodes of the step link_connection: the text with the
// connection and the account, and the buttons link and skip.
func buildLinkConnection(_ *store.Flow, d *flowData, s *step) {
	name, account := "", ""
	if d.Linkable != nil {
		name, account = d.Linkable.Name, d.Linkable.Account
	}
	m := message{Key: "info.connection_link",
		Text: "Link the {name} account {account} to your account? Then you can sign in with {name}.", Type: "info",
		Context: map[string]any{"name": name, "account": account}}
	s.Nodes = append(s.Nodes, node{Type: "text", Name: "link_connection", Text: &m},
		buttonNode("action", "link", lblConnectionLink(name)), buttonNode("action", "skip", lblSkip))
}

// handleLinkConnection processes a submit at the step link_connection: the action
// link or skip. After the two, the sign-in continues: the profile step, the consent
// step or the result. A next step shows the message of the link.
func handleLinkConnection(o *op, values map[string]json.RawMessage) error {
	a, ok := str(values, "action")
	if !ok || (a != "link" && a != "skip") {
		return invalidValue("action")
	}
	k := o.d.Linkable
	o.d.Linkable, o.dirty = nil, true
	if a == "link" && k != nil && k.IdentityID == o.d.IdentityID {
		if err := o.linkKept(k); err != nil {
			return err
		}
	}
	if kind := flowKinds[o.f.Type]; kind.authenticated != nil {
		return kind.authenticated(o)
	}
	return signInAuthenticated(o)
}

// linkKept links the kept account to the identity of the flow. A connection that is
// not enabled at this time gives error.connection_failed, and the sign-in continues
// without the link.
func (o *op) linkKept(k *linkableAccount) error {
	c, err := o.q.GetConnection(o.ctx, o.t.ID, k.ConnectionID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !usable(o.f, c)) {
		slog.InfoContext(o.ctx, "account link failed", "tenant", o.t.ID, "flow", o.f.ID, "connection", k.ConnectionID,
			"err", "the connection is not enabled")
		o.fb.step = append(o.fb.step, msgConnectionFailed(k.Name))
		return nil
	}
	if err != nil {
		return err
	}
	return o.linkAccount(c, k.Subject)
}

// linkAccount links the account with the subject at the connection c to the identity
// of the flow. The identity gets a credential of the type connection, and the
// account gets its row in connection_accounts. linkAccount adds the message of the
// result to the step:
//
//   - success.connection_linked
//   - error.connection_linked_other if a different identity has the account. One
//     account at a provider gives one identity.
//   - error.connection_failed if the identity has a different account at the
//     connection, or after a race with a removal
func (o *op) linkAccount(c *store.Connection, subject string) error {
	failed := func(cause string) error {
		slog.InfoContext(o.ctx, "account link failed", "tenant", o.t.ID, "flow", o.f.ID, "connection", c.ID, "err", cause)
		o.fb.step = append(o.fb.step, msgConnectionFailed(c.Name))
		return nil
	}
	// The row lock of the identity stops a second account at the connection from a
	// second flow, and a removal at the same time (removeCredential).
	if _, err := o.q.GetIdentityForUpdate(o.ctx, o.t.ID, o.d.IdentityID); err != nil {
		return err
	}
	if ok, err := o.mayWriteCredential(o.d.IdentityID); err != nil || !ok {
		if err != nil {
			return err
		}
		return failed(errCredentialRefused.Error())
	}
	linkedTo := func() (bool, error) {
		cred, err := o.q.GetConnectionCredential(o.ctx, o.t.ID, c.ID, subject)
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if cred.IdentityID == o.d.IdentityID {
			o.fb.step = append(o.fb.step, msgConnectionLinked(c.Name))
		} else {
			o.fb.step = append(o.fb.step, msgConnectionLinkedOther(c.Name))
		}
		return true, nil
	}
	if linked, err := linkedTo(); linked || err != nil {
		return err
	}
	if has, err := o.hasAccountAt(c.ID); err != nil || has {
		if err != nil {
			return err
		}
		return failed("the identity has a different account at the connection")
	}
	data, err := json.Marshal(store.ConnectionData{ConnectionID: c.ID})
	if err != nil {
		return err
	}
	cred := &store.Credential{TenantID: o.t.ID, ID: id.New(id.Credential), IdentityID: o.d.IdentityID,
		Type: store.CredentialConnection, Data: data}
	// The savepoint removes the credential if a different flow linked the account
	// at the same time.
	err = o.q.Savepoint(o.ctx, func(q *store.Q) error {
		if err := q.CreateCredential(o.ctx, cred); err != nil {
			return err
		}
		return q.CreateConnectionAccount(o.ctx, o.t.ID, c.ID, subject, cred.ID)
	})
	if errors.Is(err, store.ErrDuplicate) {
		if linked, err := linkedTo(); linked || err != nil {
			return err
		}
		return failed("a different flow changed the link of the account at the same time")
	}
	if err != nil {
		return err
	}
	if err := o.credentialChanged(true, cred); err != nil {
		return err
	}
	o.fb.step = append(o.fb.step, msgConnectionLinked(c.Name))
	return nil
}

// upstreamLink links the account at the provider to the identity of a settings flow,
// after the start of a redirect node link_connection (record 0032, items 30 and 56).
// The step settings shows the result. The authentication of the session must also
// be recent at the callback: the provider can take some minutes. Else the flow goes
// to the step step_up without the link, as at the start (linkStepUp).
func (o *op) upstreamLink(c *store.Connection, acct social.Account) error {
	o.d.Upstream, o.dirty = nil, true
	if acct.Subject == "" || len(acct.Subject) > 255 {
		return o.upstreamFailed(c, "the account has no valid subject")
	}
	recent, err := o.recentAuthentication()
	if err != nil {
		return err
	}
	if !recent {
		return o.toLinkStepUp()
	}
	return o.linkAccount(c, acct.Subject)
}

// toLinkStepUp sends a settings flow to the step step_up before a link. The flow
// keeps no pending change: the link is not a value of a submit. After the
// authentication, the flow returns to the step settings, and the person selects the
// link again.
func (o *op) toLinkStepUp() error {
	o.d.Pending, o.d.Auth.Factors, o.d.Notice = nil, nil, nil
	o.d.Attempts, o.d.Resends = 0, 0
	m, err := o.loadMethods()
	if err != nil {
		return err
	}
	return o.enterChoice(stepStepUp, m)
}

// linkStepUp makes sure that the authentication of the session of a settings flow
// is recent before the start of a link (record 0023). If it is not recent, the flow
// goes to the step step_up and linkStepUp returns true. After the authentication,
// the flow returns to the step settings, and the person selects the link again.
func (e *Engine) linkStepUp(r *http.Request, t *store.Tenant, flowID string) (bool, error) {
	ctx := r.Context()
	stepped := false
	err := e.d.Store.Tx(ctx, func(q *store.Q) error {
		f, err := q.GetFlowForUpdate(ctx, t.ID, flowID)
		if err != nil {
			return err
		}
		if err := checkBinding(r, t, f, false); err != nil {
			return err
		}
		if err := precheck(f, stepSettings, time.Now()); err != nil {
			if errors.Is(err, errExpired) {
				return httpx.E(httpx.ErrFlowExpired, "")
			}
			return err
		}
		d, err := decodeData(f)
		if err != nil {
			return err
		}
		o := &op{e: e, r: r, ctx: ctx, q: q, t: t, f: f, d: d, now: time.Now().UTC(), ip: httpx.ClientIP(r), status: http.StatusOK}
		recent, err := o.recentAuthentication()
		if err != nil || recent {
			return err
		}
		stepped = true
		if err := o.toLinkStepUp(); err != nil {
			return err
		}
		return o.save()
	})
	return stepped, err
}

// linkNodes returns a redirect node link_connection in the group connection for each
// connection of the view (record 0032, item 30).
func linkNodes(d *flowData) []node {
	out := make([]node, 0, len(d.connections))
	for _, c := range d.connections {
		l := lblConnectionLink(c.Name)
		out = append(out, node{Type: "redirect", Name: "link_connection", Group: "connection", Value: c.ID, URL: c.URL,
			Provider: c.Provider, Label: &l})
	}
	return out
}

// viewLinks reads the data of the group connection of the settings step. It returns
// the names of the connections of the credentials. In browser mode, it also reads
// the enabled connections with a button that the identity does not have. A native
// settings flow has no redirect node link_connection (record 0032, item 53).
func viewLinks(v *viewCtx, creds []*store.Credential) (map[string]string, error) {
	q := v.e.d.Store.Q()
	names := map[string]string{}
	for _, c := range creds {
		if c.Type != store.CredentialConnection {
			continue
		}
		var data store.ConnectionData
		if json.Unmarshal(c.Data, &data) != nil || data.ConnectionID == "" {
			continue
		}
		conn, err := q.GetConnection(v.ctx, v.t.ID, data.ConnectionID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		names[c.ID] = conn.Name
	}
	v.d.connections = v.d.connections[:0]
	if v.f.Mode != modeBrowser {
		return names, nil
	}
	linked, err := q.ListIdentityConnections(v.ctx, v.t.ID, v.d.IdentityID)
	if err != nil {
		return nil, err
	}
	cs, err := q.ListEnabledConnections(v.ctx, v.t.ID)
	if err != nil {
		return nil, err
	}
	for _, c := range cs {
		if !usable(v.f, c) || !c.Config.HasButton() || slices.Contains(linked, c.ID) {
			continue
		}
		v.d.connections = append(v.d.connections, nodeOf(v.t, v.f, v.d, c))
	}
	return names, nil
}
