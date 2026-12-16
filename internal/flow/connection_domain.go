package flow

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/oathid/oathid/internal/connectors"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/store"
)

// The email domains of the connections (issue #36, record 0032, items 31, 32, 57 and
// 67):
//
//   - In the step identifier of the sign_in and registration flows, an email address
//     with a domain of an enabled connection goes to the step connection, for each
//     method. OathID converts the domain of the address to lowercase IDNA ASCII, as
//     the Admin API stores the domains, and matches it exactly. The routing also
//     applies with the sign-in form uniform: the step shows the domain rule, not the
//     account.
//   - The step connection has the redirect node of the connection. The UI opens its
//     URL without a click only in the response of the submit.
//   - A native flow without return_to cannot open the provider, and a native flow
//     cannot use a SAML connection: the input identifier gets
//     error.connection_unavailable, and the flow stays at the step.
//   - After error.connection_account_exists from a connection, the flow does not
//     route the domains of that connection (item 30).

// stepConnection is the step of the domain routing.
const stepConnection = "connection"

func init() {
	registerStep(stepConnection, stepDef{handle: handleConnection, build: buildConnection, view: viewConnection})
}

// routedConnection is the connection of the email domain at the step connection.
type routedConnection struct {
	ConnectionID string `json:"connection_id"`
	// Name is the name of the connection at the time of the routing.
	Name string `json:"name"`
}

// The labels and messages of the domain routing.
var (
	msgConnectionUnavailable = message{Key: "error.connection_unavailable",
		Text: "This app cannot open the sign-in of your organization.", Type: "error"}
	lblChangeIdentifier = label{Key: "button.change_identifier", Text: "Use a different email address"}
)

// routeDomain sends an email address with a domain of a connection to the step
// connection. It returns true if the domain has a connection: then the submit has
// its result.
func (o *op) routeDomain(raw string) (bool, error) {
	if !signInOrRegistration(o.f.Type) {
		return false, nil
	}
	typ, value, ok := o.d.normalizeIdentifier(raw)
	if !ok || typ != identity.TypeEmail {
		return false, nil
	}
	domain := identity.EmailDomain(value)
	if domain == "" {
		return false, nil
	}
	c, err := o.q.FindDomainConnection(o.ctx, o.t.ID, domain)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !connectors.Upstream(c.Type) || slices.Contains(o.d.Unrouted, c.ID) {
		return false, nil
	}
	// A native flow without return_to, or a SAML connection in a native flow (record
	// 0032, item 81), cannot open the provider.
	if !redirectsAllowed(o.f, o.d) || !usable(o.f, c) {
		o.status = http.StatusBadRequest
		o.fb.node("identifier", msgConnectionUnavailable)
		return true, nil
	}
	o.d.Routed = &routedConnection{ConnectionID: c.ID, Name: c.Name}
	next := stepConnection
	o.f.Step = &next
	o.dirty = true
	return true, nil
}

// viewConnection reads the connection of the email domain for the redirect node. A
// connection that is not enabled at this time gives no node.
func viewConnection(v *viewCtx) error {
	v.d.connections = v.d.connections[:0]
	if v.d.Routed == nil || !redirectsAllowed(v.f, v.d) {
		return nil
	}
	c, err := v.e.d.Store.Q().GetConnection(v.ctx, v.t.ID, v.d.Routed.ConnectionID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if usable(v.f, c) {
		v.d.connections = append(v.d.connections, nodeOf(v.t, v.f, v.d, c))
	}
	return nil
}

// buildConnection adds the nodes of the step connection: the text with the name of
// the connection, the redirect node, and the button back.
func buildConnection(_ *store.Flow, d *flowData, s *step) {
	name := ""
	if d.Routed != nil {
		name = d.Routed.Name
	}
	if len(d.connections) > 0 {
		name = d.connections[0].Name
	}
	m := message{Key: "info.connection_domain", Text: "Your organization uses {name} for the sign-in.", Type: "info",
		Context: map[string]any{"name": name}}
	s.Nodes = append(s.Nodes, node{Type: "text", Name: "connection_domain", Text: &m})
	s.Nodes = append(s.Nodes, redirectNodes(d, "")...)
	s.Nodes = append(s.Nodes, buttonNode("action", "back", lblChangeIdentifier))
}

// handleConnection processes a submit at the step connection: only the action back,
// which returns to the step identifier.
func handleConnection(o *op, values map[string]json.RawMessage) error {
	if a, ok := str(values, "action"); !ok || a != "back" {
		return invalidValue("action")
	}
	return o.toHome()
}
