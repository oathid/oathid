package flow

import (
	"encoding/json"
	"errors"

	"github.com/oathid/oathid/internal/store"
)

// The consent step of the sign_in flow (record 0005): the person accepts or denies the
// access of a client without the first-party flag to the scopes of an authorization
// request. The step shows one text node for each requested scope. After accept, OathID stores the
// consent and the flow completes. After deny, the client gets the OAuth error
// access_denied.
func init() {
	registerStep(stepConsent, stepDef{handle: handleConsent, build: buildConsent, view: viewConsent})
}

const stepConsent = "consent"

// The labels and messages of the consent step and of the consent group of the
// settings step, with the English texts of the flow contract.
var (
	lblAccept          = label{Key: "button.accept", Text: "Allow"}
	lblDeny            = label{Key: "button.deny", Text: "Deny"}
	lblRevoke          = label{Key: "button.revoke", Text: "Revoke"}
	msgConsentRevoked  = message{Key: "success.consent_revoked", Text: "The consent is revoked.", Type: "success"}
	scopeTextsStandard = map[string]string{
		"openid":         "Your account ID",
		"profile":        "Your name and profile",
		"email":          "Your email address",
		"phone":          "Your phone number",
		"offline_access": "Access when you do not use the app",
	}
)

// scopeText returns the text of a requested scope. A scope of the tenant has the key
// scope.custom with the scope in the context.
func scopeText(scope string) *message {
	if text, ok := scopeTextsStandard[scope]; ok {
		return &message{Key: "scope." + scope, Text: text, Type: "info"}
	}
	return &message{Key: "scope.custom", Text: "Access to {scope}", Type: "info", Context: map[string]any{"scope": scope}}
}

// handleConsent processes a submit at the consent step: the action accept or deny.
func handleConsent(o *op, values map[string]json.RawMessage) error {
	action, ok := str(values, "action")
	if !ok || o.d.Consent == nil {
		return invalidValue("action")
	}
	switch action {
	case "accept":
		return o.acceptConsent()
	case "deny":
		return o.denyConsent()
	}
	return invalidValue("action")
}

// viewConsent reads the client before each render of the consent step. An
// administrator can remove scopes from the client while the step is open. Thus the
// step shows only the requested scopes that the client has at this time
// (Client.KeepScopes). For a deleted client, the step shows no scope.
func viewConsent(v *viewCtx) error {
	cr := v.d.Consent
	if cr == nil {
		return nil
	}
	cr.shown, cr.viewed = nil, true
	c, err := v.e.d.Store.Q().GetClient(v.ctx, v.t.ID, v.f.ClientID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	cr.shown = c.KeepScopes(cr.Scopes)
	return nil
}

// buildConsent adds the nodes of the consent step. It shows the scopes of the view
// of the step. Without a view, for example in the contract vectors, it shows the
// requested scopes.
func buildConsent(f *store.Flow, d *flowData, s *step) {
	cr := d.Consent
	if cr == nil {
		return
	}
	name := cr.ClientName
	if name == "" {
		name = f.ClientID
	}
	s.Nodes = append(s.Nodes, node{Type: "text", Name: "consent_request", Text: &message{
		Key: "info.consent_request", Text: "{client_name} wants access to your account.", Type: "info",
		Context: map[string]any{"client_name": name, "client_id": f.ClientID},
	}})
	scopes := cr.Scopes
	if cr.viewed {
		scopes = cr.shown
	}
	for _, scope := range scopes {
		s.Nodes = append(s.Nodes, node{Type: "text", Name: "scope." + scope, Text: scopeText(scope)})
	}
	s.Nodes = append(s.Nodes, buttonNode("action", "accept", lblAccept), buttonNode("action", "deny", lblDeny))
}
