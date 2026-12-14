package flow

import (
	"encoding/json"

	"github.com/oathid/oathid/internal/store"
)

// The consent step of the sign_in flow (record 0005): the person accepts or denies the
// access of a client without the first-party flag to the scopes of an authorization
// request. The step shows one text node for each requested scope. After accept, OathID stores the
// consent and the flow completes. After deny, the client gets the OAuth error
// access_denied.
func init() {
	registerStep(stepConsent, stepDef{handle: handleConsent, build: buildConsent})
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

// buildConsent adds the nodes of the consent step.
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
	for _, scope := range cr.Scopes {
		s.Nodes = append(s.Nodes, node{Type: "text", Name: "scope." + scope, Text: scopeText(scope)})
	}
	s.Nodes = append(s.Nodes, buttonNode("action", "accept", lblAccept), buttonNode("action", "deny", lblDeny))
}
