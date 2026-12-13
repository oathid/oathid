package flow

import (
	"encoding/json"
	"time"

	"github.com/oathid/oathid/internal/i18n"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/store"
)

// label is the label of a node: a key and the English text.
type label struct {
	Key  string `json:"key"`
	Text string `json:"text"`
}

// message is a message of a node or of a step.
type message struct {
	Key     string         `json:"key"`
	Text    string         `json:"text"`
	Type    string         `json:"type"`
	Context map[string]any `json:"context,omitempty"`
}

// node is one UI node. The type selects the fields that the node has.
type node struct {
	Type       string            `json:"type"`
	Name       string            `json:"name"`
	InputType  string            `json:"input_type,omitempty"`
	Required   *bool             `json:"required,omitempty"`
	Value      string            `json:"value,omitempty"`
	Ceremony   string            `json:"ceremony,omitempty"`
	Mediation  string            `json:"mediation,omitempty"`
	Options    json.RawMessage   `json:"options,omitempty"`
	Text       *message          `json:"text,omitempty"`
	Label      *label            `json:"label,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
	Messages   []message         `json:"messages"`
}

// step is the current step of a flow.
type step struct {
	Name     string    `json:"name"`
	Nodes    []node    `json:"nodes"`
	Messages []message `json:"messages"`
}

// flowResponse is the Flow schema of the Flow API.
type flowResponse struct {
	ID        string          `json:"id"`
	Type      string          `json:"type"`
	Mode      string          `json:"mode"`
	State     string          `json:"state"`
	ClientID  string          `json:"client_id"`
	ReturnTo  *string         `json:"return_to"`
	Locale    string          `json:"locale"`
	IssuedAt  string          `json:"issued_at"`
	ExpiresAt string          `json:"expires_at"`
	CSRFToken string          `json:"csrf_token,omitempty"`
	FlowToken string          `json:"flow_token,omitempty"`
	Step      *step           `json:"step"`
	Result    json.RawMessage `json:"result"`
}

// The messages of release 0.1.
var (
	msgIdentifierInvalid  = message{Key: "error.identifier_invalid", Text: "Enter a valid email address.", Type: "error"}
	msgNameInvalid        = message{Key: "error.name_invalid", Text: "Enter a name of 200 characters or fewer.", Type: "error"}
	msgCodeExpired        = message{Key: "error.code_expired", Text: "The code expired. Ask for a new code.", Type: "error"}
	msgCodeInvalid        = message{Key: "error.code_invalid", Text: "The code is not correct.", Type: "error"}
	msgResendLimit        = message{Key: "error.resend_limit", Text: "You cannot get a new code now. Try again later.", Type: "error"}
	msgPasskeyInvalid     = message{Key: "error.passkey_invalid", Text: "The passkey is not valid. Try again.", Type: "error"}
	msgRegistrationFailed = message{Key: "error.registration_failed", Text: "The registration failed. Try again later.", Type: "error"}
)

// feedback holds the messages of one response. The flow does not keep them.
type feedback struct {
	step  []message
	nodes map[string][]message
}

func (fb *feedback) node(name string, m message) {
	if fb.nodes == nil {
		fb.nodes = map[string][]message{}
	}
	fb.nodes[name] = append(fb.nodes[name], m)
}

func boolPtr(v bool) *bool { return &v }

func inputNode(name, inputType string, required bool, l label, attrs map[string]string) node {
	return node{Type: "input", Name: name, InputType: inputType, Required: boolPtr(required), Label: &l, Attributes: attrs}
}

func buttonNode(name, value string, l label) node {
	return node{Type: "button", Name: name, Value: value, Label: &l}
}

// buildStep returns the nodes of the current step of the flow.
func buildStep(f *store.Flow, d *flowData) *step {
	if f.State != stateActive || f.Step == nil {
		return nil
	}
	s := &step{Name: *f.Step}
	switch *f.Step {
	case stepIdentifier:
		ac := "email"
		if f.Type == typeSignIn {
			ac = "username webauthn"
		}
		s.Nodes = append(s.Nodes, inputNode("identifier", "email", true,
			label{"field.identifier", "Email address"}, map[string]string{"autocomplete": ac}))
		if f.Type == typeRegistration {
			s.Nodes = append(s.Nodes, inputNode("name", "text", false,
				label{"field.name", "Name"}, map[string]string{"autocomplete": "name"}))
		}
		if f.Type == typeSignIn && d.has(methodPasskey) && len(d.PasskeyGetOptions) > 0 {
			s.Nodes = append(s.Nodes, node{
				Type: "passkey", Name: "passkey", Ceremony: "get", Mediation: "conditional",
				Options: d.PasskeyGetOptions, Label: &label{"button.passkey", "Sign in with a passkey"},
			})
		}
		if d.has(methodEmailCode) {
			s.Nodes = append(s.Nodes, buttonNode("method", methodEmailCode, label{"button.email_code", "Email me a code"}))
		}
	case stepCode:
		s.Nodes = append(s.Nodes,
			node{Type: "text", Name: "code_sent", Text: &message{
				Key: "info.code_sent", Text: "We sent a code to {address}.", Type: "info",
				Context: map[string]any{"address": identity.MaskEmail(d.Identifier)},
			}},
			inputNode("code", "code", true, label{"field.code", "Code"}, map[string]string{
				"autocomplete": "one-time-code", "inputmode": "numeric", "maxlength": "6", "pattern": "[0-9]{6}",
			}),
			buttonNode("action", "submit", label{"button.continue", "Continue"}),
			buttonNode("action", "resend", label{"button.resend", "Send a new code"}),
		)
	case stepPasskeyEnroll:
		s.Nodes = append(s.Nodes, node{Type: "text", Name: "passkey_offer", Text: &message{
			Key: "info.passkey_offer", Text: "Add a passkey to sign in faster next time.", Type: "info",
		}})
		if len(d.PasskeyCreateOptions) > 0 {
			s.Nodes = append(s.Nodes, node{
				Type: "passkey", Name: "passkey", Ceremony: "create", Mediation: "optional",
				Options: d.PasskeyCreateOptions, Label: &label{"button.passkey_create", "Add a passkey"},
			})
		}
		s.Nodes = append(s.Nodes, buttonNode("action", "skip", label{"button.skip", "Not now"}))
	}
	return s
}

// render returns the Flow response of the flow with the messages of fb.
func render(f *store.Flow, d *flowData, fb *feedback) flowResponse {
	resp := flowResponse{
		ID: f.ID, Type: f.Type, Mode: f.Mode, State: f.State, ClientID: f.ClientID, ReturnTo: f.ReturnTo,
		Locale:    d.Locale,
		IssuedAt:  f.CreatedAt.UTC().Format(time.RFC3339),
		ExpiresAt: f.ExpiresAt.UTC().Format(time.RFC3339),
		Step:      buildStep(f, d),
	}
	// A flow from before the locale selection has no locale.
	if resp.Locale == "" {
		resp.Locale = i18n.DefaultLocale
	}
	if f.Mode == modeBrowser && f.CSRFToken != nil {
		resp.CSRFToken = *f.CSRFToken
	}
	if len(f.Result) > 0 {
		resp.Result = f.Result
	}
	if resp.Step != nil {
		resp.Step.Messages = []message{}
		for i := range resp.Step.Nodes {
			resp.Step.Nodes[i].Messages = []message{}
		}
		if fb != nil {
			resp.Step.Messages = append(resp.Step.Messages, fb.step...)
			for i, n := range resp.Step.Nodes {
				resp.Step.Nodes[i].Messages = append(resp.Step.Nodes[i].Messages, fb.nodes[n.Name]...)
			}
		}
	}
	return resp
}
