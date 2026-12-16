package flow

import (
	"context"
	"encoding/json"
	"time"

	"github.com/oathid/oathid/internal/i18n"
	"github.com/oathid/oathid/internal/store"
)

// label is the label of a node: a key and the English text.
type label struct {
	Key     string         `json:"key"`
	Text    string         `json:"text"`
	Context map[string]any `json:"context,omitempty"`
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
	Group      string            `json:"group,omitempty"`
	InputType  string            `json:"input_type,omitempty"`
	Required   *bool             `json:"required,omitempty"`
	Value      string            `json:"value,omitempty"`
	Ceremony   string            `json:"ceremony,omitempty"`
	Mediation  string            `json:"mediation,omitempty"`
	Options    json.RawMessage   `json:"options,omitempty"`
	Text       *message          `json:"text,omitempty"`
	Values     []string          `json:"values,omitempty"`
	Src        string            `json:"src,omitempty"`
	URL        string            `json:"url,omitempty"`
	Provider   string            `json:"provider,omitempty"`
	Width      int               `json:"width,omitempty"`
	Height     int               `json:"height,omitempty"`
	Label      *label            `json:"label,omitempty"`
	Hint       *label            `json:"hint,omitempty"`
	ValueLabel *label            `json:"value_label,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
	// Messages are the messages of the node. A redirect node has no messages: the
	// member is not in its schema (render leaves it nil).
	Messages []message `json:"messages,omitzero"`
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
	ClientID  string          `json:"client_id,omitempty"`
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

// msgCodeWait is the message for a request for a new code during the wait for the
// identifier.
func msgCodeWait(minutes int) message {
	return message{Key: "error.code_wait", Text: "Wait {minutes} minutes before you ask for a new code.", Type: "error",
		Context: map[string]any{"minutes": minutes}}
}

// msgResendWait is the message for a resend during the wait for the identifier.
func msgResendWait(minutes int) message {
	m := msgResendLimit
	m.Context = map[string]any{"minutes": minutes}
	return m
}

// feedback holds the messages of one response. The flow does not keep them.
type feedback struct {
	step  []message
	nodes map[string][]message
}

// keptFeedback is a feedback that the flow keeps for the reads of the flow
// (flowData.LinkFeedback).
type keptFeedback struct {
	Step  []message            `json:"step,omitempty"`
	Nodes map[string][]message `json:"nodes,omitempty"`
}

// keep returns the messages of fb for the flow data, or nil if fb has no message.
func (fb *feedback) keep() *keptFeedback {
	if len(fb.step) == 0 && len(fb.nodes) == 0 {
		return nil
	}
	return &keptFeedback{Step: fb.step, Nodes: fb.nodes}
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
	if def, ok := lookupStep(f.Type, *f.Step); ok {
		def.build(f, d, s)
	}
	return s
}

// viewCtx is the context of the view function of a step.
type viewCtx struct {
	e   *Engine
	ctx context.Context
	t   *store.Tenant
	f   *store.Flow
	d   *flowData
}

// view runs the view function of the current step, if the step has one.
func (e *Engine) view(ctx context.Context, t *store.Tenant, f *store.Flow, d *flowData) error {
	if f.State != stateActive || f.Step == nil {
		return nil
	}
	def, ok := lookupStep(f.Type, *f.Step)
	if !ok || def.view == nil {
		return nil
	}
	return def.view(&viewCtx{e: e, ctx: ctx, t: t, f: f, d: d})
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
			if resp.Step.Nodes[i].Type != "redirect" {
				resp.Step.Nodes[i].Messages = []message{}
			}
		}
		if fb == nil && d.LinkFeedback != nil {
			fb = &feedback{step: d.LinkFeedback.Step, nodes: d.LinkFeedback.Nodes}
		}
		// The messages of an upstream sign-in show at the step of the redirect
		// nodes.
		if resp.Step.Name == upstreamHome(f) {
			resp.Step.Messages = append(resp.Step.Messages, d.Notice...)
		}
		if fb != nil {
			resp.Step.Messages = append(resp.Step.Messages, fb.step...)
			for i, n := range resp.Step.Nodes {
				if n.Type != "redirect" {
					resp.Step.Nodes[i].Messages = append(resp.Step.Nodes[i].Messages, fb.nodes[n.Name]...)
				}
			}
		}
	}
	return resp
}
