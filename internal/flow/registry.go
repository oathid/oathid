package flow

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/oathid/oathid/internal/store"
)

// stepDef is one step of the state machine: the handler of a submit and the builder
// of the UI nodes. Each step has its own file, and the file registers the step in
// its init function.
type stepDef struct {
	// handle processes the values of a submit at the step. It runs in the
	// transaction of the submit.
	handle func(o *op, values map[string]json.RawMessage) error
	// build adds the UI nodes of the step to s.
	build func(f *store.Flow, d *flowData, s *step)
	// view reads the data that build needs from the store, before each render. It
	// keeps the data in the fields of d that are not stored. It is optional.
	view func(v *viewCtx) error
}

// steps holds the steps by name.
var steps = map[string]stepDef{}

// registerStep adds a step to the state machine. It panics if the name is already
// registered, because that is a programming error.
func registerStep(name string, def stepDef) {
	if _, dup := steps[name]; dup {
		panic(fmt.Sprintf("flow: step %q is registered two times", name))
	}
	if def.handle == nil || def.build == nil {
		panic(fmt.Sprintf("flow: step %q has no handler or no builder", name))
	}
	steps[name] = def
}

// flowKind is one flow type. Each flow type has its own file, and the file
// registers the type in its init function.
type flowKind struct {
	// prepare changes the data of a new flow before the engine stores it, for
	// example to add the passkey options. It is optional.
	prepare func(ctx context.Context, e *Engine, t *store.Tenant, d *flowData)
	// start changes a new flow and its data before the engine stores them, after
	// prepare. An error stops the start of the flow. It is optional.
	start func(ctx context.Context, e *Engine, t *store.Tenant, f *store.Flow, d *flowData) error
	// result returns the result of the completed flow. It is optional: the default
	// is the result of a sign-in (defaultResult).
	result func(o *op) (any, error)

	// session tells that the flow starts only with the current session and belongs
	// to that session.
	session bool
	// code tells that a native flow of the current session gives an authorization
	// code. Thus its start must have the PKCE values.
	code bool
	// firstStep is the step of a new flow. The default is the identifier step.
	firstStep string
	// choiceStep is the step that offers the authentication methods when the flow
	// needs one more factor: second_factor or step_up. The default is
	// second_factor.
	choiceStep string
	// satisfied tells if the factors a are sufficient for the identity with the
	// methods m. It is optional: the default is the rule of a sign-in
	// (signInSatisfied). The rule reads the factors only from a. op.satisfied gives
	// it only the factors of the identity of the flow (authState.of).
	satisfied func(a *authState, m *identityMethods) bool
	// authenticated continues the flow when the factors are sufficient. It is
	// optional: the default makes the session and completes the flow.
	authenticated func(o *op) error
	// cancel processes the cancel action at the choice step. It is optional: the
	// default fails the flow.
	cancel func(o *op) error
	// internal tells that only OathID starts the flow, for example the end session
	// endpoint. POST /v1/flows refuses the type.
	internal bool
	// noRisk tells that the submits of the flow only decrease the risk, for example
	// a sign-out. The risk engine does not evaluate them.
	noRisk bool

	// steps are the steps of the flow type that replace the shared step of the
	// same name. They are optional. Use lookupStep to find the step of a flow.
	steps map[string]stepDef
	// codeEmail is the template kind of the email with the code. The default is
	// i18n.KindCode.
	codeEmail string
	// verifiedOnly tells that the identifier step sends a code only to a verified
	// address of an active identity. An unknown address does not register.
	verifiedOnly bool
}

// flowKinds holds the flow types by name.
var flowKinds = map[string]flowKind{}

// registerFlowKind adds a flow type. It panics if the name is registered, or if a
// step of the flow type has no handler or no builder.
func registerFlowKind(name string, k flowKind) {
	if _, dup := flowKinds[name]; dup {
		panic(fmt.Sprintf("flow: flow type %q is registered two times", name))
	}
	for s, def := range k.steps {
		if def.handle == nil || def.build == nil {
			panic(fmt.Sprintf("flow: step %q of flow type %q has no handler or no builder", s, name))
		}
	}
	flowKinds[name] = k
}

// lookupStep returns the step of a flow type: the step of the flow type, else the
// shared step of the name.
func lookupStep(flowType, name string) (stepDef, bool) {
	if def, ok := flowKinds[flowType].steps[name]; ok {
		return def, true
	}
	def, ok := steps[name]
	return def, ok
}

// flowKindList returns the names of the flow types that POST /v1/flows accepts, in
// sorted sequence, for an error detail: "a, b or c".
func flowKindList() string {
	names := make([]string, 0, len(flowKinds))
	for n, k := range flowKinds {
		if !k.internal {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}
