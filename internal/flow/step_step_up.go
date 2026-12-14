package flow

import "github.com/oathid/oathid/internal/store"

// The step_up step: the person confirms the identity with a method of the identity
// before a change, for example a change of a credential in the settings flow. The
// flow type gives the rule (flowKind.satisfied), the continuation
// (flowKind.authenticated) and the cancel action (flowKind.cancel). The step_up
// flow type can use the same step.
func init() {
	registerStep(stepStepUp, stepDef{handle: handleChoice, build: buildStepUp})
}

// buildStepUp adds the nodes of the step_up step.
func buildStepUp(f *store.Flow, d *flowData, s *step) {
	m := msgStepUp
	l := lblBackToApp
	buildChoice(d, s, node{Type: "text", Name: "step_up_intro", Text: &m}, &l)
}
