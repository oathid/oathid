package flow

import "github.com/oathid/oathid/internal/store"

// The second_factor step of the sign_in and registration flows: after a first
// factor, if the factors are not sufficient (the identity has a second factor), the
// step offers the other methods of the identity. The session is made only after the
// second factor.
func init() {
	registerStep(stepSecondFactor, stepDef{handle: handleChoice, build: buildSecondFactor})
}

// buildSecondFactor adds the nodes of the second_factor step.
func buildSecondFactor(f *store.Flow, d *flowData, s *step) {
	m := msgSecondFactor
	buildChoice(d, s, node{Type: "text", Name: "second_factor_intro", Text: &m}, nil)
}
