package flow

import (
	"errors"

	"github.com/oathid/oathid/internal/store"
)

// The step_up step: the person confirms the identity with a method of the identity
// before a change, for example a change of a credential in the settings flow. The
// flow type gives the rule (flowKind.satisfied), the continuation
// (flowKind.authenticated) and the cancel action (flowKind.cancel). The step_up
// flow type uses the same step.
func init() {
	registerStep(stepStepUp, stepDef{handle: handleChoice, build: buildStepUp, view: viewStepUp})
}

// buildStepUp adds the nodes of the step_up step.
func buildStepUp(f *store.Flow, d *flowData, s *step) {
	m := msgStepUp
	l := lblBackToApp
	buildChoice(d, s, node{Type: "text", Name: "step_up_intro", Text: &m}, &l)
}

// viewStepUp reads the enabled connections of the identity for the redirect nodes,
// if the step offers the method connection (record 0032, item 75).
func viewStepUp(v *viewCtx) error {
	v.d.connections = v.d.connections[:0]
	if !v.d.offers(methodConnection) || !redirectsAllowed(v.f, v.d) {
		return nil
	}
	q := v.e.d.Store.Q()
	ids, err := q.ListIdentityConnections(v.ctx, v.t.ID, v.d.IdentityID)
	if err != nil {
		return err
	}
	for _, cid := range ids {
		c, err := q.GetConnection(v.ctx, v.t.ID, cid)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if stepUpConnection(c) {
			v.d.connections = append(v.d.connections, nodeOf(v.t, v.f, v.d, c))
		}
	}
	return nil
}
