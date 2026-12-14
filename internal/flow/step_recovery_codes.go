package flow

import (
	"encoding/json"

	"github.com/oathid/oathid/internal/store"
)

// The recovery_codes step of the settings flow. Only the response of the submit that
// made the codes shows them. A later read of the step shows the text node
// recovery_codes_shown, with the buttons done and new_recovery_codes.
func init() {
	registerStep(stepRecoveryCodes, stepDef{handle: handleRecoveryCodes, build: buildRecoveryCodes})
}

// buildRecoveryCodes adds the text node with the new codes in values and the done
// button. Without new codes, it adds the text node recovery_codes_shown and the
// buttons done and new_recovery_codes.
func buildRecoveryCodes(f *store.Flow, d *flowData, s *step) {
	if len(d.newCodes) > 0 {
		m := msgRecoveryCodes
		s.Nodes = append(s.Nodes,
			node{Type: "text", Name: "recovery_codes", Text: &m, Values: d.newCodes},
			buttonNode("action", "done", lblRecoveryCodesSaved),
		)
		return
	}
	m := msgRecoveryCodesShown
	s.Nodes = append(s.Nodes,
		node{Type: "text", Name: "recovery_codes_shown", Text: &m},
		buttonNode("action", "done", lblDone),
		buttonNode("action", "new_recovery_codes", lblRecoveryCodesNew),
	)
}

// handleRecoveryCodes processes the done action, which returns to the settings
// step, or the new_recovery_codes action, which makes a new set after a recent
// authentication.
func handleRecoveryCodes(o *op, values map[string]json.RawMessage) error {
	switch a, _ := str(values, "action"); a {
	case "done":
		m := msgCredentialAdded
		return o.toSettings(&m)
	case "new_recovery_codes":
		if !o.d.has(methodRecoveryCode) {
			return invalidValue("action")
		}
		return o.requireRecentAuthentication(map[string]json.RawMessage{"action": json.RawMessage(`"new_recovery_codes"`)})
	}
	return invalidValue("action")
}
