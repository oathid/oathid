package flow

import (
	"encoding/json"

	"github.com/oathid/oathid/internal/store"
)

// The recovery_code step: the person enters one recovery code as a factor. The back
// action returns to the choice step of the flow type.
func init() {
	registerStep(stepRecoveryCode, stepDef{handle: handleRecoveryCode, build: buildRecoveryCode})
}

// buildRecoveryCode adds the input and the buttons of the recovery_code step.
func buildRecoveryCode(f *store.Flow, d *flowData, s *step) {
	s.Nodes = append(s.Nodes,
		inputNode("recovery_code", "text", true, lblRecoveryCode, map[string]string{
			"autocomplete": "one-time-code", "autocapitalize": "none", "spellcheck": "false", "maxlength": "19",
		}),
		buttonNode("action", "submit", lblContinue),
		buttonNode("action", "back", lblBack),
	)
}

// handleRecoveryCode processes a recovery code, or the back action.
func handleRecoveryCode(o *op, values map[string]json.RawMessage) error {
	if raw, found := values["action"]; found {
		var a string
		if err := json.Unmarshal(raw, &a); err != nil || (a != "submit" && a != "back") {
			return invalidValue("action")
		}
		if a == "back" {
			m, err := o.loadMethods()
			if err != nil {
				return err
			}
			choice := flowKinds[o.f.Type].choiceStep
			if choice == "" {
				choice = stepSecondFactor
			}
			return o.enterChoice(choice, m)
		}
	}
	code, ok := str(values, "recovery_code")
	if !ok {
		return invalidValue("recovery_code")
	}
	return o.recoveryFactor(code)
}
