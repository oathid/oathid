package flow

// The verification flow: the identifier step and the code step make sure that the
// person controls the email address. It makes no session.
func init() {
	registerFlowKind(typeVerification, flowKind{result: verificationResult})
}

// verificationResult returns the result of a completed verification flow: a redirect
// to the return_to value.
func verificationResult(o *op) (any, error) {
	return map[string]any{"type": "redirect", "redirect_to": o.f.ReturnTo}, nil
}
