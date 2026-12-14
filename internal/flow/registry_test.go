package flow

import (
	"reflect"
	"testing"

	"github.com/oathid/oathid/internal/session"
)

func TestRegistry(t *testing.T) {
	for _, name := range []string{stepIdentifier, stepCode, stepPasskeyEnroll, stepSecondFactor, stepStepUp, stepSettings, stepTOTPEnroll, stepLogout} {
		if _, ok := steps[name]; !ok {
			t.Errorf("step %q is not registered", name)
		}
	}
	for _, name := range []string{typeSignIn, typeRegistration, typeVerification, typeSettings, typeStepUp, typeRecovery, typeLogout} {
		if _, ok := flowKinds[name]; !ok {
			t.Errorf("flow type %q is not registered", name)
		}
	}
	// The list has only the types that POST /v1/flows accepts.
	if got := flowKindList(); got != "recovery, registration, settings, sign_in, step_up or verification" {
		t.Errorf("flowKindList = %q", got)
	}
	if k := flowKinds[typeLogout]; !k.internal || k.firstStep != stepLogout {
		t.Errorf("logout flow type = %+v", k)
	}
	expectPanic(t, "step", func() { registerStep(stepCode, steps[stepCode]) })
	expectPanic(t, "flow type", func() { registerFlowKind(typeVerification, flowKinds[typeVerification]) })
	if flowKinds[typeVerification].result == nil {
		t.Error("a second registration replaced the verification flow type")
	}
}

// expectPanic makes sure that fn panics.
func expectPanic(t *testing.T, what string, fn func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Errorf("a second registration of a %s did not panic", what)
		}
	}()
	fn()
}

func TestAuthState(t *testing.T) {
	var a authState
	if a.authenticated() || a.acr() != session.AAL1 || len(a.methods()) != 0 {
		t.Fatalf("empty state: %+v", a)
	}
	a.add(factor{Method: methodEmailCode, AMR: []string{"otp"}})
	if !a.authenticated() || a.acr() != session.AAL1 {
		t.Fatalf("email code: acr %s", a.acr())
	}
	a.add(factor{Method: methodPasskey, AMR: []string{"hwk", "user", "otp"}, UserVerified: true})
	if got := a.amr(); !reflect.DeepEqual(got, []string{"otp", "hwk", "user", "mfa"}) {
		t.Errorf("amr = %v", got)
	}
	if got := a.methods(); !reflect.DeepEqual(got, []string{methodEmailCode, methodPasskey}) {
		t.Errorf("methods = %v", got)
	}
	if a.acr() != session.AAL2 {
		t.Errorf("acr = %s, want AAL2 for two factors", a.acr())
	}
	uv := authState{Factors: []factor{{Method: methodPasskey, AMR: webAuthnAMR(true), UserVerified: true}}}
	if uv.acr() != session.AAL2 || !reflect.DeepEqual(uv.amr(), []string{"hwk", "user"}) {
		t.Errorf("passkey with user verification: %s %v", uv.acr(), uv.amr())
	}
	same := authState{Factors: []factor{{Method: methodEmailCode, AMR: []string{"otp"}}, {Method: methodEmailCode, AMR: []string{"otp"}}}}
	if same.acr() != session.AAL1 || !reflect.DeepEqual(same.amr(), []string{"otp"}) {
		t.Errorf("two email codes: %s %v", same.acr(), same.amr())
	}
	b := authState{Factors: []factor{{Method: methodPasskey, AMR: webAuthnAMR(false)}}}
	if b.acr() != session.AAL1 {
		t.Errorf("acr = %s, want AAL1 for a passkey without user verification", b.acr())
	}
}
