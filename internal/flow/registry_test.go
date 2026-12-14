package flow

import (
	"reflect"
	"testing"

	"github.com/oathid/oathid/internal/session"
)

func TestRegistry(t *testing.T) {
	for _, name := range []string{stepIdentifier, stepCode, stepPasskeyEnroll} {
		if _, ok := steps[name]; !ok {
			t.Errorf("step %q is not registered", name)
		}
	}
	for _, name := range []string{typeSignIn, typeRegistration, typeVerification} {
		if _, ok := flowKinds[name]; !ok {
			t.Errorf("flow type %q is not registered", name)
		}
	}
	if got := flowKindList(); got != "registration, sign_in or verification" {
		t.Errorf("flowKindList = %q", got)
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
	if got := a.amr(); !reflect.DeepEqual(got, []string{"otp", "hwk", "user"}) {
		t.Errorf("amr = %v", got)
	}
	if got := a.methods(); !reflect.DeepEqual(got, []string{methodEmailCode, methodPasskey}) {
		t.Errorf("methods = %v", got)
	}
	if a.acr() != session.AAL2 {
		t.Errorf("acr = %s, want AAL2 for a passkey with user verification", a.acr())
	}
	b := authState{Factors: []factor{{Method: methodPasskey, AMR: []string{"hwk"}}}}
	if b.acr() != session.AAL1 {
		t.Errorf("acr = %s, want AAL1 for a passkey without user verification", b.acr())
	}
}
