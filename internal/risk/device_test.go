package risk_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/store"
)

// deviceCodeSend requests a new code with the input from the engine.
func deviceCodeSend(t *testing.T, s *store.Store, e *risk.Engine, tn *store.Tenant, in risk.Input) time.Duration {
	t.Helper()
	var wait time.Duration
	err := s.Tx(context.Background(), func(q *store.Q) error {
		var err error
		wait, err = e.CodeSend(context.Background(), q, tn, in)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return wait
}

// TestDeviceCounters makes sure that a submit of a known device uses the counters of
// the device (issue #142):
//   - The shared budget of the identifier and the block of the source do not apply.
//   - Its code sends and incorrect codes do not count for the identifier or the
//     source.
//   - The device has its own budget with the same rules.
func TestDeviceCounters(t *testing.T) {
	s, tn := setup(t)
	ctx := context.Background()
	e := risk.New(s)
	var ident *store.Identity
	err := s.Tx(ctx, func(q *store.Q) error {
		var err error
		ident, err = identity.Create(ctx, q, tn.ID, identity.CreateParams{Traits: []byte(`{"email":"ada@example.com"}`)})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	const ip = "203.0.113.9"
	shared := risk.Input{IP: ip, Identifier: "ada@example.com", IdentityID: ident.ID, FlowID: "flw_x"}
	// The attacker uses the shared budget: 10 incorrect codes block the source, and
	// the identifier gets the maximum delay. The 3 free codes of the identifier are
	// used.
	for i := 0; i < 10; i++ {
		codeFailure(t, s, e, tn, shared)
	}
	for i := 0; i < 3; i++ {
		deviceCodeSend(t, s, e, tn, shared)
	}
	if w := deviceCodeSend(t, s, e, tn, shared); w <= 0 {
		t.Fatal("the shared budget has no wait")
	}
	submit := shared
	submit.CodeSubmit = true
	if d := evaluate(t, e, tn, submit); d.Action != risk.Block {
		t.Fatalf("shared decision %+v", d)
	}

	// The owner from the same source, with the device: no block, no delay, no wait.
	dev := shared
	dev.DeviceID = "dvc_owner"
	devSubmit := dev
	devSubmit.CodeSubmit = true
	if d := evaluate(t, e, tn, devSubmit); d.Action != risk.Allow {
		t.Fatalf("device decision %+v", d)
	}
	devResend := dev
	devResend.CodeResend = true
	if d := evaluate(t, e, tn, devResend); d.Action != risk.Allow {
		t.Fatalf("device resend %+v", d)
	}
	err = s.Tx(ctx, func(q *store.Q) error {
		until, err := e.SourceBlocked(ctx, q, tn, dev)
		if err == nil && until != nil {
			t.Errorf("source block for the device until %v", until)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if w := deviceCodeSend(t, s, e, tn, dev); w != 0 {
		t.Fatalf("device code: wait %v", w)
	}

	// The incorrect codes of the device count only for the device.
	sharedBefore, err := s.Q().CountRiskSignals(ctx, tn.ID, "code_failure", "ada@example.com", time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	ipBefore, err := s.Q().CountRiskSignals(ctx, tn.ID, "code_failure_ip", ip, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if until := codeFailure(t, s, e, tn, dev); until != nil {
			t.Fatalf("device failure %d: block until %v", i+1, until)
		}
	}
	sharedAfter, _ := s.Q().CountRiskSignals(ctx, tn.ID, "code_failure", "ada@example.com", time.Now().Add(-time.Hour))
	ipAfter, _ := s.Q().CountRiskSignals(ctx, tn.ID, "code_failure_ip", ip, time.Now().Add(-time.Hour))
	if sharedAfter != sharedBefore || ipAfter != ipBefore {
		t.Fatalf("device failures counted for the identifier (%d -> %d) or the source (%d -> %d)",
			sharedBefore, sharedAfter, ipBefore, ipAfter)
	}
	// The device has its own delay after 3 incorrect codes. A different device of the
	// same identity is not affected.
	if d := evaluate(t, e, tn, devSubmit); d.Action != risk.Delay || !slices.Contains(d.CauseCodes, risk.CauseCodeGuessing) {
		t.Fatalf("device delay %+v", d)
	}
	other := devSubmit
	other.DeviceID = "dvc_other"
	if d := evaluate(t, e, tn, other); d.Action != risk.Allow {
		t.Fatalf("other device %+v", d)
	}
	// The device has its own free codes and waits.
	for i := 0; i < 2; i++ {
		if w := deviceCodeSend(t, s, e, tn, dev); w != 0 {
			t.Fatalf("device free code %d: wait %v", i+2, w)
		}
	}
	if w := deviceCodeSend(t, s, e, tn, dev); w <= time.Minute || w > 2*time.Minute {
		t.Fatalf("device 4th code: wait %v, want 2 minutes", w)
	}

	// A code to a new address and a recovery code never use the counters of a
	// device.
	for _, in := range []risk.Input{
		{IP: ip, Identifier: "new@example.com", IdentityID: ident.ID, FlowID: "flw_y", DeviceID: "dvc_owner", NewAddressCode: true, CodeResend: true},
		{IP: ip, IdentityID: ident.ID, FlowID: "flw_y", DeviceID: "dvc_owner", CodeKey: ident.ID, CodeSubmit: true},
		{IP: ip, Identifier: "ada@example.com", IdentityID: ident.ID, FlowID: "flw_y", DeviceID: "dvc_owner", CodeCause: risk.CauseRecoveryGuessing, CodeSubmit: true},
	} {
		if d := evaluate(t, e, tn, in); d.Action != risk.Block {
			t.Fatalf("new address with a device: %+v for %+v", d, in)
		}
	}
}

// TestDeviceVelocity makes sure that the rule identifier_velocity counts the submits
// of a known device for the device, not for the identifier.
func TestDeviceVelocity(t *testing.T) {
	s, tn := setup(t)
	ctx := context.Background()
	e := risk.New(s)
	pol, err := s.Q().GetRiskPolicy(ctx, tn.ID)
	if err != nil {
		t.Fatal(err)
	}
	pol.Policy.IdentifierVelocity = store.VelocityRule{WindowSeconds: 900, DelayThreshold: 3, BlockThreshold: 6}
	if err := s.Q().PutRiskPolicy(ctx, pol, pol.Version); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		evaluate(t, e, tn, risk.Input{IP: "198.51.100.1", Identifier: "ada@example.com", FlowID: "flw_x"})
	}
	if d := evaluate(t, e, tn, risk.Input{IP: "198.51.100.2", Identifier: "ada@example.com", FlowID: "flw_x"}); !slices.Contains(d.CauseCodes, risk.CauseIdentifierVelocity) {
		t.Fatalf("shared decision %+v", d)
	}
	for i := 0; i < 2; i++ {
		d := evaluate(t, e, tn, risk.Input{IP: "198.51.100.2", Identifier: "ada@example.com", FlowID: "flw_x", DeviceID: "dvc_owner"})
		if d.Action != risk.Allow {
			t.Fatalf("device submit %d: %+v", i+1, d)
		}
	}
	if d := evaluate(t, e, tn, risk.Input{IP: "198.51.100.2", Identifier: "ada@example.com", FlowID: "flw_x", DeviceID: "dvc_owner"}); !slices.Contains(d.CauseCodes, risk.CauseIdentifierVelocity) {
		t.Fatalf("device velocity %+v", d)
	}
}

// TestUnlockRemovesDeviceCounters makes sure that the unlock of an identity also
// removes the code waits and the delays of its known devices.
func TestUnlockRemovesDeviceCounters(t *testing.T) {
	s, tn := setup(t)
	ctx := context.Background()
	e := risk.New(s)
	var ident *store.Identity
	err := s.Tx(ctx, func(q *store.Q) error {
		var err error
		ident, err = identity.Create(ctx, q, tn.ID, identity.CreateParams{Traits: []byte(`{"email":"ada@example.com"}`)})
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		return q.CreateDevice(ctx, &store.Device{TenantID: tn.ID, ID: "dvc_owner", IdentityID: ident.ID,
			SecretHash: []byte("h"), CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	})
	if err != nil {
		t.Fatal(err)
	}
	dev := risk.Input{IP: "203.0.113.9", Identifier: "ada@example.com", IdentityID: ident.ID, FlowID: "flw_x", DeviceID: "dvc_owner"}
	for i := 0; i < 3; i++ {
		deviceCodeSend(t, s, e, tn, dev)
		codeFailure(t, s, e, tn, dev)
	}
	if w := deviceCodeSend(t, s, e, tn, dev); w <= 0 {
		t.Fatal("the device has no wait")
	}
	if err := s.Tx(ctx, func(q *store.Q) error { return e.Unlock(ctx, q, tn.ID, ident.ID) }); err != nil {
		t.Fatal(err)
	}
	if w := deviceCodeSend(t, s, e, tn, dev); w != 0 {
		t.Fatalf("wait after the unlock %v", w)
	}
	submit := dev
	submit.CodeSubmit = true
	if d := evaluate(t, e, tn, submit); d.Action != risk.Allow {
		t.Fatalf("decision after the unlock %+v", d)
	}
}

// TestSMSCodeGuessingRule makes sure that the rule of the email codes applies to the
// SMS codes (record 0027, issue #33), with the cause code sms_code_guessing: the
// block of the source and the delay for the phone number. A known device of the
// identity uses its own counters, as for an email code.
func TestSMSCodeGuessingRule(t *testing.T) {
	s, tn := setup(t)
	e := risk.New(s)
	const ip, phone = "203.0.113.9", "+442079460000"
	in := risk.Input{IP: ip, Identifier: phone, FlowID: "flw_x", CodeCause: risk.CauseSMSCodeGuessing}
	for i := 0; i < 2; i++ {
		if until := codeFailure(t, s, e, tn, in); until != nil {
			t.Fatalf("failure %d: block until %v", i+1, until)
		}
	}
	submit := in
	submit.CodeSubmit = true
	if d := evaluate(t, e, tn, submit); d.Action != risk.Allow {
		t.Fatalf("2 failures: %+v", d)
	}
	codeFailure(t, s, e, tn, in)
	if d := evaluate(t, e, tn, submit); d.Action != risk.Delay || !slices.Equal(d.CauseCodes, []string{risk.CauseSMSCodeGuessing}) {
		t.Fatalf("3 failures: %+v", d)
	}
	var until *time.Time
	for i := 3; i < 10; i++ {
		until = codeFailure(t, s, e, tn, in)
	}
	if until == nil {
		t.Fatal("10 failures from one source: no block")
	}
	if d := evaluate(t, e, tn, submit); d.Action != risk.Block || !slices.Contains(d.CauseCodes, risk.CauseSMSCodeGuessing) ||
		slices.Contains(d.CauseCodes, risk.CauseCodeGuessing) {
		t.Fatalf("blocked source: %+v", d)
	}
	dev := submit
	dev.DeviceID = "dvc_owner"
	if d := evaluate(t, e, tn, dev); d.Action != risk.Allow {
		t.Fatalf("known device: %+v", d)
	}
}
