package risk_test

import (
	"context"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/store"
)

func passwordFailure(t *testing.T, s *store.Store, e *risk.Engine, tn *store.Tenant, in risk.Input) *time.Time {
	t.Helper()
	var until *time.Time
	err := s.Tx(context.Background(), func(q *store.Q) error {
		var err error
		until, err = e.PasswordFailure(context.Background(), q, tn, in)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return until
}

func setMaxFailures(t *testing.T, s *store.Store, tn *store.Tenant, n int) {
	t.Helper()
	ctx := context.Background()
	pol, err := s.Q().GetRiskPolicy(ctx, tn.ID)
	if err != nil {
		t.Fatal(err)
	}
	pol.Policy.CodeGuessing.MaxFailures = n
	if err := s.Q().PutRiskPolicy(ctx, pol, pol.Version); err != nil {
		t.Fatal(err)
	}
}

// TestPasswordSprayingThreshold makes sure that incorrect passwords for half of
// max_failures different identifiers block the source with password_spraying, and
// that max_failures incorrect passwords for one identifier block it with
// password_guessing.
func TestPasswordSprayingThreshold(t *testing.T) {
	s, tn := setup(t)
	e := risk.New(s)
	for _, c := range []struct {
		maxFailures, spray int
	}{{10, 5}, {20, 10}, {3, 2}} {
		setMaxFailures(t, s, tn, c.maxFailures)
		// Each case has its own networks.
		ip := "198.51." + strconv.Itoa(c.maxFailures) + ".1"
		for i := 1; i <= c.spray; i++ {
			until := passwordFailure(t, s, e, tn, risk.Input{IP: ip, Identifier: "spray" + strconv.Itoa(i) + "@example.com", FlowID: "flw_x"})
			if (until != nil) != (i == c.spray) {
				t.Fatalf("max %d, identifier %d: block = %v", c.maxFailures, i, until)
			}
		}
		d := evaluate(t, e, tn, risk.Input{IP: ip, Identifier: "next@example.com", PasswordSubmit: true})
		if d.Action != risk.Block || !slices.Equal(d.CauseCodes, []string{risk.CausePasswordSpraying}) || d.Until.IsZero() {
			t.Fatalf("max %d: decision %+v", c.maxFailures, d)
		}
		// The block stops only the password submits.
		if d := evaluate(t, e, tn, risk.Input{IP: ip, Identifier: "next@example.com", CodeSubmit: true}); d.Action == risk.Block {
			t.Fatalf("max %d: code submit %+v", c.maxFailures, d)
		}

		ip = "192.0." + strconv.Itoa(c.maxFailures) + ".1"
		for i := 1; i <= c.maxFailures; i++ {
			until := passwordFailure(t, s, e, tn, risk.Input{IP: ip, Identifier: "one" + strconv.Itoa(c.maxFailures) + "@example.com"})
			if (until != nil) != (i == c.maxFailures) {
				t.Fatalf("max %d, guess %d: block = %v", c.maxFailures, i, until)
			}
		}
		d = evaluate(t, e, tn, risk.Input{IP: ip, Identifier: "other@example.com", PasswordSubmit: true})
		if d.Action != risk.Block || !slices.Equal(d.CauseCodes, []string{risk.CausePasswordGuessing}) {
			t.Fatalf("max %d: decision %+v", c.maxFailures, d)
		}
	}
}

// TestPasswordSprayingBlocksTheNetwork makes sure that a network gets a block after
// incorrect passwords for 3 x 5 identifiers from its addresses.
func TestPasswordSprayingBlocksTheNetwork(t *testing.T) {
	s, tn := setup(t)
	e := risk.New(s)
	for i := 1; i <= 15; i++ {
		// Each address sends incorrect passwords for 2 identifiers: less than the
		// threshold of an address.
		ip := "203.0.113." + strconv.Itoa(1+(i-1)/2)
		until := passwordFailure(t, s, e, tn, risk.Input{IP: ip, Identifier: "n" + strconv.Itoa(i) + "@example.com"})
		if (until != nil) != (i == 15) {
			t.Fatalf("failure %d: block = %v", i, until)
		}
	}
	if d := evaluate(t, e, tn, risk.Input{IP: "203.0.113.250", PasswordSubmit: true}); d.Action != risk.Block || d.CauseCodes[0] != risk.CausePasswordSpraying {
		t.Fatalf("decision in the network %+v", d)
	}
	if d := evaluate(t, e, tn, risk.Input{IP: "203.0.114.1", PasswordSubmit: true}); d.Action != risk.Allow {
		t.Fatalf("decision outside the network %+v", d)
	}
}

// TestPasswordGuessingDelay makes sure that the incorrect passwords of an identifier
// give a delay to its next password submits, from each source, and never a block.
func TestPasswordGuessingDelay(t *testing.T) {
	s, tn := setup(t)
	e := risk.New(s)
	for i := 1; i <= 4; i++ {
		passwordFailure(t, s, e, tn, risk.Input{IP: "203.0.113." + strconv.Itoa(i), Identifier: "known@example.com"})
	}
	d := evaluate(t, e, tn, risk.Input{IP: "198.51.100.1", Identifier: "known@example.com", PasswordSubmit: true})
	if d.Action != risk.Delay || !slices.Contains(d.CauseCodes, risk.CausePasswordGuessing) || d.Delay != 3*time.Second {
		t.Fatalf("decision %+v", d)
	}
	// A submit that is not a password gets no password delay.
	if d := evaluate(t, e, tn, risk.Input{IP: "198.51.100.2", Identifier: "known@example.com"}); slices.Contains(d.CauseCodes, risk.CausePasswordGuessing) {
		t.Fatalf("not a password: %+v", d)
	}
}

// TestPasswordKnownDevice makes sure that the incorrect passwords of a known device
// count only for the device, and that the block of the source does not apply to it.
func TestPasswordKnownDevice(t *testing.T) {
	s, tn := setup(t)
	e := risk.New(s)
	for i := 1; i <= 12; i++ {
		if until := passwordFailure(t, s, e, tn, risk.Input{IP: "203.0.113.7", Identifier: "dev@example.com", DeviceID: "dev_1"}); until != nil {
			t.Fatalf("failure %d of a known device: block", i)
		}
	}
	if d := evaluate(t, e, tn, risk.Input{IP: "203.0.113.7", Identifier: "dev@example.com", PasswordSubmit: true}); slices.Contains(d.CauseCodes, risk.CausePasswordGuessing) {
		t.Fatalf("the identifier has the failures of the device: %+v", d)
	}
	for i := 1; i <= 10; i++ {
		passwordFailure(t, s, e, tn, risk.Input{IP: "203.0.113.7", Identifier: "x@example.com"})
	}
	if d := evaluate(t, e, tn, risk.Input{IP: "203.0.113.7", Identifier: "dev@example.com", DeviceID: "dev_1", PasswordSubmit: true}); d.Action == risk.Block {
		t.Fatalf("known device blocked: %+v", d)
	}
}
