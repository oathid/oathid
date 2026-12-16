package risk_test

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/tenant"
)

func setup(t *testing.T) (*store.Store, *store.Tenant) {
	t.Helper()
	s := storetest.New(t)
	ctx := context.Background()
	km := keys.NewManager(s, storetest.MasterKey(t))
	tn := &store.Tenant{Slug: "acme", Name: "Acme", Issuer: "http://localhost:9999/t/acme", UIURL: "http://localhost:9999"}
	if err := s.Tx(ctx, func(q *store.Q) error { return tenant.Create(ctx, q, km, tn) }); err != nil {
		t.Fatal(err)
	}
	return s, tn
}

func TestManyIdentifiersFromOneIP(t *testing.T) {
	s, tn := setup(t)
	ctx := context.Background()
	e := risk.New(s)
	var last risk.Decision
	actions := map[string]int{}
	for i := 0; i < 12; i++ {
		d, err := e.Evaluate(ctx, tn, risk.Input{Operation: risk.OpFlowSubmit, IP: "203.0.113.9",
			Identifier: "user" + string(rune('a'+i)) + "@example.com", FlowID: "flw_x"})
		if err != nil {
			t.Fatal(err)
		}
		actions[d.Action]++
		last = d
	}
	// Defaults: 5 different identifiers give delay, 10 give block.
	if actions[risk.Allow] != 4 || actions[risk.Delay] != 5 || actions[risk.Block] != 3 {
		t.Fatalf("actions %v", actions)
	}
	if last.Action != risk.Block || len(last.CauseCodes) != 1 || last.CauseCodes[0] != risk.CauseIPIdentifiers {
		t.Fatalf("last decision %+v", last)
	}
	evs, _, err := s.Q().ListAuditEvents(ctx, tn.ID, store.AuditFilter{Action: "risk.decision"}, store.Page{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 8 {
		t.Fatalf("audit events %d, want 8", len(evs))
	}
}

func codeFailure(t *testing.T, s *store.Store, e *risk.Engine, tn *store.Tenant, in risk.Input) *time.Time {
	t.Helper()
	var until *time.Time
	err := s.Tx(context.Background(), func(q *store.Q) error {
		var err error
		until, err = e.CodeFailure(context.Background(), q, tn, in)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return until
}

func evaluate(t *testing.T, e *risk.Engine, tn *store.Tenant, in risk.Input) risk.Decision {
	t.Helper()
	in.Operation = risk.OpFlowSubmit
	d, err := e.Evaluate(context.Background(), tn, in)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// TestCodeGuessingBlocksTheSource makes sure that incorrect codes from one source
// block that source, and never the identifier: the owner of the address can send a
// code from a different source, with a delay.
func TestCodeGuessingBlocksTheSource(t *testing.T) {
	s, tn := setup(t)
	ctx := context.Background()
	e := risk.New(s)
	var ident *store.Identity
	err := s.Tx(ctx, func(q *store.Q) error {
		var err error
		ident, err = identity.Create(ctx, q, tn.ID, identity.CreateParams{Traits: []byte(`{"email":"Ada@Example.com"}`)})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if ident.Identifiers[0].Value != "ada@example.com" {
		t.Fatalf("identifier %+v", ident.Identifiers)
	}
	attacker := risk.Input{IP: "203.0.113.9", Identifier: "ada@example.com", IdentityID: ident.ID, FlowID: "flw_x"}
	// Default: 10 incorrect codes from one IP address block that IP address.
	for i := 1; i <= 10; i++ {
		until := codeFailure(t, s, e, tn, attacker)
		if (until != nil) != (i == 10) {
			t.Fatalf("failure %d: block = %v", i, until)
		}
		if until != nil && until.Sub(time.Now()) < 890*time.Second {
			t.Fatalf("block until %v", until)
		}
	}
	// The identity has no lock.
	got, _ := s.Q().GetIdentity(ctx, tn.ID, ident.ID)
	if got.LockedUntil != nil || got.LockCause != nil {
		t.Fatalf("identity lock %+v", got)
	}
	// Each subsequent code submit and resend from the attacker gets block, also for a
	// different identifier.
	for _, in := range []risk.Input{
		{IP: "203.0.113.9", Identifier: "other@example.com", FlowID: "flw_y", CodeSubmit: true},
		{IP: "203.0.113.9", Identifier: "other@example.com", FlowID: "flw_y", CodeResend: true},
	} {
		d := evaluate(t, e, tn, in)
		if d.Action != risk.Block || !slices.Equal(d.CauseCodes, []string{risk.CauseCodeGuessing}) ||
			d.Until.Sub(time.Now()) < 890*time.Second {
			t.Fatalf("attacker decision %+v for %+v", d, in)
		}
	}
	// The block does not apply to other submits of the source: the identifier step,
	// a passkey.
	d := evaluate(t, e, tn, risk.Input{IP: "203.0.113.9", Identifier: "other@example.com", FlowID: "flw_z"})
	if d.Action != risk.Allow {
		t.Fatalf("attacker decision at the identifier step %+v", d)
	}
	// A submit that the risk engine evaluated before the block started: the code step
	// examines the block again before the code check.
	err = s.Tx(ctx, func(q *store.Q) error {
		until, err := e.SourceBlocked(ctx, q, tn, attacker)
		if err == nil && (until == nil || until.Sub(time.Now()) < 890*time.Second) {
			t.Fatalf("source block %v", until)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	// The owner sends a code from a different IP address and network: a delay, not a
	// block.
	owner := risk.Input{IP: "198.51.100.20", Identifier: "ada@example.com", IdentityID: ident.ID, FlowID: "flw_o", CodeSubmit: true}
	d = evaluate(t, e, tn, owner)
	if d.Action != risk.Delay || !slices.Equal(d.CauseCodes, []string{risk.CauseCodeGuessing}) || d.Delay != 10*time.Second {
		t.Fatalf("owner decision %+v", d)
	}
	err = s.Tx(ctx, func(q *store.Q) error {
		until, err := e.SourceBlocked(ctx, q, tn, owner)
		if err == nil && until != nil {
			t.Fatalf("owner source block %v", until)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	// The owner at the identifier step gets no delay of the code_guessing rule.
	owner.CodeSubmit = false
	if d = evaluate(t, e, tn, owner); slices.Contains(d.CauseCodes, risk.CauseCodeGuessing) {
		t.Fatalf("owner decision at the identifier step %+v", d)
	}

	// The unlock removes the delays of the identity.
	if err := s.Tx(ctx, func(q *store.Q) error { return e.Unlock(ctx, q, tn.ID, ident.ID) }); err != nil {
		t.Fatal(err)
	}
	owner.CodeSubmit = true
	if d = evaluate(t, e, tn, owner); slices.Contains(d.CauseCodes, risk.CauseCodeGuessing) {
		t.Fatalf("owner decision after the unlock %+v", d)
	}
	evs, _, err := s.Q().ListAuditEvents(ctx, tn.ID, store.AuditFilter{Action: "risk.decision"}, store.Page{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	blocks := 0
	for _, ev := range evs {
		var det struct {
			Action       string
			BlockedUntil time.Time `json:"blocked_until"`
		}
		if err := json.Unmarshal(ev.Details, &det); err != nil {
			t.Fatal(err)
		}
		if det.Action == risk.Block && slices.Equal(ev.CauseCodes, []string{risk.CauseCodeGuessing}) {
			blocks++
			if det.BlockedUntil.Sub(time.Now()) < 890*time.Second {
				t.Fatalf("blocked_until %s", ev.Details)
			}
		}
	}
	// The block of the 10th failure, the blocks of the code submit and the resend,
	// and the block before the code check.
	if blocks != 4 {
		t.Fatalf("block decisions %d, want 4", blocks)
	}
}

// TestCodeGuessingBlocksTheNetwork makes sure that incorrect codes from many
// addresses of one network block the network: 3 x max_failures from one /24 or /64.
func TestCodeGuessingBlocksTheNetwork(t *testing.T) {
	s, tn := setup(t)
	e := risk.New(s)
	for _, c := range []struct{ prefix, other, outside string }{
		{"203.0.113.", "203.0.113.250", "203.0.114.1"},
		{"2001:db8:1:2::", "2001:db8:1:2::ffff", "2001:db8:1:3::1"},
	} {
		for i := 1; i <= 30; i++ {
			// Each address sends 3 incorrect codes: less than max_failures.
			ip := c.prefix + strconv.Itoa(1+(i-1)/3)
			until := codeFailure(t, s, e, tn, risk.Input{IP: ip, Identifier: "u" + strconv.Itoa(i) + "@example.com"})
			if (until != nil) != (i == 30) {
				t.Fatalf("%s failure %d: block = %v", c.prefix, i, until)
			}
		}
		if d := evaluate(t, e, tn, risk.Input{IP: c.other, CodeSubmit: true}); d.Action != risk.Block || d.CauseCodes[0] != risk.CauseCodeGuessing {
			t.Fatalf("%s: decision in the network %+v", c.other, d)
		}
		if d := evaluate(t, e, tn, risk.Input{IP: c.outside, CodeSubmit: true}); d.Action != risk.Allow {
			t.Fatalf("%s: decision outside the network %+v", c.outside, d)
		}
	}
}

// TestBlockKeepsItsEnd makes sure that a change of lock_seconds does not change a
// block that exists: the block signal keeps its end. A test clock moves the time.
func TestBlockKeepsItsEnd(t *testing.T) {
	s, tn := setup(t)
	ctx := context.Background()
	e := risk.New(s)
	start := time.Now().UTC().Truncate(time.Second)
	now := start
	e.SetClock(func() time.Time { return now })
	setLock := func(seconds int) {
		t.Helper()
		pol, err := s.Q().GetRiskPolicy(ctx, tn.ID)
		if err != nil {
			t.Fatal(err)
		}
		pol.Policy.CodeGuessing.LockSeconds = seconds
		if err := s.Q().PutRiskPolicy(ctx, pol, pol.Version); err != nil {
			t.Fatal(err)
		}
	}
	setLock(1)
	in := risk.Input{IP: "203.0.113.9", Identifier: "ada@example.com"}
	for i := 0; i < 10; i++ {
		codeFailure(t, s, e, tn, in)
	}
	in.CodeSubmit = true
	if d := evaluate(t, e, tn, in); d.Action != risk.Block || !d.Until.Equal(start.Add(time.Second)) {
		t.Fatalf("decision during the block %+v", d)
	}
	// After the end of the block, lock_seconds gets a larger value.
	now = start.Add(2 * time.Second)
	setLock(900)
	if d := evaluate(t, e, tn, in); slices.Contains(d.CauseCodes, risk.CauseCodeGuessing) && d.Action == risk.Block {
		t.Fatalf("decision after the end of the block %+v", d)
	}
}

// codeSend requests a new code for the identifier from the engine, at the time of the
// clock.
func codeSend(t *testing.T, s *store.Store, e *risk.Engine, tn *store.Tenant, identifier string) time.Duration {
	t.Helper()
	var wait time.Duration
	err := s.Tx(context.Background(), func(q *store.Q) error {
		var err error
		wait, err = e.CodeSend(context.Background(), q, tn, risk.Input{Identifier: identifier, FlowID: "flw_x"})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return wait
}

// TestCodeSendWaits gives the waits between the codes of one identifier, and the
// bound of 19 codes in 24 hours with the default policy. A test clock moves the
// time.
func TestCodeSendWaits(t *testing.T) {
	s, tn := setup(t)
	ctx := context.Background()
	e := risk.New(s)
	start := time.Now().UTC().Truncate(time.Second)
	now := start
	e.SetClock(func() time.Time { return now })

	// The first 3 codes have no wait. Then the waits are 2, 4, 8, 16, 32, 64 and
	// 120 minutes.
	for i := 0; i < 3; i++ {
		if w := codeSend(t, s, e, tn, "ada@example.com"); w != 0 {
			t.Fatalf("free code %d: wait %v", i+1, w)
		}
	}
	for _, minutes := range []int{2, 4, 8, 16, 32, 64, 120, 120} {
		w := codeSend(t, s, e, tn, "ada@example.com")
		if w != time.Duration(minutes)*time.Minute {
			t.Fatalf("wait %v, want %d minutes", w, minutes)
		}
		now = now.Add(w - time.Second)
		if w := codeSend(t, s, e, tn, "ada@example.com"); w != time.Second {
			t.Fatalf("one second before the end of the wait: %v", w)
		}
		now = now.Add(time.Second)
		if w := codeSend(t, s, e, tn, "ada@example.com"); w != 0 {
			t.Fatalf("at the end of the wait: %v", w)
		}
	}

	// The bound: an identifier that requests a code as soon as possible gets at most
	// 19 codes in each window of 24 hours (3 free, then 2, 4, 8, 16, 32 and 64
	// minutes, then each 120 minutes). 19 codes x 5 tries = 95 guesses.
	now = start.Add(48 * time.Hour)
	var sent []time.Time
	for end := now.Add(48 * time.Hour); now.Before(end); {
		if w := codeSend(t, s, e, tn, "bound@example.com"); w > 0 {
			now = now.Add(w)
			continue
		}
		sent = append(sent, now)
	}
	most := 0
	for i := range sent {
		n := 0
		for _, at := range sent[i:] {
			if at.Sub(sent[i]) < 24*time.Hour {
				n++
			}
		}
		most = max(most, n)
	}
	if most != 19 {
		t.Fatalf("most codes in 24 hours: %d, want 19", most)
	}

	// One decision with the cause code code_send_velocity for each identifier in 24
	// hours: when it gets more than the free number of codes.
	evs, _, err := s.Q().ListAuditEvents(ctx, tn.ID, store.AuditFilter{Action: "risk.decision"}, store.Page{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, ev := range evs {
		var det struct{ Action string }
		if err := json.Unmarshal(ev.Details, &det); err != nil {
			t.Fatal(err)
		}
		if slices.Equal(ev.CauseCodes, []string{risk.CauseCodeSendVelocity}) {
			if det.Action != risk.Delay {
				t.Fatalf("decision %s", ev.Details)
			}
			n++
		}
	}
	// ada: 1. bound: 1 in each 24 hours of the 48 hours.
	if n != 3 {
		t.Fatalf("code_send_velocity decisions %d, want 3", n)
	}
}

// TestCodeSendPolicy makes sure that free_codes and max_code_wait_seconds change the
// waits, and that the unlock removes them.
func TestCodeSendPolicy(t *testing.T) {
	s, tn := setup(t)
	ctx := context.Background()
	e := risk.New(s)
	now := time.Now().UTC().Truncate(time.Second)
	e.SetClock(func() time.Time { return now })
	set := func(free, wait int) {
		t.Helper()
		pol, err := s.Q().GetRiskPolicy(ctx, tn.ID)
		if err != nil {
			t.Fatal(err)
		}
		pol.Policy.CodeGuessing.FreeCodes, pol.Policy.CodeGuessing.MaxCodeWaitSeconds = &free, &wait
		if err := s.Q().PutRiskPolicy(ctx, pol, pol.Version); err != nil {
			t.Fatal(err)
		}
	}
	set(1, 300)
	if w := codeSend(t, s, e, tn, "ada@example.com"); w != 0 {
		t.Fatalf("free code: %v", w)
	}
	if w := codeSend(t, s, e, tn, "ada@example.com"); w != 2*time.Minute {
		t.Fatalf("second code: %v", w)
	}
	set(0, 0)
	for i := 0; i < 5; i++ {
		if w := codeSend(t, s, e, tn, "ada@example.com"); w != 0 {
			t.Fatalf("no wait: %v", w)
		}
	}
	set(1, 300)
	var ident *store.Identity
	if err := s.Tx(ctx, func(q *store.Q) error {
		var err error
		ident, err = identity.Create(ctx, q, tn.ID, identity.CreateParams{Traits: []byte(`{"email":"ada@example.com"}`)})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if w := codeSend(t, s, e, tn, "ada@example.com"); w != 5*time.Minute {
		t.Fatalf("capped wait: %v", w)
	}
	if err := s.Tx(ctx, func(q *store.Q) error { return e.Unlock(ctx, q, tn.ID, ident.ID) }); err != nil {
		t.Fatal(err)
	}
	if w := codeSend(t, s, e, tn, "ada@example.com"); w != 0 {
		t.Fatalf("after the unlock: %v", w)
	}
}

// TestCodeSendWaitValues gives the wait for code number free_codes + k.
func TestCodeSendWaitValues(t *testing.T) {
	for k, want := range map[int]time.Duration{0: 0, 1: 2 * time.Minute, 2: 4 * time.Minute, 6: 64 * time.Minute, 7: 120 * time.Minute, 100: 120 * time.Minute} {
		if got := risk.CodeSendWait(k, 2*time.Hour); got != want {
			t.Errorf("k %d: %v, want %v", k, got, want)
		}
	}
	if got := risk.CodeSendWait(5, 0); got != 0 {
		t.Errorf("no maximum: %v", got)
	}
}

// TestCodeDelay gives the delays for the incorrect codes of one identifier.
func TestCodeDelay(t *testing.T) {
	base := 1500 * time.Millisecond
	want := map[int]time.Duration{
		0: 0, 1: 0, 2: 0, 3: base, 4: 2 * base, 5: 4 * base, 6: 10 * time.Second, 1000: 10 * time.Second,
	}
	for n, w := range want {
		got, ok := risk.CodeDelay(n, base)
		if got != w || ok != (n > 2) {
			t.Fatalf("CodeDelay(%d) = %v %v, want %v", n, got, ok, w)
		}
	}
}

// TestIdentifierVelocityNeverBlocks makes sure that the rule for one identifier
// gives delay, also from its block threshold (record 0023).
func TestIdentifierVelocityNeverBlocks(t *testing.T) {
	s, tn := setup(t)
	e := risk.New(s)
	var last risk.Decision
	for i := 0; i < 15; i++ {
		// A different IP address for each submit: only identifier_velocity applies.
		last = evaluate(t, e, tn, risk.Input{IP: "198.51.100." + strconv.Itoa(i+1), Identifier: "ada@example.com"})
		if last.Action == risk.Block {
			t.Fatalf("submit %d: %+v", i+1, last)
		}
	}
	if last.Action != risk.Delay || !slices.Equal(last.CauseCodes, []string{risk.CauseIdentifierVelocity}) || last.Delay != 1500*time.Millisecond {
		t.Fatalf("last decision %+v", last)
	}
	// A request for a code to a new address of an identity (the change of the email
	// address) can get block: it stops no sign-in.
	d := evaluate(t, e, tn, risk.Input{IP: "198.51.100.99", Identifier: "ada@example.com", NewAddressCode: true})
	if d.Action != risk.Block || !slices.Equal(d.CauseCodes, []string{risk.CauseIdentifierVelocity}) {
		t.Fatalf("decision for a new address %+v", d)
	}
}
