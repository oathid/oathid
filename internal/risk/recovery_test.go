package risk_test

import (
	"context"
	"slices"
	"testing"

	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/store"
)

// TestRecoveryCodeCause makes sure that the code_guessing rule writes the cause code
// of the input. A recovery code before a first factor gets recovery_code_guessing,
// for the delay of the identifier and for the block of the source. The email codes
// and the recovery codes of a source count together.
func TestRecoveryCodeCause(t *testing.T) {
	s, tn := setup(t)
	ctx := context.Background()
	e := risk.New(s)
	rec := risk.Input{IP: "203.0.113.9", Identifier: "ada@example.com", FlowID: "flw_r", CodeCause: risk.CauseRecoveryGuessing}
	email := risk.Input{IP: "203.0.113.9", Identifier: "bob@example.com", FlowID: "flw_e"}
	for i := 0; i < 3; i++ {
		if until := codeFailure(t, s, e, tn, rec); until != nil {
			t.Fatalf("block after %d failures", i+1)
		}
	}
	in := rec
	in.CodeSubmit = true
	d := evaluate(t, e, tn, in)
	if d.Action != risk.Delay || !slices.Equal(d.CauseCodes, []string{risk.CauseRecoveryGuessing}) {
		t.Fatalf("delay decision %+v", d)
	}
	// 6 email codes and the 10th failure of the source, a recovery code.
	for i := 0; i < 6; i++ {
		if until := codeFailure(t, s, e, tn, email); until != nil {
			t.Fatalf("block after %d email codes", i+1)
		}
	}
	if until := codeFailure(t, s, e, tn, rec); until == nil {
		t.Fatal("no block after 10 failures of the source")
	}
	d = evaluate(t, e, tn, in)
	if d.Action != risk.Block || !slices.Contains(d.CauseCodes, risk.CauseRecoveryGuessing) || slices.Contains(d.CauseCodes, risk.CauseCodeGuessing) {
		t.Fatalf("block decision %+v", d)
	}
	// An email code of the blocked source gets the cause code code_guessing.
	ein := email
	ein.CodeSubmit = true
	if d := evaluate(t, e, tn, ein); d.Action != risk.Block || !slices.Equal(d.CauseCodes, []string{risk.CauseCodeGuessing}) {
		t.Fatalf("email code decision %+v", d)
	}
	var blocked bool
	err := s.Tx(ctx, func(q *store.Q) error {
		until, err := e.SourceBlocked(ctx, q, tn, rec)
		blocked = until != nil
		return err
	})
	if err != nil || !blocked {
		t.Fatalf("SourceBlocked %v %v", blocked, err)
	}
	evs, _, err := s.Q().ListAuditEvents(ctx, tn.ID, store.AuditFilter{Action: "risk.decision"}, store.Page{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, ev := range evs {
		if slices.Equal(ev.CauseCodes, []string{risk.CauseRecoveryGuessing}) {
			n++
		}
	}
	// The delay, the block of CodeFailure, the block of Evaluate and the block of
	// SourceBlocked.
	if n != 4 {
		t.Fatalf("%d risk.decision events with recovery_code_guessing, want 4", n)
	}
}
