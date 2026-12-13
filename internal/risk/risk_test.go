package risk_test

import (
	"context"
	"testing"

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

func TestCodeGuessingLocksAndUnlock(t *testing.T) {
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
	for i := 1; i <= 5; i++ {
		var locked bool
		err := s.Tx(ctx, func(q *store.Q) error {
			until, err := e.CodeFailure(ctx, q, tn, risk.Input{IdentityID: ident.ID, FlowID: "flw_x"})
			locked = until != nil
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if locked != (i == 5) {
			t.Fatalf("failure %d: locked = %v", i, locked)
		}
	}
	got, _ := s.Q().GetIdentity(ctx, tn.ID, ident.ID)
	if got.LockCause == nil || *got.LockCause != risk.CauseCodeGuessing || got.LockedUntil == nil {
		t.Fatalf("identity %+v", got)
	}
	if err := s.Tx(ctx, func(q *store.Q) error { return e.Unlock(ctx, q, tn.ID, ident.ID) }); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Q().GetIdentity(ctx, tn.ID, ident.ID)
	if got.LockedUntil != nil {
		t.Fatal("unlock did not remove the lock")
	}
	// After the unlock, the failures start again from zero.
	err = s.Tx(ctx, func(q *store.Q) error {
		until, err := e.CodeFailure(ctx, q, tn, risk.Input{IdentityID: ident.ID})
		if until != nil {
			t.Fatal("one failure after the unlock must not lock")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
