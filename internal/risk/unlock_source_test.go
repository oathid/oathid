package risk_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/store"
)

// TestUnlockKeepsTheCountersOfAnAddressFromAHook makes sure that the unlock of an
// identity does not remove the counters of an unverified address that a hook added.
// That address can be the address of a different person (record 0032, item 12).
func TestUnlockKeepsTheCountersOfAnAddressFromAHook(t *testing.T) {
	s, tn := setup(t)
	ctx := context.Background()
	e := risk.New(s)
	if err := s.Q().CreateSchema(ctx, &store.IdentitySchema{TenantID: tn.ID, ID: "sch_two", Name: "Two", Schema: json.RawMessage(`{
		"type": "object",
		"properties": {
			"email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email"}},
			"backup_email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email"}}
		},
		"required": ["email"]
	}`)}); err != nil {
		t.Fatal(err)
	}
	var ident *store.Identity
	err := s.Tx(ctx, func(q *store.Q) error {
		proved := identity.IdentifierRef{Type: "email", Value: "mallory@example.com"}
		var err error
		ident, err = identity.Create(ctx, q, tn.ID, identity.CreateParams{SchemaID: "sch_two",
			Traits:   json.RawMessage(`{"email":"mallory@example.com","backup_email":"victim@example.com"}`),
			Verified: []identity.IdentifierRef{proved}, Source: store.IdentifierSourceHook,
			Sources: map[identity.IdentifierRef]string{proved: store.IdentifierSourcePerson}})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	signals := func(key string) int {
		t.Helper()
		var n int
		if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM risk_signals WHERE tenant_id = $1 AND key = $2`, tn.ID, key).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, address := range []string{"mallory@example.com", "victim@example.com"} {
		codeFailure(t, s, e, tn, risk.Input{IP: "203.0.113.9", Identifier: address})
		if signals(address) == 0 {
			t.Fatalf("no risk signal for %s", address)
		}
	}
	victim := signals("victim@example.com")
	if err := s.Tx(ctx, func(q *store.Q) error { return e.Unlock(ctx, q, tn.ID, ident.ID) }); err != nil {
		t.Fatal(err)
	}
	if n := signals("mallory@example.com"); n != 0 {
		t.Errorf("the unlock kept %d risk signals of the address of the identity", n)
	}
	if n := signals("victim@example.com"); n != victim {
		t.Errorf("the risk signals of the address from the hook: %d before the unlock, %d after", victim, n)
	}
}
