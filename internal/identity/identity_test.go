package identity

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/tenant"
)

// TestCreateVerified makes sure that Create gives the state verified only to the
// identifiers in CreateParams.Verified.
func TestCreateVerified(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	ten := &store.Tenant{Slug: "acme", Name: "Acme", Issuer: "http://localhost:8000", UIURL: "http://localhost:8000"}
	err := s.Tx(ctx, func(q *store.Q) error {
		if err := tenant.Create(ctx, q, keys.NewManager(s, storetest.MasterKey(t)), ten); err != nil {
			return err
		}
		return q.CreateSchema(ctx, &store.IdentitySchema{TenantID: ten.ID, ID: "sch_two", Name: "Two", Schema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email"}},
				"backup_email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email"}}
			},
			"required": ["email"]
		}`)})
	})
	if err != nil {
		t.Fatal(err)
	}
	create := func(p CreateParams) map[string]bool {
		t.Helper()
		var ident *store.Identity
		if err := s.Tx(ctx, func(q *store.Q) error {
			var err error
			ident, err = Create(ctx, q, ten.ID, p)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		got, err := s.Q().GetIdentity(ctx, ten.ID, ident.ID)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, idf := range got.Identifiers {
			if (idf.VerifiedAt != nil) != idf.Verified {
				t.Fatalf("identifier %s: verified %v, verified_at %v", idf.Value, idf.Verified, idf.VerifiedAt)
			}
			out[idf.Value] = idf.Verified
		}
		return out
	}
	expect := func(got, want map[string]bool) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("identifiers %v, want %v", got, want)
		}
		for k, v := range want {
			if g, ok := got[k]; !ok || g != v {
				t.Fatalf("identifiers %v, want %v", got, want)
			}
		}
	}

	// Only the named identifier is verified. Create normalizes the named email address.
	expect(create(CreateParams{SchemaID: "sch_two", Traits: json.RawMessage(`{"email":"Ada@Example.com","backup_email":"bob@example.com"}`),
		Verified: []IdentifierRef{{Type: "email", Value: " ADA@example.com"}}}),
		map[string]bool{"ada@example.com": true, "bob@example.com": false})

	// No name, no verified identifier.
	expect(create(CreateParams{SchemaID: "sch_two", Traits: json.RawMessage(`{"email":"cy@example.com","backup_email":"dan@example.com"}`)}),
		map[string]bool{"cy@example.com": false, "dan@example.com": false})

	// A name that is not an identifier of the traits has no effect.
	expect(create(CreateParams{Traits: json.RawMessage(`{"email":"eve@example.com"}`),
		Verified: []IdentifierRef{{Type: "email", Value: "fay@example.com"}, {Type: "phone", Value: "eve@example.com"}}}),
		map[string]bool{"eve@example.com": false})

	// TraitIdentifiers names each identifier from the traits, normalized.
	traits := json.RawMessage(`{"email":" Gus@Example.com","backup_email":"HAL@example.com"}`)
	refs, err := TraitIdentifiers(ctx, s.Q(), ten.ID, "sch_two", traits)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 2 {
		t.Fatalf("TraitIdentifiers = %v", refs)
	}
	expect(create(CreateParams{SchemaID: "sch_two", Traits: traits, Verified: refs}),
		map[string]bool{"gus@example.com": true, "hal@example.com": true})

	// TraitIdentifiers does the checks of Create.
	refs, err = TraitIdentifiers(ctx, s.Q(), ten.ID, "", json.RawMessage(`{"email":"ivy@example.com"}`))
	if err != nil || len(refs) != 1 || refs[0] != (IdentifierRef{Type: "email", Value: "ivy@example.com"}) {
		t.Fatalf("default schema: %v %v", refs, err)
	}
	for name, c := range map[string]struct {
		schemaID string
		traits   string
	}{
		"unknown schema": {"sch_none", `{"email":"ivy@example.com"}`},
		"invalid traits": {"sch_two", `{"backup_email":"ivy@example.com"}`},
		"invalid email":  {"", `{"email":"not an address"}`},
	} {
		_, err := TraitIdentifiers(ctx, s.Q(), ten.ID, c.schemaID, json.RawMessage(c.traits))
		var he *httpx.Error
		if !errors.As(err, &he) || he.Code != httpx.ErrValidationFailed {
			t.Errorf("%s: %v", name, err)
		}
	}
}
