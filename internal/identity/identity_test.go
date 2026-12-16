package identity

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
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

// sourceOf reads the source column of an identifier: "NULL" for NULL.
func sourceOf(t *testing.T, s *store.Store, tenantID, value string) string {
	t.Helper()
	var src *string
	if err := s.Pool().QueryRow(context.Background(), `SELECT source FROM identifiers WHERE tenant_id = $1 AND type = 'email'
		AND value = $2`, tenantID, value).Scan(&src); err != nil {
		t.Fatal(err)
	}
	if src == nil {
		return "NULL"
	}
	return *src
}

// TestIdentifierSources makes sure that Create and Update write the source of each
// new identifier, and that an identifier that stays keeps its source. Then
// RemoveUnproved removes only an unverified identifier from a hook, with its trait,
// an audit event and an oathid.identity.updated event.
func TestIdentifierSources(t *testing.T) {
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
				"backup_email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email"}},
				"name": {"type": "string"}
			},
			"required": ["email", "backup_email"]
		}`)})
	})
	if err != nil {
		t.Fatal(err)
	}
	tx := func(fn func(q *store.Q) error) {
		t.Helper()
		if err := s.Tx(ctx, fn); err != nil {
			t.Fatal(err)
		}
	}
	var mallory, ada *store.Identity
	tx(func(q *store.Q) error {
		var err error
		proved := IdentifierRef{Type: "email", Value: "Mallory@Example.com"}
		mallory, err = Create(ctx, q, ten.ID, CreateParams{SchemaID: "sch_two",
			Traits:   json.RawMessage(`{"email":"mallory@example.com","backup_email":"Victim@Example.com","name":"M"}`),
			Verified: []IdentifierRef{proved}, Source: store.IdentifierSourceHook,
			Sources: map[IdentifierRef]string{proved: store.IdentifierSourcePerson}})
		if err != nil {
			return err
		}
		ada, err = Create(ctx, q, ten.ID, CreateParams{Traits: json.RawMessage(`{"email":"ada@example.com"}`)})
		return err
	})
	for v, want := range map[string]string{"mallory@example.com": "person", "victim@example.com": "hook", "ada@example.com": "NULL"} {
		if got := sourceOf(t, s, ten.ID, v); got != want {
			t.Errorf("%s: source %s, want %s", v, got, want)
		}
	}

	// Update: the identifiers that stay keep their source, a new one gets the source
	// of the update.
	tx(func(q *store.Q) error {
		cur, err := q.GetIdentityForUpdate(ctx, ten.ID, mallory.ID)
		if err != nil {
			return err
		}
		cur.Traits = json.RawMessage(`{"email":"mallory@example.com","backup_email":"victim@example.com","name":"Mallory"}`)
		if err := Update(ctx, q, cur, cur.Version, store.IdentifierSourcePerson); err != nil {
			return err
		}
		cur, err = q.GetIdentityForUpdate(ctx, ten.ID, ada.ID)
		if err != nil {
			return err
		}
		cur.Traits = json.RawMessage(`{"email":"ada@example.com","name":"Ada"}`)
		return Update(ctx, q, cur, cur.Version, store.IdentifierSourceAdmin)
	})
	for v, want := range map[string]string{"mallory@example.com": "person", "victim@example.com": "hook", "ada@example.com": "NULL"} {
		if got := sourceOf(t, s, ten.ID, v); got != want {
			t.Errorf("after the update, %s: source %s, want %s", v, got, want)
		}
	}

	// RemoveUnproved does nothing for an unknown address and a verified identifier.
	// Without owned, it also does nothing for an identifier of a different source.
	for v, owned := range map[string]bool{"nobody@example.com": true, "mallory@example.com": true, "ada@example.com": false} {
		tx(func(q *store.Q) error {
			got, err := RemoveUnproved(ctx, q, ten.ID, "email", v, "flw_test", owned)
			if err == nil && got != "" {
				t.Errorf("%s: removed from %s", v, got)
			}
			return err
		})
	}
	tx(func(q *store.Q) error {
		got, err := RemoveUnproved(ctx, q, ten.ID, "email", "victim@example.com", "flw_test", false)
		if err == nil && got != mallory.ID {
			t.Errorf("removed from %q, want %s", got, mallory.ID)
		}
		return err
	})
	got, err := s.Q().GetIdentity(ctx, ten.ID, mallory.ID)
	if err != nil {
		t.Fatal(err)
	}
	var traits map[string]any
	if err := json.Unmarshal(got.Traits, &traits); err != nil {
		t.Fatal(err)
	}
	if len(got.Identifiers) != 1 || got.Identifiers[0].Value != "mallory@example.com" || traits["backup_email"] != nil ||
		traits["name"] != "Mallory" || got.Version != mallory.Version+2 {
		t.Fatalf("identity after the removal: %+v %s", got, got.Traits)
	}
	evs, _, err := s.Q().ListAuditEvents(ctx, ten.ID, store.AuditFilter{Action: "identifier.removed", Target: mallory.ID}, store.Page{Limit: 10})
	if err != nil || len(evs) != 1 {
		t.Fatalf("audit events: %+v %v", evs, err)
	}
	var details map[string]any
	if err := json.Unmarshal(evs[0].Details, &details); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(details, map[string]any{"flow_id": "flw_test", "source": "hook", "identifier_type": "email"}) {
		t.Errorf("audit details: %s", evs[0].Details)
	}

	// With owned, RemoveUnproved also removes an unverified identifier of a different
	// source, for example of unknown source: the registration flow takes it (the flow
	// package, proof.go).
	tx(func(q *store.Q) error {
		got, err := RemoveUnproved(ctx, q, ten.ID, "email", "ada@example.com", "flw_test", true)
		if err == nil && got != ada.ID {
			t.Errorf("removed from %q, want %s", got, ada.ID)
		}
		return err
	})
	if got, err := s.Q().GetIdentity(ctx, ten.ID, ada.ID); err != nil || len(got.Identifiers) != 0 {
		t.Fatalf("identity after the removal: %+v %v", got, err)
	}
}
