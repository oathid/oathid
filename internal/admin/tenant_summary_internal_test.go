package admin

import (
	"encoding/json"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/store"
)

// summaryAllowlist is the allowlist of the owner ruling for the summary of a tenant
// (role support_agent), sorted. A change of this list is possible only with a new
// ruling.
var summaryAllowlist = []string{"id", "issuer", "name", "slug", "ui_url"}

// TestTenantSummaryFields makes sure that the type tenantSummary has only the fields
// of the allowlist. A new field stops the test until the allowlist changes too.
func TestTenantSummaryFields(t *testing.T) {
	typ := reflect.TypeFor[tenantSummary]()
	var names []string
	for i := range typ.NumField() {
		f := typ.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" || f.Anonymous {
			t.Fatalf("the field %s of tenantSummary must have a JSON name and must not be embedded", f.Name)
		}
		names = append(names, name)
	}
	sort.Strings(names)
	if !slices.Equal(names, summaryAllowlist) {
		t.Fatalf("tenantSummary has the fields %v, want %v", names, summaryAllowlist)
	}

	// A tenant with a value in each field gives only the members of the allowlist,
	// with the values of the tenant.
	domain := "acme.example.com"
	now := time.Now().UTC()
	tn := &store.Tenant{
		ID: "ten_summary", Slug: "acme", Name: "Acme", Domain: &domain,
		Issuer: "https://acme.example.com", UIURL: "https://ui.acme.example.com",
		Settings: store.TenantSettings{EmailFrom: "auth@acme.example.com", Locales: []string{"en"},
			Modules: map[string]string{"sms.provider": "sms.http"}, SMSCountries: []string{"GB"}},
		Version: 7, CreatedAt: now, UpdatedAt: now,
	}
	raw, err := json.Marshal(tenantSummaryView(tn))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"id": tn.ID, "slug": tn.Slug, "name": tn.Name, "issuer": tn.Issuer, "ui_url": tn.UIURL}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the summary is %s, want %v", raw, want)
	}
}
