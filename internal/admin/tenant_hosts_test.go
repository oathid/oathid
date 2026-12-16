package admin_test

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/admin"
)

// hostKit sends the tenant requests of the host tests.
type hostKit struct {
	t       *testing.T
	h       *harness
	version map[string]int
}

// create makes a tenant with the owner key and returns its ID.
func (k *hostKit) create(body map[string]any) string {
	k.t.Helper()
	r := k.h.do("POST", "/tenants", k.h.owner, body)
	k.h.expect(r, 201, "")
	id := r.m(k.t)["id"].(string)
	k.version[id] = 1
	return id
}

// patch sends a PATCH of the tenant with the key and returns the status and the
// field errors as "pointer code" values.
func (k *hostKit) patch(id, key string, body map[string]any) (int, []string, map[string]any) {
	k.t.Helper()
	r := k.h.do("PATCH", "/tenants/"+id, key, body, "If-Match", `"v`+strconv.Itoa(k.version[id])+`"`)
	var out map[string]any
	_ = json.Unmarshal(r.body, &out)
	if r.status == 200 {
		k.version[id]++
	}
	var fields []string
	if list, ok := out["errors"].([]any); ok {
		for _, f := range list {
			m, _ := f.(map[string]any)
			p, _ := m["pointer"].(string)
			c, _ := m["code"].(string)
			fields = append(fields, p+" "+c)
		}
	}
	return r.status, fields, out
}

func (k *hostKit) wantField(name string, st int, fields []string, want string) {
	k.t.Helper()
	if st != 400 || !slices.Contains(fields, want) {
		k.t.Fatalf("%s: status %d, fields %v, want 400 with %q", name, st, fields, want)
	}
}

// TestTenantHostRules: only the role owner changes the domain and the issuer of a
// tenant. The host rules compare the canonical hosts (lower case, IDNA ASCII form,
// no dot at the end, no port):
//   - The domain and the issuer cannot be on a host of a different tenant.
//   - A tenant without a domain cannot have its issuer on a host of a different
//     tenant with a domain.
//
// Tenants without a domain can share a host. The issuer of a tenant with a domain
// can be on a host that is not the domain, for example behind a proxy.
func TestTenantHostRules(t *testing.T) {
	h := newHarness(t)
	k := &hostKit{t: t, h: h, version: map[string]int{}}
	k.create(map[string]any{"slug": "alpha", "name": "Alpha", "domain": "alpha.example.com"})
	k.create(map[string]any{"slug": "dev", "name": "Dev", "domain": "localhost:8000", "issuer": "http://localhost:8000"})
	puny := k.create(map[string]any{"slug": "books", "name": "Books", "domain": "Bücher.example."})
	k.create(map[string]any{"slug": "path-one", "name": "Path one", "issuer": "https://shared.example.com/t/path-one"})
	// A domain with a port and an issuer on a different host.
	k.create(map[string]any{"slug": "behind", "name": "Behind", "domain": "behind.internal:8443", "issuer": "https://behind.example.com"})
	bravo := k.create(map[string]any{"slug": "bravo", "name": "Bravo", "domain": "bravo.example.com"})
	bKey, _ := h.key(admin.RoleTenantAdmin, []string{bravo})

	// The create applies the host rules.
	for _, body := range []map[string]any{
		{"slug": "port", "name": "Port", "domain": "alpha.example.com:8443"},
		{"slug": "under", "name": "Under", "issuer": "https://alpha.example.com/t/under"},
	} {
		r := h.do("POST", "/tenants", h.owner, body)
		var out map[string]any
		_ = json.Unmarshal(r.body, &out)
		if r.status != 400 || !strings.Contains(string(r.body), `"code":"taken"`) {
			t.Fatalf("create %v: %d %s", body, r.status, r.body)
		}
	}
	// The create stores the canonical form of the domain.
	r := h.do("GET", "/tenants/"+puny, h.owner, nil)
	if got := r.m(t)["domain"]; got != "xn--bcher-kva.example" {
		t.Fatalf("canonical domain of the create: %v", got)
	}

	// The tenant_admin cannot change the domain or the issuer, but other fields.
	st, fields, _ := k.patch(bravo, bKey, map[string]any{"domain": "bravo2.example.com"})
	k.wantField("tenant_admin changes the domain", st, fields, "/domain not_permitted")
	st, fields, _ = k.patch(bravo, bKey, map[string]any{"issuer": "https://bravo.example.com/x"})
	k.wantField("tenant_admin changes the issuer", st, fields, "/issuer not_permitted")
	st, fields, _ = k.patch(bravo, bKey, map[string]any{"domain": nil, "issuer": "https://alpha.example.com/t/bravo"})
	k.wantField("tenant_admin puts the tenant under a different host", st, fields, "/domain not_permitted")
	if st, _, out := k.patch(bravo, bKey, map[string]any{"name": "Bravo renamed", "domain": "BRAVO.example.com."}); st != 200 ||
		out["domain"] != "bravo.example.com" {
		t.Fatalf("tenant_admin changes the name with the same canonical domain: %d %v", st, out)
	}

	// The owner cannot take a host of a different tenant.
	for _, c := range []struct {
		name   string
		body   map[string]any
		reason string
	}{
		{"port variant", map[string]any{"domain": "alpha.example.com:8443", "issuer": "https://alpha.example.com:8443"}, "/domain taken"},
		{"trailing dot", map[string]any{"domain": "alpha.example.com.", "issuer": "https://alpha.example.com"}, "/domain taken"},
		{"upper case", map[string]any{"domain": "ALPHA.Example.com", "issuer": "https://alpha.example.com"}, "/domain taken"},
		{"punycode", map[string]any{"domain": "XN--BCHER-KVA.example", "issuer": "https://xn--bcher-kva.example"}, "/domain taken"},
		{"unicode", map[string]any{"domain": "bücher.example:9000", "issuer": "https://xn--bcher-kva.example:9000"}, "/domain taken"},
		{"domain host of a tenant with an issuer on a different host", map[string]any{"domain": "behind.internal", "issuer": "https://behind.internal"}, "/domain taken"},
		{"issuer host of a tenant with an issuer on a different host", map[string]any{"issuer": "https://behind.example.com/x"}, "/issuer taken"},
		{"host of the fallback tenant", map[string]any{"domain": "localhost:9000", "issuer": "http://localhost:9000"}, "/domain taken"},
		{"shared host of tenants without a domain", map[string]any{"domain": "shared.example.com", "issuer": "https://shared.example.com"}, "/domain taken"},
		{"path under a different domain", map[string]any{"domain": nil, "issuer": "https://alpha.example.com/t/bravo"}, "/issuer taken"},
		{"path under a port variant of a domain", map[string]any{"domain": nil, "issuer": "https://alpha.example.com:8443/t/bravo"}, "/issuer taken"},
		{"issuer on the domain of a different tenant", map[string]any{"issuer": "https://alpha.example.com"}, "/issuer taken"},
		{"issuer on a port variant of a different tenant", map[string]any{"issuer": "https://alpha.example.com:8443/x"}, "/issuer taken"},
		{"issuer on the shared host", map[string]any{"issuer": "https://shared.example.com/t/bravo"}, "/issuer taken"},
		{"issuer host not canonical", map[string]any{"issuer": "https://BRAVO.example.com"}, "/issuer invalid_url"},
		{"issuer host with a dot at the end", map[string]any{"issuer": "https://bravo.example.com."}, "/issuer invalid_url"},
		{"domain that is not a host name", map[string]any{"domain": "xn--zz-invalid--.example"}, "/domain invalid"},
		{"domain with an ASCII form that IDNA refuses", map[string]any{"domain": "ℶA"}, "/domain invalid"},
	} {
		st, fields, _ := k.patch(bravo, h.owner, c.body)
		k.wantField(c.name, st, fields, c.reason)
	}

	// The owner can change the domain and the issuer. The domain gets the canonical
	// form. A tenant without a domain can share the host of other such tenants. A
	// proxy that changes the Host header: the issuer is not on the domain.
	if st, _, out := k.patch(bravo, h.owner, map[string]any{"domain": "proxy.internal:8080", "issuer": "https://proxy.example.com"}); st != 200 ||
		out["domain"] != "proxy.internal:8080" || out["issuer"] != "https://proxy.example.com" {
		t.Fatalf("owner sets a proxy configuration: %d %v", st, out)
	}
	// A different tenant cannot take the issuer host of the proxy configuration.
	r = h.do("POST", "/tenants", h.owner, map[string]any{"slug": "public", "name": "Public", "domain": "proxy.example.com"})
	if r.status != 400 || !strings.Contains(string(r.body), `"code":"taken"`) {
		t.Fatalf("create on the issuer host of the proxy configuration: %d %s", r.status, r.body)
	}
	st, _, out := k.patch(bravo, h.owner, map[string]any{"domain": "Bravo2.Example.COM.", "issuer": "https://bravo2.example.com"})
	if st != 200 || out["domain"] != "bravo2.example.com" || out["issuer"] != "https://bravo2.example.com" {
		t.Fatalf("owner changes the domain and the issuer: %d %v", st, out)
	}
	// The audit event records the earlier and the new domain and issuer. A change
	// of other fields does not record them.
	var events struct {
		Data []struct {
			Details map[string]any `json:"details"`
		} `json:"data"`
	}
	h.do("GET", "/tenants/"+bravo+"/audit-events?action=tenant.updated", h.owner, nil).decode(t, &events)
	if len(events.Data) < 2 {
		t.Fatalf("audit events %+v", events)
	}
	want := map[string]any{"previous_domain": "proxy.internal:8080", "domain": "bravo2.example.com",
		"previous_issuer": "https://proxy.example.com", "issuer": "https://bravo2.example.com"}
	if got := events.Data[0].Details; !maps.Equal(got, want) {
		t.Fatalf("details of the change of the domain and the issuer: %v, want %v", got, want)
	}
	if got := events.Data[len(events.Data)-1].Details; len(got) != 0 {
		t.Fatalf("details of the change of the name: %v, want none", got)
	}
	if st, _, out := k.patch(bravo, h.owner, map[string]any{"domain": nil, "issuer": "https://shared.example.com/t/bravo"}); st != 200 {
		t.Fatalf("owner moves the tenant to the shared host: %d %v", st, out)
	}
}

// TestTenantIssuerChangeAudit: if the owner changes only the issuer of a tenant, the
// event tenant.updated has the four details: the earlier and the new domain and
// issuer.
func TestTenantIssuerChangeAudit(t *testing.T) {
	h := newHarness(t)
	k := &hostKit{t: t, h: h, version: map[string]int{}}
	id := k.create(map[string]any{"slug": "solo", "name": "Solo", "domain": "solo.internal", "issuer": "https://solo.example.com"})
	if st, _, out := k.patch(id, h.owner, map[string]any{"issuer": "https://solo2.example.com"}); st != 200 {
		t.Fatalf("owner changes the issuer: %d %v", st, out)
	}
	var events struct {
		Data []struct {
			Details map[string]any `json:"details"`
		} `json:"data"`
	}
	h.do("GET", "/tenants/"+id+"/audit-events?action=tenant.updated", h.owner, nil).decode(t, &events)
	if len(events.Data) == 0 {
		t.Fatal("no audit event tenant.updated")
	}
	want := map[string]any{"previous_domain": "solo.internal", "domain": "solo.internal",
		"previous_issuer": "https://solo.example.com", "issuer": "https://solo2.example.com"}
	if got := events.Data[0].Details; !maps.Equal(got, want) {
		t.Fatalf("details of the change of the issuer: %v, want %v", got, want)
	}
}

// TestTenantLongIDNDomain: a valid domain in Unicode with more than 253 UTF-8 bytes
// and an ASCII form of 253 bytes or less is accepted by POST and PATCH. A domain in
// ASCII with more than 253 bytes is refused. The case of a domain in Unicode is
// mapped as in a browser.
func TestTenantLongIDNDomain(t *testing.T) {
	h := newHarness(t)
	k := &hostKit{t: t, h: h, version: map[string]int{}}
	label := strings.Repeat("é", 50)
	long := strings.Join([]string{label, label, label, label}, ".")
	if len(long) <= 253 {
		t.Fatalf("the test host has %d bytes", len(long))
	}
	r := h.do("POST", "/tenants", h.owner, map[string]any{"slug": "long-idn", "name": "Long", "domain": long, "issuer": "https://long-idn.example.com"})
	h.expect(r, 201, "")
	id := r.m(t)["id"].(string)
	k.version[id] = 1
	other := strings.Join([]string{label, label, label, "é"}, ".")
	if st, _, out := k.patch(id, h.owner, map[string]any{"domain": other}); st != 200 {
		t.Fatalf("PATCH with a long domain in Unicode: %d %v", st, out)
	}
	ascii := strings.Repeat("a", 62) + "." + strings.Repeat("b", 62) + "." + strings.Repeat("c", 62) + "." + strings.Repeat("d", 62) + ".example"
	st, fields, _ := k.patch(id, h.owner, map[string]any{"domain": ascii})
	k.wantField("ASCII domain of more than 253 bytes", st, fields, "/domain invalid")
	// The case mapping of Unicode is the same as in a browser.
	if st, _, out := k.patch(id, h.owner, map[string]any{"domain": "İ.example"}); st != 200 || out["domain"] != "xn--i-9bb.example" {
		t.Fatalf("PATCH with the domain İ.example: %d %v", st, out)
	}
}

// detailOf returns the detail of the field error with the pointer from a problem body.
func detailOf(t *testing.T, body []byte, pointer string) string {
	t.Helper()
	var out struct {
		Errors []struct{ Pointer, Code, Detail string } `json:"errors"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	for _, f := range out.Errors {
		if f.Pointer == pointer {
			return f.Detail
		}
	}
	t.Fatalf("no field error %s in %s", pointer, body)
	return ""
}

// TestTenantHostTakenNamesHolder: the field error taken names the tenant that holds
// the host, but only to a key with the role owner. A tenant_admin cannot change a
// host (not_permitted, without a tenant ID), and a write of a tenant_admin that does
// not change the hosts never shows the ID of a different tenant, also when the
// stored hosts conflict.
func TestTenantHostTakenNamesHolder(t *testing.T) {
	h := newHarness(t)
	k := &hostKit{t: t, h: h, version: map[string]int{}}
	holder := k.create(map[string]any{"slug": "holder", "name": "Holder", "domain": "holder.example.com"})
	other := k.create(map[string]any{"slug": "other", "name": "Other", "domain": "other.example.com"})
	oKey, _ := h.key(admin.RoleTenantAdmin, []string{other})

	// The owner gets the ID of the holder, for the domain and for the issuer.
	for pointer, body := range map[string]map[string]any{
		"/domain": {"domain": "holder.example.com:8443", "issuer": "https://other.example.com"},
		"/issuer": {"issuer": "https://holder.example.com/t/other"},
	} {
		r := h.do("PATCH", "/tenants/"+other, h.owner, body, "If-Match", `"v1"`)
		if r.status != 400 {
			t.Fatalf("owner, %s: status %d %s", pointer, r.status, r.body)
		}
		if d := detailOf(t, r.body, pointer); !strings.Contains(d, holder) || strings.Contains(d, other) {
			t.Fatalf("owner, %s: detail %q must name %s only", pointer, d, holder)
		}
	}
	r := h.do("POST", "/tenants", h.owner, map[string]any{"slug": "third", "name": "Third", "domain": "holder.example.com"})
	if r.status != 400 || !strings.Contains(detailOf(t, r.body, "/domain"), holder) {
		t.Fatalf("owner create: %d %s", r.status, r.body)
	}

	// The tenant_admin cannot change a host: not_permitted, and no tenant ID.
	st, fields, out := k.patch(other, oKey, map[string]any{"domain": "holder.example.com"})
	k.wantField("tenant_admin changes the domain to a taken host", st, fields, "/domain not_permitted")
	st, fields, out2 := k.patch(other, oKey, map[string]any{"issuer": "https://holder.example.com/t/other"})
	k.wantField("tenant_admin changes the issuer to a taken host", st, fields, "/issuer not_permitted")
	for _, o := range []map[string]any{out, out2} {
		b, _ := json.Marshal(o)
		if strings.Contains(string(b), holder) || strings.Contains(string(b), `"taken"`) {
			t.Fatalf("tenant_admin response names a tenant or a host check: %s", b)
		}
	}

	// A stored state with a host conflict (made in the database). A write of the
	// tenant_admin that does not change the hosts gets the host error, but not the
	// ID of the other tenant. The owner gets the ID.
	a := k.create(map[string]any{"slug": "legacy-a", "name": "A", "issuer": "https://legacy.example.com/t/legacy-a"})
	b := k.create(map[string]any{"slug": "legacy-b", "name": "B", "issuer": "https://legacy.example.com/t/legacy-b"})
	if _, err := h.s.Pool().Exec(context.Background(),
		`UPDATE tenants SET domain = 'legacy.example.com', domain_host = 'legacy.example.com' WHERE id = $1`, b); err != nil {
		t.Fatal(err)
	}
	aKey, _ := h.key(admin.RoleTenantAdmin, []string{a})
	st, _, out = k.patch(a, aKey, map[string]any{"name": "A renamed"})
	raw, _ := json.Marshal(out)
	if st != 400 || strings.Contains(string(raw), b) || !strings.Contains(string(raw), `"taken"`) {
		t.Fatalf("tenant_admin write without a host change: %d %s", st, raw)
	}
	// A tenant_admin key that can use all tenants gets no ID either, for the write
	// without a host change and for a change of a host.
	wKey, _ := h.key(admin.RoleTenantAdmin, allTenants)
	st, _, out = k.patch(a, wKey, map[string]any{"name": "A renamed again"})
	raw, _ = json.Marshal(out)
	if st != 400 || strings.Contains(string(raw), b) || !strings.Contains(string(raw), `"taken"`) {
		t.Fatalf("all-tenants tenant_admin write without a host change: %d %s", st, raw)
	}
	st, fields, out = k.patch(other, wKey, map[string]any{"domain": "holder.example.com"})
	k.wantField("all-tenants tenant_admin changes the domain to a taken host", st, fields, "/domain not_permitted")
	if raw, _ = json.Marshal(out); strings.Contains(string(raw), holder) {
		t.Fatalf("all-tenants tenant_admin response names a tenant: %s", raw)
	}
	// The owner gets no tenant ID for an error that is not taken.
	for pointer, body := range map[string]map[string]any{
		"/domain": {"domain": "xn--zz-invalid--.example"},
		"/issuer": {"issuer": "https://OTHER.example.com"},
	} {
		r := h.do("PATCH", "/tenants/"+other, h.owner, body, "If-Match", `"v1"`)
		if r.status != 400 || strings.Contains(string(r.body), "The ID of that tenant is") {
			t.Fatalf("owner, %s: %d %s", pointer, r.status, r.body)
		}
		detailOf(t, r.body, pointer)
	}
	r = h.do("PATCH", "/tenants/"+a, h.owner, map[string]any{"name": "A renamed"}, "If-Match", `"v1"`)
	if r.status != 400 || !strings.Contains(detailOf(t, r.body, "/issuer"), b) {
		t.Fatalf("owner write without a host change: %d %s", r.status, r.body)
	}
}
