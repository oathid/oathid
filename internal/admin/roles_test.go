package admin_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/oathid/oathid/internal/admin"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
)

// allRoles are the roles of API keys, in the sequence of the schema Role.
var allRoles = []string{admin.RoleOwner, admin.RoleTenantAdmin, admin.RoleSupportAgent, admin.RoleAuditor}

// specOperation is one operation of admin.yaml.
type specOperation struct {
	method string
	path   string
	id     string
	roles  []string
}

// adminDocument reads api/openapi/admin.yaml.
func adminDocument(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi", "admin.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// specOperations returns the operations of admin.yaml with their extension
// x-oathid-roles, sorted by path and method. Each operation must have the extension:
// a list of known roles without duplicates.
func specOperations(t *testing.T, doc map[string]any) []specOperation {
	t.Helper()
	paths, ok := doc["paths"].(map[string]any)
	if !ok || len(paths) == 0 {
		t.Fatal("admin.yaml has no paths")
	}
	var ops []specOperation
	for path, v := range paths {
		item, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("the path %s is not an object", path)
		}
		for method, v := range item {
			switch method {
			case "get", "put", "post", "delete", "options", "head", "patch", "trace":
			default:
				continue
			}
			op, ok := v.(map[string]any)
			if !ok {
				t.Fatalf("%s %s is not an object", method, path)
			}
			o := specOperation{method: strings.ToUpper(method), path: path}
			o.id, _ = op["operationId"].(string)
			list, ok := op["x-oathid-roles"].([]any)
			if !ok || len(list) == 0 {
				t.Errorf("%s (%s %s) has no list x-oathid-roles", o.id, o.method, path)
				continue
			}
			for _, r := range list {
				role, _ := r.(string)
				if !slices.Contains(allRoles, role) {
					t.Errorf("%s: x-oathid-roles has the unknown role %v", o.id, r)
				}
				if slices.Contains(o.roles, role) {
					t.Errorf("%s: x-oathid-roles has the role %s two times", o.id, role)
				}
				o.roles = append(o.roles, role)
			}
			ops = append(ops, o)
		}
	}
	sort.Slice(ops, func(i, j int) bool {
		if ops[i].path != ops[j].path {
			return ops[i].path < ops[j].path
		}
		return ops[i].method < ops[j].method
	})
	return ops
}

var pathParamRe = regexp.MustCompile(`\{([a-z_]+)\}`)

// contractOnly are the operations of admin.yaml that the server does not serve at
// this time. The contract change of a milestone adds them before the server code
// (record 0032). TestOperationRoles does not compare their x-oathid-roles with the
// router, because the router gives 404 to each role.
//
// Each server PR that adds a route removes its operations from this list and from
// the list contractOnly in internal/server/openapi_test.go. The test stops in two
// conditions:
//   - A listed operation gets a response other than 404 not_found.
//   - The list has an operation that admin.yaml does not have.
var contractOnly = map[string]bool{}

// TestOperationRoles compares the extension x-oathid-roles of each operation of
// admin.yaml with the role checks of the router. For each operation and each role,
// the response must be 403 forbidden exactly when the role is not in the list.
// TestRoutesMatchOpenAPI (internal/server) makes sure that the router serves
// exactly the operations of admin.yaml.
//
// The keys have access to all tenants, thus the tenant check of the path does not
// stop the requests. The requests have no body, and the IDs in the path do not
// exist. Thus most requests of a permitted role stop after the role check (400,
// 404, 428). Each operation gets a new tenant, and the roles that cannot use the
// operation send their requests first. Thus a change by a permitted role, for
// example the deletion of the tenant or a key rotation, cannot change a different
// result.
func TestOperationRoles(t *testing.T) {
	doc := adminDocument(t)

	// The schema Role has the roles of the router.
	components, _ := doc["components"].(map[string]any)
	schemas, _ := components["schemas"].(map[string]any)
	role, _ := schemas["Role"].(map[string]any)
	values, _ := role["enum"].([]any)
	var enum []string
	for _, v := range values {
		s, _ := v.(string)
		enum = append(enum, s)
	}
	if !slices.Equal(enum, allRoles) {
		t.Fatalf("the schema Role has %v, want %v", enum, allRoles)
	}

	ops := specOperations(t, doc)
	if t.Failed() {
		t.FailNow()
	}

	h := newHarness(t)
	keys := map[string]string{admin.RoleOwner: h.owner}
	for _, role := range allRoles[1:] {
		keys[role], _ = h.key(role, allTenants)
	}
	n := 0
	listed := map[string]bool{}
	for _, op := range ops {
		key := op.method + " " + op.path
		listed[key] = contractOnly[key]
		tid := ""
		if strings.Contains(op.path, "{tenant_id}") {
			n++
			tid = h.tenant("roles" + strconv.Itoa(n))
		}
		path := pathParamRe.ReplaceAllStringFunc(op.path, func(p string) string {
			switch p {
			case "{tenant_id}":
				return tid
			case "{flow_type}":
				return "sign_in"
			}
			return "x_" + p[1:len(p)-1] + "_none"
		})
		denied := []string{}
		for _, role := range allRoles {
			if !slices.Contains(op.roles, role) {
				denied = append(denied, role)
			}
		}
		for _, role := range append(denied, op.roles...) {
			r := h.do(op.method, path, keys[role], nil)
			var p httpx.Problem
			if r.status >= 400 {
				r.decode(t, &p)
			}
			if contractOnly[key] {
				if r.status != 404 || p.Code != "not_found" {
					t.Errorf("%s (%s): the server gives the role %s the status %d. Remove the operation from contractOnly: %s",
						op.id, key, role, r.status, r.body)
				}
				continue
			}
			forbidden := r.status == 403 && p.Code == "forbidden"
			// A refusal before the role check does not show if the router lets the
			// role use the operation.
			early := r.status == 401 || r.status == 429 || p.Detail == "the tenant does not exist"
			switch permitted := slices.Contains(op.roles, role); {
			case early:
				t.Errorf("%s (%s %s), role %s: the request stops before the role check: %d %s",
					op.id, op.method, op.path, role, r.status, r.body)
			case permitted && forbidden:
				t.Errorf("%s (%s %s): x-oathid-roles has %s, but the router refuses the role: %d %s",
					op.id, op.method, op.path, role, r.status, r.body)
			case !permitted && !forbidden:
				t.Errorf("%s (%s %s): x-oathid-roles does not have %s, but the router does not give 403 forbidden: %d %s",
					op.id, op.method, op.path, role, r.status, r.body)
			}
		}
	}
	for key := range contractOnly {
		if !listed[key] {
			t.Errorf("contractOnly has %s, but admin.yaml does not", key)
		}
	}
}

// TestPrincipal examines GET /admin/v1/me: each role reads its API key, without a
// secret and without the hash of the key. The read writes no audit event.
func TestPrincipal(t *testing.T) {
	h := newHarness(t)
	t1 := h.tenant("acme")
	t2 := h.tenant("globex")
	auditCount := func() int {
		n := len(h.audit("/audit-events?limit=200", h.owner).Data)
		for _, tid := range []string{t1, t2} {
			n += len(h.audit("/tenants/"+tid+"/audit-events?limit=200", h.owner).Data)
		}
		return n
	}
	before := auditCount()

	for _, c := range []struct {
		role    string
		tenants []string
	}{
		{admin.RoleOwner, nil},
		{admin.RoleTenantAdmin, []string{t1, t2}},
		{admin.RoleSupportAgent, []string{t2}},
		{admin.RoleAuditor, allTenants},
	} {
		raw, kid := h.key(c.role, c.tenants)
		r := h.do("GET", "/me", raw, nil)
		h.expect(r, 200, "")
		var got struct {
			Type      string   `json:"type"`
			ID        string   `json:"id"`
			Name      string   `json:"name"`
			Role      string   `json:"role"`
			TenantIDs []string `json:"tenant_ids"`
		}
		r.decode(t, &got)
		want := c.tenants
		if want == nil {
			want = []string{}
		}
		if got.Type != "api_key" || got.ID != kid || got.Name != c.role || got.Role != c.role ||
			got.TenantIDs == nil || !slices.Equal(got.TenantIDs, want) {
			t.Fatalf("%s: principal %s", c.role, r.body)
		}
		// Only the five members: no secret and no hash of the key.
		members := []string{}
		for k := range r.m(t) {
			members = append(members, k)
		}
		sort.Strings(members)
		if strings.Join(members, ",") != "id,name,role,tenant_ids,type" {
			t.Fatalf("%s: members %v", c.role, members)
		}
		body := string(r.body)
		sum := id.Hash(raw)
		for _, secret := range []string{raw, strings.TrimPrefix(raw, "oak_"), hex.EncodeToString(sum),
			base64.StdEncoding.EncodeToString(sum), base64.RawURLEncoding.EncodeToString(sum)} {
			if strings.Contains(body, secret) {
				t.Fatalf("%s: the response contains the key or its hash: %s", c.role, body)
			}
		}
		if r.header.Get("ETag") != "" || r.header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: headers %v", c.role, r.header)
		}
	}
	if after := auditCount(); after != before {
		t.Fatalf("GET /me wrote %d audit events", after-before)
	}

	// Without a valid credential: 401.
	for _, k := range []string{"", "oak_unknown", "not-a-key"} {
		r := h.do("GET", "/me", k, nil)
		h.expect(r, 401, "unauthenticated")
		if r.header.Get("WWW-Authenticate") != "Bearer" {
			t.Fatalf("WWW-Authenticate %q", r.header.Get("WWW-Authenticate"))
		}
	}
	raw, kid := h.key(admin.RoleSupportAgent, allTenants)
	h.expect(h.do("GET", "/me", raw, nil), 200, "")
	h.expect(h.do("DELETE", "/api-keys/"+kid, h.owner, nil), 204, "")
	h.expect(h.do("GET", "/me", raw, nil), 401, "unauthenticated")
}

// tenantSummaryKeys is the allowlist of the owner ruling for the role
// support_agent: the members of the summary of a tenant, sorted.
var tenantSummaryKeys = []string{"id", "issuer", "name", "slug", "ui_url"}

// sortedKeys gives the member names of a JSON object, sorted.
func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// dig gives the object at the path of member names in v.
func dig(t *testing.T, v any, path ...string) map[string]any {
	t.Helper()
	for _, name := range path {
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("admin.yaml: no object at %s", strings.Join(path, " > "))
		}
		v = m[name]
	}
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("admin.yaml: no object at %s", strings.Join(path, " > "))
	}
	return m
}

// propertyNames gives the names of the properties of a schema, sorted.
func propertyNames(t *testing.T, schema map[string]any) []string {
	t.Helper()
	return sortedKeys(dig(t, schema, "properties"))
}

// oneOfRefs gives the references of the oneOf list of a schema.
func oneOfRefs(schema map[string]any) []string {
	list, _ := schema["oneOf"].([]any)
	var out []string
	for _, v := range list {
		m, _ := v.(map[string]any)
		ref, _ := m["$ref"].(string)
		out = append(out, ref)
	}
	return out
}

// tenantReadSchemas compiles the schemas of the responses of getTenant and
// listTenants from admin.yaml.
func tenantReadSchemas(t *testing.T) (read, list *jsonschema.Schema) {
	t.Helper()
	const url = "https://oathid.dev/api/openapi/admin.yaml"
	text, err := json.Marshal(adminDocument(t))
	if err != nil {
		t.Fatal(err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	if err := c.AddResource(url, inst); err != nil {
		t.Fatal(err)
	}
	if read, err = c.Compile(url + "#/paths/~1tenants~1%7Btenant_id%7D/get/responses/200/content/application~1json/schema"); err != nil {
		t.Fatal(err)
	}
	if list, err = c.Compile(url + "#/components/schemas/TenantList"); err != nil {
		t.Fatal(err)
	}
	return read, list
}

// agrees stops the test if body does not agree with the schema.
func agrees(t *testing.T, schema *jsonschema.Schema, body []byte) {
	t.Helper()
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(v); err != nil {
		t.Fatalf("the response does not agree with admin.yaml: %v\n%s", err, body)
	}
}

// TestTenantSummarySchema compares the schema TenantSummary of admin.yaml with the
// allowlist of the summary. The read and the list of tenants give a Tenant or a
// TenantSummary.
func TestTenantSummarySchema(t *testing.T) {
	doc := adminDocument(t)
	summary := dig(t, doc, "components", "schemas", "TenantSummary")
	if got := propertyNames(t, summary); !slices.Equal(got, tenantSummaryKeys) {
		t.Errorf("TenantSummary has the properties %v, want %v", got, tenantSummaryKeys)
	}
	var required []string
	list, _ := summary["required"].([]any)
	for _, v := range list {
		s, _ := v.(string)
		required = append(required, s)
	}
	sort.Strings(required)
	if !slices.Equal(required, tenantSummaryKeys) {
		t.Errorf("TenantSummary has the required properties %v, want %v", required, tenantSummaryKeys)
	}
	if v, ok := summary["additionalProperties"].(bool); !ok || v {
		t.Errorf("TenantSummary must have additionalProperties: false, not %v", summary["additionalProperties"])
	}

	want := []string{"#/components/schemas/Tenant", "#/components/schemas/TenantSummary"}
	read := dig(t, doc, "paths", "/tenants/{tenant_id}", "get", "responses", "200", "content", "application/json", "schema")
	if got := oneOfRefs(read); !slices.Equal(got, want) {
		t.Errorf("the response of getTenant has oneOf %v, want %v", got, want)
	}
	items := dig(t, doc, "components", "schemas", "TenantList", "properties", "data", "items")
	if got := oneOfRefs(items); !slices.Equal(got, want) {
		t.Errorf("the items of TenantList have oneOf %v, want %v", got, want)
	}
}

// TestSupportAgentTenants examines the tenant reads of the role support_agent. A key
// with assigned tenants lists and reads only these tenants, and only their summary.
// For a different tenant, the response is the same as for the role tenant_admin:
// 404 not_found. The role cannot make, change or delete a tenant. The other roles
// read the full tenant.
func TestSupportAgentTenants(t *testing.T) {
	h := newHarness(t)
	readSchema, listSchema := tenantReadSchemas(t)
	tenantKeys := propertyNames(t, dig(t, adminDocument(t), "components", "schemas", "Tenant"))
	// The list gives the full tenant without its warnings.
	listKeys := slices.DeleteFunc(slices.Clone(tenantKeys), func(k string) bool { return k == "warnings" })
	t1 := h.tenant("acme")
	t2 := h.tenant("globex")
	t3 := h.tenant("initech")
	sa, _ := h.key(admin.RoleSupportAgent, []string{t3, t1})
	ta, _ := h.key(admin.RoleTenantAdmin, []string{t3, t1})
	au, _ := h.key(admin.RoleAuditor, []string{t3, t1})

	type tenantPage struct {
		Data       []map[string]any `json:"data"`
		NextCursor *string          `json:"next_cursor"`
	}
	// list reads all pages of GET /tenants with the given page size and gives the
	// tenants. Each page must agree with the schema TenantList.
	list := func(key string, limit int) []map[string]any {
		t.Helper()
		var items []map[string]any
		cursor := ""
		for range 10 {
			path := "/tenants?limit=" + strconv.Itoa(limit)
			if cursor != "" {
				path += "&cursor=" + cursor
			}
			r := h.do("GET", path, key, nil)
			h.expect(r, 200, "")
			agrees(t, listSchema, r.body)
			var p tenantPage
			r.decode(t, &p)
			items = append(items, p.Data...)
			if p.NextCursor == nil {
				return items
			}
			cursor = *p.NextCursor
		}
		t.Fatalf("GET /tenants: more than 10 pages")
		return nil
	}
	ids := func(items []map[string]any) []string {
		out := make([]string, 0, len(items))
		for _, it := range items {
			id, _ := it["id"].(string)
			out = append(out, id)
		}
		return out
	}
	// owner gives the full read of each tenant by the owner.
	owner := map[string]map[string]any{}
	for _, tid := range []string{t1, t2, t3} {
		r := h.do("GET", "/tenants/"+tid, h.owner, nil)
		h.expect(r, 200, "")
		owner[tid] = r.m(t)
	}
	// isSummary stops the test if the tenant is not a summary. A summary has exactly
	// the members of the allowlist, with the values of the owner read.
	isSummary := func(what string, got map[string]any) {
		t.Helper()
		if keys := sortedKeys(got); !slices.Equal(keys, tenantSummaryKeys) {
			t.Fatalf("%s has the members %v, want %v", what, keys, tenantSummaryKeys)
		}
		id, _ := got["id"].(string)
		full, ok := owner[id]
		if !ok {
			t.Fatalf("%s: unknown tenant %v", what, got["id"])
		}
		for _, k := range tenantSummaryKeys {
			if got[k] != full[k] {
				t.Fatalf("%s: %s is %v, the owner read gives %v", what, k, got[k], full[k])
			}
		}
	}

	// The list has only the assigned tenants, on one page and on pages of one tenant.
	// Each tenant is a summary.
	want := []string{t1, t3}
	sort.Strings(want)
	for _, limit := range []int{50, 1} {
		items := list(sa, limit)
		if got := ids(items); !slices.Equal(got, want) {
			t.Fatalf("support agent list, limit %d: %v, want %v (not %s)", limit, got, want, t2)
		}
		for _, it := range items {
			isSummary("support agent list, limit "+strconv.Itoa(limit), it)
		}
	}
	// A key with access to all tenants lists all tenants, as summaries.
	all, _ := h.key(admin.RoleSupportAgent, allTenants)
	wantAll := []string{t1, t2, t3}
	sort.Strings(wantAll)
	items := list(all, 50)
	if got := ids(items); !slices.Equal(got, wantAll) {
		t.Fatalf("support agent list with all tenants: %v, want %v", got, wantAll)
	}
	for _, it := range items {
		isSummary("support agent list with all tenants", it)
	}

	// The read of an assigned tenant gives its summary, without an ETag.
	for _, tid := range []string{t1, t3} {
		r := h.do("GET", "/tenants/"+tid, sa, nil)
		h.expect(r, 200, "")
		agrees(t, readSchema, r.body)
		isSummary("support agent read of "+tid, r.m(t))
		if e := r.header.Values("ETag"); len(e) > 0 {
			t.Fatalf("support agent read of %s: the response has the ETag %v", tid, e)
		}
	}

	// The roles owner, tenant_admin and auditor get the full tenant: each member of
	// the schema Tenant, and an ETag for the read.
	for _, c := range []struct{ role, key string }{
		{admin.RoleOwner, h.owner}, {admin.RoleTenantAdmin, ta}, {admin.RoleAuditor, au},
	} {
		for _, it := range list(c.key, 50) {
			if got := sortedKeys(it); !slices.Equal(got, listKeys) {
				t.Fatalf("%s list: the tenant has the members %v, want %v", c.role, got, listKeys)
			}
		}
		for _, tid := range []string{t1, t3} {
			r := h.do("GET", "/tenants/"+tid, c.key, nil)
			h.expect(r, 200, "")
			agrees(t, readSchema, r.body)
			if got := sortedKeys(r.m(t)); !slices.Equal(got, tenantKeys) {
				t.Fatalf("%s read of %s: the members %v, want %v", c.role, tid, got, tenantKeys)
			}
			if !reflect.DeepEqual(r.m(t), owner[tid]) || r.header.Get("ETag") != `"v1"` {
				t.Fatalf("%s read of %s: %s %s", c.role, tid, r.header.Get("ETag"), r.body)
			}
		}
	}

	// A tenant that is not assigned, and a tenant that does not exist, get the same
	// response as for the role tenant_admin.
	problem := func(r resp) httpx.Problem {
		t.Helper()
		var p httpx.Problem
		r.decode(t, &p)
		p.TraceID = ""
		return p
	}
	for _, tid := range []string{t2, "ten_nothere"} {
		r := h.do("GET", "/tenants/"+tid, sa, nil)
		h.expect(r, 404, "not_found")
		a := h.do("GET", "/tenants/"+tid, ta, nil)
		h.expect(a, 404, "not_found")
		if got, want := problem(r), problem(a); !reflect.DeepEqual(got, want) {
			t.Fatalf("support agent read of %s: %+v, tenant admin read: %+v", tid, got, want)
		}
	}

	// No write operation on the tenants.
	h.expect(h.do("POST", "/tenants", sa, map[string]any{"slug": "nope", "name": "X", "domain": "nope.example.com"}), 403, "forbidden")
	h.expect(h.do("PATCH", "/tenants/"+t1, sa, map[string]any{"name": "Changed"}, "If-Match", `"v1"`), 403, "forbidden")
	h.expect(h.do("DELETE", "/tenants/"+t1, sa, nil), 403, "forbidden")
	// The Admin API has no PUT operation on a tenant.
	h.expect(h.do("PUT", "/tenants/"+t1, sa, map[string]any{"name": "Changed"}), 405, "")
	// A tenant that is not assigned gets 404 not_found before the role check, as for
	// the read.
	h.expect(h.do("PATCH", "/tenants/"+t2, sa, map[string]any{"name": "Changed"}, "If-Match", `"v1"`), 404, "not_found")
	h.expect(h.do("DELETE", "/tenants/"+t2, sa, nil), 404, "not_found")
	if got := ids(list(h.owner, 50)); !slices.Equal(got, wantAll) {
		t.Fatalf("tenants after the refused writes: %v, want %v", got, wantAll)
	}
	for _, tid := range []string{t1, t2, t3} {
		var tn struct {
			Name string `json:"name"`
		}
		r := h.do("GET", "/tenants/"+tid, h.owner, nil)
		h.expect(r, 200, "")
		r.decode(t, &tn)
		if tn.Name == "Changed" || r.header.Get("ETag") != `"v1"` {
			t.Fatalf("the tenant %s changed: %s %s", tid, r.header.Get("ETag"), r.body)
		}
	}
}
