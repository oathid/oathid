package server

import (
	"bufio"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/storetest"
)

// openAPIOperations reads the "paths" of an OpenAPI document and returns the
// operations as "METHOD /path" with each path parameter written as "{}".
func openAPIOperations(t *testing.T, file, prefix string) map[string]bool {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "..", "api", "openapi", file))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ops := map[string]bool{}
	inPaths := false
	path := ""
	pathRe := regexp.MustCompile(`^  (/[^:]*):\s*$`)
	methodRe := regexp.MustCompile(`^    (get|post|put|patch|delete):\s*$`)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, " ") && strings.HasSuffix(line, ":") {
			inPaths = line == "paths:"
			continue
		}
		if !inPaths {
			continue
		}
		if m := pathRe.FindStringSubmatch(line); m != nil {
			path = m[1]
			continue
		}
		if m := methodRe.FindStringSubmatch(line); m != nil && path != "" {
			ops[strings.ToUpper(m[1])+" "+normalize(prefix+path)] = true
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(ops) == 0 {
		t.Fatalf("%s has no operations", file)
	}
	return ops
}

var paramRe = regexp.MustCompile(`\{[^}]*\}`)

func normalize(p string) string {
	p = paramRe.ReplaceAllString(p, "{}")
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	return p
}

func routes(t *testing.T, r chi.Router, keep func(string) bool) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	err := chi.Walk(r, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		route = normalize(strings.ReplaceAll(route, "/*/", "/"))
		if keep(route) && method != http.MethodOptions && method != http.MethodHead {
			out[method+" "+route] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func diff(t *testing.T, what string, want, got map[string]bool) {
	t.Helper()
	var missing, extra []string
	for k := range want {
		if !got[k] {
			missing = append(missing, k)
		}
	}
	for k := range got {
		if !want[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	for _, m := range missing {
		t.Errorf("%s: the OpenAPI document has %s, but the server does not", what, m)
	}
	for _, e := range extra {
		t.Errorf("%s: the server has %s, but the OpenAPI document does not", what, e)
	}
}

// contractOnly are the operations of the OpenAPI documents that the server does not
// serve at this time. The contract change of a milestone adds them before the server
// code (record 0032).
//
// Each server PR that adds a route removes its operations from this list. For an
// operation of admin.yaml, it also removes the operation from the list contractOnly
// in internal/admin/roles_test.go. The test stops in two conditions:
//   - The list has an operation that the server serves.
//   - The list has an operation that the documents do not have.
var contractOnly = map[string]bool{
	"GET /v1/flows/{}/connections/{}":              true,
	"GET /v1/connections/{}/callback":              true,
	"POST /v1/connections/{}/callback":             true,
	"GET /v1/connections/{}/saml/metadata":         true,
	"GET /v1/links/{}":                             true,
	"POST /v1/links":                               true,
	"GET /admin/v1/tenants/{}/connections":         true,
	"POST /admin/v1/tenants/{}/connections":        true,
	"GET /admin/v1/tenants/{}/connections/{}":      true,
	"PATCH /admin/v1/tenants/{}/connections/{}":    true,
	"DELETE /admin/v1/tenants/{}/connections/{}":   true,
	"GET /admin/v1/tenants/{}/identity-imports":    true,
	"POST /admin/v1/tenants/{}/identity-imports":   true,
	"GET /admin/v1/tenants/{}/identity-imports/{}": true,
	"GET /admin/v1/tenants/{}/secrets":             true,
	"PUT /admin/v1/tenants/{}/secrets/{}":          true,
	"DELETE /admin/v1/tenants/{}/secrets/{}":       true,
	"GET /admin/v1/modules":                        true,
}

// withoutContractOnly removes the operations of contractOnly from want. It reports
// each operation of contractOnly that the server serves. It returns the operations of
// contractOnly that are in want.
func withoutContractOnly(t *testing.T, what string, want, got map[string]bool) map[string]bool {
	t.Helper()
	found := map[string]bool{}
	for op := range contractOnly {
		if !want[op] {
			continue
		}
		found[op] = true
		if got[op] {
			t.Errorf("%s: the server serves %s. Remove it from contractOnly", what, op)
			continue
		}
		delete(want, op)
	}
	return found
}

// TestRoutesMatchOpenAPI makes sure that the Flow API and the Admin API serve
// exactly the operations of the OpenAPI documents. The operations of contractOnly
// are the exception.
func TestRoutesMatchOpenAPI(t *testing.T) {
	s := storetest.New(t)
	km := keys.NewManager(s, storetest.MasterKey(t))
	app, err := New(config.Config{Role: config.RoleAll}, s, km)
	if err != nil {
		t.Fatal(err)
	}
	flowOps := openAPIOperations(t, "flow.yaml", "")
	public := routes(t, app.publicRouter(), func(r string) bool {
		return strings.HasPrefix(r, "/v1/") || strings.HasPrefix(r, "/health/")
	})
	found := withoutContractOnly(t, "flow.yaml", flowOps, public)
	diff(t, "flow.yaml", flowOps, public)

	adminOps := openAPIOperations(t, "admin.yaml", "/admin/v1")
	admin := routes(t, app.adminRouter(), func(r string) bool { return strings.HasPrefix(r, "/admin/v1/") })
	for op := range withoutContractOnly(t, "admin.yaml", adminOps, admin) {
		found[op] = true
	}
	diff(t, "admin.yaml", adminOps, admin)
	for op := range contractOnly {
		if !found[op] {
			t.Errorf("contractOnly has %s, but the OpenAPI documents do not", op)
		}
	}

	oauth := routes(t, app.publicRouter(), func(r string) bool {
		return strings.HasPrefix(r, "/oauth2/") || strings.HasPrefix(r, "/.well-known/")
	})
	for _, op := range []string{
		"GET /.well-known/openid-configuration", "GET /.well-known/oauth-authorization-server", "GET /oauth2/jwks",
		"GET /oauth2/authorize", "POST /oauth2/token", "GET /oauth2/userinfo", "POST /oauth2/userinfo",
		"POST /oauth2/revoke", "GET /oauth2/end_session", "POST /oauth2/end_session",
	} {
		if !oauth[op] {
			t.Errorf("the server does not serve the OAuth endpoint %s", op)
		}
	}
}
