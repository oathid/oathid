package admin_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/oathid/oathid/ext/directory"
	"github.com/oathid/oathid/internal/admin"
	"github.com/oathid/oathid/internal/connectors"
	"github.com/oathid/oathid/internal/outbound"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/module"
)

// fakeDirectories gives each tenant the same fake directory module.
type fakeDirectories struct{ d *fakeDirectory }

func (f fakeDirectories) TenantDirectory(tenantID string, modules map[string]string, configs map[string]json.RawMessage) (directory.Directory, directory.Request, error) {
	if module.Selected(modules, module.SlotDirectory) == "" {
		return nil, directory.Request{}, connectors.ErrNoDirectory
	}
	return f.d, directory.Request{TenantID: tenantID, Config: configs[module.SlotDirectory]}, nil
}

// fakeDirectory gives its accounts in pages of two, or fails with err.
type fakeDirectory struct {
	accounts []string
	err      error
}

func (f *fakeDirectory) Accounts(_ context.Context, _ directory.Request, page func([]directory.Account) error) error {
	if f.err != nil {
		return f.err
	}
	for i := 0; i < len(f.accounts); i += 2 {
		var p []directory.Account
		for _, a := range f.accounts[i:min(i+2, len(f.accounts))] {
			p = append(p, directory.Account{Traits: json.RawMessage(a)})
		}
		if err := page(p); err != nil {
			return err
		}
	}
	return nil
}

func (f *fakeDirectory) Authenticate(context.Context, directory.Request, string, string) (directory.Account, error) {
	return directory.Account{}, directory.ErrNoAccount
}

// directoryModule is a directory module for the tests of the Admin API: its slot
// accepts it.
const directoryModule = "directory.test_admin"

func init() {
	module.Register(module.DirectoryV1, module.Info[directory.Directory]{ID: directoryModule, CoreAPI: module.CoreAPIv1_4,
		New: func(module.Context) (directory.Directory, error) { return &fakeDirectory{}, nil },
		ConfigSchema: json.RawMessage(`{"type": "object", "properties": {
			"url": {"type": "string", "x-oathid-host": true}}, "additionalProperties": false}`)})
}

// The migrate_credential hook accepts the module directory in place of the URL
// (record 0032, item 71). The module needs a module in the slot directory. A hook
// cannot have a URL and a module, and a different hook cannot have a module. The
// hook with a module has no secret. A read gives the module and no URL.
func TestTenantSettingsDirectoryHook(t *testing.T) {
	const secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
	h := newHarness(t)
	tid := h.tenant("directory-hook")
	version := 1
	patch := func(body string, status int, pointer string) resp {
		t.Helper()
		r := h.do("PATCH", "/tenants/"+tid, h.owner, body, "If-Match", fmt.Sprintf(`"v%d"`, version))
		if status == 200 {
			h.expect(r, 200, "")
			version++
		} else {
			h.expect(r, status, "validation_failed")
			if !strings.Contains(string(r.body), `"pointer":"`+pointer+`"`) {
				t.Fatalf("%s: errors %s", body, r.body)
			}
		}
		return r
	}
	patch(`{"settings":{"hooks":{"migrate_credential":{"module":"directory"}}}}`, 400, "/settings/hooks/migrate_credential/module")
	patch(`{"settings":{"modules":{"directory":"`+directoryModule+`"},"hooks":{"migrate_credential":{"module":"ldap"}}}}`, 400,
		"/settings/hooks/migrate_credential/module")
	patch(`{"settings":{"modules":{"directory":"`+directoryModule+`"},"hooks":{"migrate_credential":{"module":"directory",`+
		`"url":"https://legacy.example.com/migrate","secret":"`+secret+`"}}}}`, 400, "/settings/hooks/migrate_credential/module")
	patch(`{"settings":{"modules":{"directory":"`+directoryModule+`"},"hooks":{"before_token":{"module":"directory",`+
		`"url":"https://hooks.example.com/t","secret":"`+secret+`"}}}}`, 400, "/settings/hooks/before_token/module")
	patch(`{"settings":{"modules":{"directory":"`+directoryModule+`"},"hooks":{"migrate_credential":{"module":"directory",`+
		`"timeout_ms":50}}}}`, 400, "/settings/hooks/migrate_credential/timeout_ms")

	// A URL hook with a secret, then the module in its place: the secret goes away.
	patch(`{"settings":{"hooks":{"migrate_credential":{"url":"https://legacy.example.com/migrate","secret":"`+secret+`"}}}}`, 200, "")
	r := patch(`{"settings":{"modules":{"directory":"`+directoryModule+`"},"hooks":{"migrate_credential":{"url":null,"module":"directory",`+
		`"failure_policy":"fail_open"}}}}`, 200, "")
	hooks := r.m(t)["settings"].(map[string]any)["hooks"].(map[string]any)
	mc, _ := hooks["migrate_credential"].(map[string]any)
	if len(mc) != 3 || mc["module"] != "directory" || mc["failure_policy"] != "fail_open" || mc["timeout_ms"] != float64(2000) {
		t.Fatalf("hook %v", hooks)
	}
	tn, err := h.s.Q().GetTenant(context.Background(), tid)
	if err != nil || !tn.Settings.Hooks.MigrateCredential.Configured() || tn.Settings.Hooks.MigrateCredential.Secret != "" ||
		tn.Settings.Hooks.MigrateCredential.URL != "" {
		t.Fatalf("stored hook %+v %v", tn.Settings.Hooks.MigrateCredential, err)
	}
	// The directory module cannot go away while the hook uses it.
	patch(`{"settings":{"modules":{"directory":null}}}`, 400, "/settings/hooks/migrate_credential/module")
	// Back to a URL: the hook needs a secret again.
	patch(`{"settings":{"hooks":{"migrate_credential":{"module":null,"url":"https://legacy.example.com/migrate"}}}}`, 400,
		"/settings/hooks/migrate_credential/secret")
}

// The import with the JSON body {"source": "directory"} reads the accounts of the
// directory module of the tenant and makes a job with one line for each account
// (record 0032, item 71). The body must name the source. A tenant without a
// directory module gets conflict. A failure of the directory makes no job: a
// configuration that is not usable or an address that is not permitted gets
// conflict, and a different failure gets service_unavailable.
func TestIdentityImportDirectorySource(t *testing.T) {
	d := &fakeDirectory{accounts: []string{
		`{"email":"ada@example.com","name":"Ada"}`, `{"email":"grace@example.com"}`, `{"name":"No Mail"}`,
	}}
	h := newHarnessWith(t, func(deps *admin.Deps) { deps.Directories = fakeDirectories{d} })
	tid := h.tenant("directory-import")
	path := "/tenants/" + tid + "/identity-imports"

	h.expect(h.do("POST", path, h.owner, map[string]any{"source": "directory"}), 409, "conflict")
	h.expect(h.do("PATCH", "/tenants/"+tid, h.owner, `{"settings":{"modules":{"directory":"`+directoryModule+`"}}}`,
		"If-Match", `"v1"`), 200, "")
	for _, c := range []struct {
		body any
		code string
	}{
		{map[string]any{}, "validation_failed"},
		{map[string]any{"source": "ldap"}, "validation_failed"},
		{map[string]any{"source": 7}, "validation_failed"},
		{"[]", "validation_failed"},
		{"{", "invalid_request"},
	} {
		h.expect(h.do("POST", path, h.owner, c.body), 400, c.code)
	}
	h.expect(h.do("POST", path, h.owner, map[string]any{"source": "directory"}, "Content-Type", "text/csv"), 415, "unsupported_media_type")

	r := h.do("POST", path, h.owner, map[string]any{"source": "directory"})
	h.expect(r, 202, "")
	var job importJob
	r.decode(t, &job)
	if job.State != "queued" || job.Total != 3 {
		t.Fatalf("job %+v", job)
	}
	lines, err := h.s.Q().NextIdentityImportLines(context.Background(), tid, job.ID, 10)
	if err != nil || len(lines) != 3 {
		t.Fatalf("lines %d %v", len(lines), err)
	}
	want := []string{
		`{"identifiers":[{"type":"email","value":"ada@example.com","verified":false}],"traits":{"email":"ada@example.com","name":"Ada"}}`,
		`{"identifiers":[{"type":"email","value":"grace@example.com","verified":false}],"traits":{"email":"grace@example.com"}}`,
		`{"identifiers":[],"traits":{"name":"No Mail"}}`,
	}
	for i, l := range lines {
		if l.Number != i+1 || string(l.Data) != want[i] {
			t.Errorf("line %d: %d %s", i, l.Number, l.Data)
		}
	}
	evs, _, err := h.s.Q().ListAuditEvents(context.Background(), tid, store.AuditFilter{Action: "identity_import.started"}, store.Page{Limit: 10})
	if err != nil || len(evs) != 1 || !strings.Contains(string(evs[0].Details), `"source": "directory"`) && !strings.Contains(string(evs[0].Details), `"source":"directory"`) {
		t.Fatalf("audit events %+v", evs)
	}

	// A directory without accounts: the configuration is often not correct.
	accounts := d.accounts
	d.accounts = nil
	h.expect(h.do("POST", path, h.owner, map[string]any{"source": "directory"}), 409, "conflict")
	d.accounts = accounts

	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{fmt.Errorf("directory.test: %w: ldap:// without start_tls has no TLS", directory.ErrConfig), 409, "conflict"},
		{fmt.Errorf("connect: %w", module.ErrNotPermitted), 409, "conflict"},
		{fmt.Errorf("dial tcp 10.0.0.5:636: %w: 10.0.0.5", outbound.ErrBlockedAddress), 409, "conflict"},
		{fmt.Errorf("secret: %w", module.ErrNotFound), 409, "conflict"},
		{errors.New("directory.test: search: LDAP result code 51 (Busy)"), 503, "service_unavailable"},
	} {
		d.err = c.err
		r := h.do("POST", path, h.owner, map[string]any{"source": "directory"})
		h.expect(r, c.status, c.code)
		if strings.Contains(string(r.body), "10.0.0.5") {
			t.Errorf("the problem has the address of the server: %s", r.body)
		}
	}
	jobs := h.do("GET", path, h.owner, nil)
	h.expect(jobs, 200, "")
	var list struct {
		Data []importJob `json:"data"`
	}
	jobs.decode(t, &list)
	if len(list.Data) != 1 {
		t.Fatalf("%d jobs after the failures", len(list.Data))
	}
}
