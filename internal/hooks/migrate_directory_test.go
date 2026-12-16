package hooks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oathid/oathid/ext/directory"
	"github.com/oathid/oathid/internal/store"
)

// fakeDirectory answers Authenticate with the outcome of the login, and records the
// calls.
type fakeDirectory struct {
	mu    sync.Mutex
	calls int
	// outcome is the result for the password testPassword.
	outcome error
	// delay makes Authenticate wait until the context ends or the delay passes.
	delay time.Duration
	req   directory.Request
}

func (f *fakeDirectory) Accounts(context.Context, directory.Request, func([]directory.Account) error) error {
	return nil
}

func (f *fakeDirectory) Authenticate(ctx context.Context, r directory.Request, login, password string) (directory.Account, error) {
	f.mu.Lock()
	f.calls++
	f.req = r
	f.mu.Unlock()
	if f.delay > 0 {
		select {
		case <-ctx.Done():
			return directory.Account{}, ctx.Err()
		case <-time.After(f.delay):
		}
	}
	if f.outcome != nil {
		return directory.Account{}, f.outcome
	}
	if password != testPassword {
		return directory.Account{}, directory.ErrWrongPassword
	}
	return directory.Account{Traits: json.RawMessage(`{"email":"` + login + `","name":"Legacy Person"}`)}, nil
}

// fakeDirectories gives the fake directory to each tenant with a module in the slot
// directory.
type fakeDirectories struct{ d *fakeDirectory }

func (f fakeDirectories) TenantDirectory(tenantID string, modules map[string]string, configs map[string]json.RawMessage) (directory.Directory, directory.Request, error) {
	if modules["directory"] == "" {
		return nil, directory.Request{}, errors.New("no directory module")
	}
	return f.d, directory.Request{TenantID: tenantID, Config: configs["directory"]}, nil
}

// directoryTenant returns a tenant with a migrate_credential hook with the module
// directory, the failure policy and a timeout of 300 ms.
func directoryTenant(id, policy string) *store.Tenant {
	return &store.Tenant{ID: id, Settings: store.TenantSettings{
		Modules:      map[string]string{"directory": "directory.test"},
		ModuleConfig: map[string]json.RawMessage{"directory": json.RawMessage(`{"url":"ldaps://ldap.example.com"}`)},
		Hooks: store.HookSettings{MigrateCredential: &store.HookConfig{Module: ModuleDirectory, TimeoutMS: 300,
			FailurePolicy: policy}},
	}}
}

// A migrate_credential hook with the module directory does the check of the password
// with the directory module of the tenant (record 0032, items 41 and 71): a correct
// password gives migrate with the traits of the account and the unverified identifier
// of the request, an incorrect password gives reject, and an unknown account gives
// not_found. The module gets the configuration of the tenant. The hook needs no URL,
// and the client sends no HTTP request.
func TestMigrateDirectoryResults(t *testing.T) {
	d := &fakeDirectory{}
	c := New(nil, testPolicy)
	c.SetDirectories(fakeDirectories{d})
	tn := directoryTenant("ten_directory_results", "fail_closed")
	ctx := context.Background()

	res, err := c.MigrateCredential(ctx, tn, migrateRequest())
	if err != nil || res.Action != MigrateAction || res.Verified || len(res.Identifiers) != 1 ||
		res.Identifiers[0] != (MigratedIdentifier{Type: "email", Value: testIdentifier}) ||
		!strings.Contains(string(res.Traits), `"name":"Legacy Person"`) {
		t.Fatalf("correct password: %+v %v", res, err)
	}
	if d.req.TenantID != tn.ID || string(d.req.Config) != `{"url":"ldaps://ldap.example.com"}` {
		t.Fatalf("request of the module: %+v", d.req)
	}
	r := migrateRequest()
	r.Password = "Qz7-Vellum-Orchid-Lantern-19"
	if res, err := c.MigrateCredential(ctx, tn, r); err != nil || res.Action != RejectAction {
		t.Fatalf("incorrect password: %+v %v", res, err)
	}
	d.outcome = directory.ErrNoAccount
	if res, err := c.MigrateCredential(ctx, tn, migrateRequest()); err != nil || res.Action != NotFoundAction {
		t.Fatalf("unknown account: %+v %v", res, err)
	}
	// The answers of the directory are not failures: the breaker stays closed.
	d.outcome = directory.ErrWrongPassword
	for range breakerThreshold + 2 {
		if res, err := c.MigrateCredential(ctx, tn, migrateRequest()); err != nil || res.Action != RejectAction {
			t.Fatalf("reject: %+v %v", res, err)
		}
	}
	if g := breakerGauge(t, MigrateCredentialHook, tn.ID); g == breakerOpen {
		t.Fatal("the breaker counted the answers of the directory")
	}
}

// Security: more than one account of the directory with the identifier gives the
// failure policy, but the breaker does not count it. Else a person who selects such
// an identifier opens the breaker, and each other migration of the tenant gets the
// failure policy.
func TestMigrateDirectoryAmbiguous(t *testing.T) {
	logs := &lockedBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	for _, policy := range []string{"fail_open", "fail_closed"} {
		d := &fakeDirectory{outcome: directory.ErrAmbiguous}
		c := New(nil, testPolicy)
		c.SetDirectories(fakeDirectories{d})
		tn := directoryTenant("ten_directory_ambiguous_"+policy, policy)
		for i := range breakerThreshold + 2 {
			res, err := c.MigrateCredential(context.Background(), tn, migrateRequest())
			if policy == "fail_open" && (err != nil || res.Action != NotFoundAction) {
				t.Fatalf("%s call %d: %+v %v, want not_found", policy, i, res, err)
			}
			if policy == "fail_closed" && !errors.Is(err, ErrFailed) {
				t.Fatalf("%s call %d: %+v %v, want ErrFailed", policy, i, res, err)
			}
		}
		if d.calls != breakerThreshold+2 {
			t.Fatalf("%s: %d calls of the module: the breaker opened", policy, d.calls)
		}
		// A correct check after the ambiguous identifiers still migrates.
		d.outcome = nil
		if res, err := c.MigrateCredential(context.Background(), tn, migrateRequest()); err != nil || res.Action != MigrateAction {
			t.Fatalf("%s: after the ambiguous identifiers: %+v %v", policy, res, err)
		}
	}
	if !strings.Contains(logs.String(), "more than one account of the directory") || strings.Contains(logs.String(), testIdentifier) {
		t.Fatalf("logs: %s", logs)
	}
}

// A different error of the directory, a timeout, and a process without directory
// modules give the failure policy. The breaker counts the errors, and after its
// threshold the module gets no call. The log has no identifier and no password.
func TestMigrateDirectoryFailures(t *testing.T) {
	logs := &lockedBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	n := 0
	for name, d := range map[string]*fakeDirectory{
		"error":   {outcome: errors.New("directory.test: the server did not answer")},
		"config":  {outcome: fmt.Errorf("directory.test: %w: no TLS", directory.ErrConfig)},
		"timeout": {delay: 5 * time.Second},
	} {
		for _, policy := range []string{"fail_open", "fail_closed"} {
			n++
			d.calls = 0
			c := New(nil, testPolicy)
			c.SetDirectories(fakeDirectories{d})
			tn := directoryTenant(fmt.Sprintf("ten_directory_failure_%d", n), policy)
			for i := range breakerThreshold + 2 {
				res, err := c.MigrateCredential(context.Background(), tn, migrateRequest())
				if policy == "fail_open" && (err != nil || res.Action != NotFoundAction) {
					t.Fatalf("%s %s call %d: %+v %v, want not_found", name, policy, i, res, err)
				}
				if policy == "fail_closed" && !errors.Is(err, ErrFailed) {
					t.Fatalf("%s %s call %d: %+v %v, want ErrFailed", name, policy, i, res, err)
				}
			}
			if d.calls != breakerThreshold {
				t.Errorf("%s %s: %d calls of the module, want %d", name, policy, d.calls, breakerThreshold)
			}
		}
	}
	// A process without directory modules, and a module value that is not known.
	for _, tn := range []*store.Tenant{directoryTenant("ten_directory_none", "fail_closed")} {
		if _, err := New(nil, testPolicy).MigrateCredential(context.Background(), tn, migrateRequest()); !errors.Is(err, ErrFailed) {
			t.Fatalf("no directories: %v", err)
		}
	}
	tn := directoryTenant("ten_directory_unknown", "fail_closed")
	tn.Settings.Hooks.MigrateCredential.Module = "other"
	c := New(nil, testPolicy)
	c.SetDirectories(fakeDirectories{&fakeDirectory{}})
	if _, err := c.MigrateCredential(context.Background(), tn, migrateRequest()); !errors.Is(err, ErrFailed) {
		t.Fatalf("unknown module: %v", err)
	}
	if !strings.Contains(logs.String(), "hook failed") {
		t.Fatalf("logs: %s", logs)
	}
	for _, v := range []string{testIdentifier, testPassword} {
		if strings.Contains(logs.String(), v) {
			t.Errorf("the log contains %s", v)
		}
	}
}
