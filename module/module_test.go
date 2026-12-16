package module_test

import (
	"context"
	"crypto"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/oathid/oathid/ext/audit"
	"github.com/oathid/oathid/ext/email"
	"github.com/oathid/oathid/ext/keys"
	"github.com/oathid/oathid/module"
)

type testDriver struct{ name string }

func (testDriver) Generate(context.Context, keys.Key) (keys.Generated, error) {
	return keys.Generated{}, errors.New("not used")
}

func (testDriver) Signer(context.Context, keys.Key, []byte) (crypto.Signer, error) {
	return nil, errors.New("not used")
}

type testSink struct{}

func (testSink) Send(context.Context, []audit.Event) error { return nil }

// register registers a module for the test and removes it at the end of the test.
func register[T any](t *testing.T, iface *module.Interface[T], m module.Info[T]) {
	t.Helper()
	module.Register(iface, m)
	t.Cleanup(func() { module.Unregister(m.ID) })
}

func newDriver(c module.Context) (keys.Driver, error) {
	if c.Context == nil || c.Logger == nil {
		return nil, errors.New("no context")
	}
	return testDriver{name: "test"}, nil
}

func TestRegisterGetListNew(t *testing.T) {
	register(t, module.KeyDriverV1, module.Info[keys.Driver]{ID: "keys.test_b", CoreAPI: module.CoreAPIv1_0, New: newDriver})
	register(t, module.KeyDriverV1, module.Info[keys.Driver]{ID: "keys.test_a", CoreAPI: module.CoreAPIv1_0, New: newDriver})

	e, ok := module.Get("keys.test_a")
	if !ok || e.Interface != "keys.Driver/v1" || e.CoreAPI != module.CoreAPIv1_0 {
		t.Fatalf("Get: %+v %v", e, ok)
	}
	if _, ok := module.Get("keys.nothere"); ok {
		t.Fatal("Get of an unknown module")
	}
	var ids []string
	for _, e := range module.List() {
		ids = append(ids, e.ID)
	}
	if !slices.IsSorted(ids) || !slices.Contains(ids, "keys.test_a") || !slices.Contains(ids, "keys.test_b") {
		t.Fatalf("List: %v", ids)
	}

	d, err := module.New(module.KeyDriverV1, "keys.test_a", module.Context{})
	if err != nil {
		t.Fatal(err)
	}
	if d.(testDriver).name != "test" {
		t.Fatalf("New: %+v", d)
	}
}

func TestNewRefusals(t *testing.T) {
	register(t, module.AuditSinkV1, module.Info[audit.Sink]{ID: "audit.test", CoreAPI: module.CoreAPIv1_0,
		New: func(module.Context) (audit.Sink, error) { return testSink{}, nil }})
	register(t, module.KeyDriverV1, module.Info[keys.Driver]{ID: "keys.test_nil", CoreAPI: module.CoreAPIv1_0,
		New: func(module.Context) (keys.Driver, error) { return nil, nil }})
	register(t, module.KeyDriverV1, module.Info[keys.Driver]{ID: "keys.test_fails", CoreAPI: module.CoreAPIv1_0,
		New: func(module.Context) (keys.Driver, error) { return nil, errors.New("no HSM") }})

	if _, err := module.New(module.KeyDriverV1, "keys.nothere", module.Context{}); !errors.Is(err, module.ErrUnknownModule) {
		t.Fatalf("unknown module: %v", err)
	}
	if _, err := module.New(module.KeyDriverV1, "audit.test", module.Context{}); !errors.Is(err, module.ErrWrongInterface) {
		t.Fatalf("wrong interface: %v", err)
	}
	if _, err := module.New(module.KeyDriverV1, "keys.test_nil", module.Context{}); err == nil {
		t.Fatal("a nil instance is not an error")
	}
	if _, err := module.New(module.KeyDriverV1, "keys.test_fails", module.Context{}); err == nil || !strings.Contains(err.Error(), "no HSM") {
		t.Fatalf("New error: %v", err)
	}
}

func expectPanic(t *testing.T, want string, f func()) {
	t.Helper()
	defer func() {
		t.Helper()
		r := recover()
		if r == nil {
			t.Fatalf("no panic, want %q", want)
		}
		if s, _ := r.(string); !strings.Contains(s, want) {
			t.Fatalf("panic %v, want %q", r, want)
		}
	}()
	f()
}

func TestRegisterRefusals(t *testing.T) {
	register(t, module.KeyDriverV1, module.Info[keys.Driver]{ID: "keys.test_dup", CoreAPI: module.CoreAPIv1_0, New: newDriver})
	for _, c := range []struct {
		name string
		want string
		f    func()
	}{
		{"duplicate ID", "already registered", func() {
			module.Register(module.KeyDriverV1, module.Info[keys.Driver]{ID: "keys.test_dup", CoreAPI: module.CoreAPIv1_0, New: newDriver})
		}},
		{"invalid ID", "not a valid module ID", func() {
			module.Register(module.KeyDriverV1, module.Info[keys.Driver]{ID: "Keys/Acme", CoreAPI: module.CoreAPIv1_0, New: newDriver})
		}},
		{"empty ID", "not a valid module ID", func() {
			module.Register(module.KeyDriverV1, module.Info[keys.Driver]{CoreAPI: module.CoreAPIv1_0, New: newDriver})
		}},
		{"no New", "no New function", func() {
			module.Register(module.KeyDriverV1, module.Info[keys.Driver]{ID: "keys.test_new", CoreAPI: module.CoreAPIv1_0})
		}},
		{"no core API version", "core API version", func() {
			module.Register(module.KeyDriverV1, module.Info[keys.Driver]{ID: "keys.test_api", New: newDriver})
		}},
		{"no interface", "interface is nil", func() {
			module.Register[keys.Driver](nil, module.Info[keys.Driver]{ID: "keys.test_nil", CoreAPI: module.CoreAPIv1_0, New: newDriver})
		}},
	} {
		t.Run(c.name, func(t *testing.T) { expectPanic(t, c.want, c.f) })
	}
	if _, ok := module.Get("keys.test_api"); ok {
		t.Fatal("a refused module is in the registry")
	}
}

// A module cannot give a core API version that is older than its interface.
func TestRegisterOlderThanInterface(t *testing.T) {
	iface, remove := module.DefineForTest[keys.Driver](module.InterfaceInfo{ID: "test.Newer/v1", Since: module.VersionForTest(1, 1)})
	defer remove()
	expectPanic(t, "needs core API 1.1 or newer", func() {
		module.Register(iface, module.Info[keys.Driver]{ID: "test.old", CoreAPI: module.CoreAPIv1_0, New: newDriver})
	})
}

func TestCheckAndSelected(t *testing.T) {
	register(t, module.KeyDriverV1, module.Info[keys.Driver]{ID: "keys.test_c", CoreAPI: module.CoreAPIv1_0, New: newDriver})
	register(t, module.AuditSinkV1, module.Info[audit.Sink]{ID: "audit.test_c", CoreAPI: module.CoreAPIv1_0,
		New: func(module.Context) (audit.Sink, error) { return testSink{}, nil }})

	if err := module.Check(module.SlotKeyDriver, "keys.test_c"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		slot, id string
		want     error
	}{
		{"nothere.slot", "keys.test_c", module.ErrUnknownSlot},
		{"", "keys.test_c", module.ErrUnknownSlot},
		{module.SlotEmailSender, "keys.test_c", module.ErrWrongInterface},
		{module.SlotSMSProvider, "audit.test_c", module.ErrWrongInterface},
		{module.SlotSMSProvider, "sms.nothere", module.ErrUnknownModule},
		{module.SlotKeyDriver, "keys.nothere", module.ErrUnknownModule},
		{module.SlotKeyDriver, "", module.ErrUnknownModule},
		{module.SlotKeyDriver, "audit.test_c", module.ErrWrongInterface},
	} {
		if err := module.Check(c.slot, c.id); !errors.Is(err, c.want) {
			t.Errorf("Check(%q, %q) = %v, want %v", c.slot, c.id, err, c.want)
		}
	}

	if got := module.Selected(nil, module.SlotKeyDriver); got != "keys.local" {
		t.Fatalf("Selected without a value: %q", got)
	}
	if got := module.Selected(map[string]string{module.SlotKeyDriver: "keys.test_c"}, module.SlotKeyDriver); got != "keys.test_c" {
		t.Fatalf("Selected: %q", got)
	}
	if got := module.Slots(); !slices.Equal(got, []string{"directory", "email.sender", "keys.driver", "sms.provider"}) {
		t.Fatalf("Slots: %v", got)
	}
	// The slot sms.provider has no built-in module.
	if got := module.Selected(nil, module.SlotSMSProvider); got != "" {
		t.Fatalf("Selected of sms.provider without a value: %q", got)
	}
	if got := module.Selected(nil, module.SlotEmailSender); got != "email.smtp" {
		t.Fatalf("Selected of email.sender without a value: %q", got)
	}
}

// During the change to a new interface version, the slot accepts modules of the two
// versions, and the built-in module of the new version applies.
func TestSlotWithTwoVersions(t *testing.T) {
	v2, remove := module.DefineForTest[keys.Driver](module.InterfaceInfo{
		ID: "keys.Driver/v2", Slot: module.SlotKeyDriver, Builtin: "keys.local2", Since: module.CoreAPIv1_0,
	})
	defer remove()
	register(t, v2, module.Info[keys.Driver]{ID: "keys.test_v2", CoreAPI: module.CoreAPIv1_0, New: newDriver})
	register(t, module.KeyDriverV1, module.Info[keys.Driver]{ID: "keys.test_v1", CoreAPI: module.CoreAPIv1_0, New: newDriver})
	for _, id := range []string{"keys.test_v1", "keys.test_v2"} {
		if err := module.Check(module.SlotKeyDriver, id); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
	}
	if got := module.SlotInterfaces(module.SlotKeyDriver); !slices.Equal(got, []string{"keys.Driver/v1", "keys.Driver/v2"}) {
		t.Fatalf("SlotInterfaces: %v", got)
	}
	// The built-in module of the newest version applies.
	if got := module.Builtin(module.SlotKeyDriver); got != "keys.local2" {
		t.Fatalf("Builtin: %q", got)
	}
	// The version is a number: v10 is newer than v2. A deprecated version does not
	// apply.
	_, remove10 := module.DefineForTest[keys.Driver](module.InterfaceInfo{
		ID: "keys.Driver/v10", Slot: module.SlotKeyDriver, Builtin: "keys.local10", Since: module.CoreAPIv1_0,
	})
	defer remove10()
	_, remove11 := module.DefineForTest[keys.Driver](module.InterfaceInfo{
		ID: "keys.Driver/v11", Slot: module.SlotKeyDriver, Builtin: "keys.local11", Since: module.CoreAPIv1_0,
		Deprecated: "test",
	})
	defer remove11()
	if got := module.Builtin(module.SlotKeyDriver); got != "keys.local10" {
		t.Fatalf("Builtin: %q", got)
	}
}

func TestWarnings(t *testing.T) {
	old, remove := module.DefineForTest[keys.Driver](module.InterfaceInfo{
		ID: "test.Old/v1", Since: module.CoreAPIv1_0, Deprecated: "use test.Old/v2; release 1.3 removes it",
	})
	defer remove()
	if w := module.Warnings(); len(w) != 0 {
		t.Fatalf("warnings without a module: %v", w)
	}
	register(t, old, module.Info[keys.Driver]{ID: "test.old", CoreAPI: module.CoreAPIv1_0, New: newDriver})
	register(t, module.KeyDriverV1, module.Info[keys.Driver]{ID: "keys.test_w", CoreAPI: module.CoreAPIv1_0, New: newDriver})
	w := module.Warnings()
	want := "the module test.old implements test.Old/v1, which is deprecated: use test.Old/v2; release 1.3 removes it"
	if len(w) != 1 || w[0] != want {
		t.Fatalf("Warnings: %q", w)
	}
}

func TestCatalog(t *testing.T) {
	var ids []string
	for _, i := range module.Interfaces() {
		ids = append(ids, i.ID)
		if i.Since.IsZero() || module.CoreAPI().Less(i.Since) {
			t.Errorf("%s: Since %s", i.ID, i.Since)
		}
		if got, ok := module.LookupInterface(i.ID); !ok || got != i {
			t.Errorf("LookupInterface(%s): %+v", i.ID, got)
		}
	}
	want := []string{"audit.Sink/v1", "directory.Directory/v1", "email.Sender/v1", "intelligence.Source/v1", "keys.Driver/v1",
		"replication.Replicator/v1", "sms.Sender/v1", "social.Provider/v1"}
	if !slices.Equal(ids, want) {
		t.Fatalf("Interfaces: %v", ids)
	}
	if got := module.CoreAPI().String(); got != "1.4" {
		t.Fatalf("CoreAPI: %s", got)
	}
	for _, c := range []struct {
		got  module.InterfaceInfo
		want module.InterfaceInfo
	}{
		{module.KeyDriverV1.Info(), module.InterfaceInfo{ID: "keys.Driver/v1", Slot: "keys.driver", Builtin: "keys.local", Since: module.CoreAPIv1_0}},
		{module.EmailSenderV1.Info(), module.InterfaceInfo{ID: "email.Sender/v1", Slot: "email.sender", Builtin: "email.smtp", Since: module.CoreAPIv1_1}},
		{module.SMSSenderV1.Info(), module.InterfaceInfo{ID: "sms.Sender/v1", Slot: "sms.provider", Since: module.CoreAPIv1_1}},
		{module.SocialProviderV1.Info(), module.InterfaceInfo{ID: "social.Provider/v1", Since: module.CoreAPIv1_1}},
		{module.DirectoryV1.Info(), module.InterfaceInfo{ID: "directory.Directory/v1", Slot: "directory", Since: module.CoreAPIv1_4}},
	} {
		if c.got != c.want {
			t.Errorf("catalog entry %+v, want %+v", c.got, c.want)
		}
	}
}

// A connector interface of core API 1.1 refuses a module that gives core API 1.0.
func TestConnectorNeedsCoreAPI11(t *testing.T) {
	expectPanic(t, "needs core API 1.1 or newer", func() {
		module.Register(module.EmailSenderV1, module.Info[email.Sender]{ID: "email.test_old", CoreAPI: module.CoreAPIv1_0,
			New: func(module.Context) (email.Sender, error) { return nil, nil }})
	})
}

// The registry keeps the configuration schema of a module. Core API 1.1 is
// necessary for a schema, and the schema must be a JSON object.
func TestConfigSchema(t *testing.T) {
	schema := []byte(`{"type": "object", "properties": {"region": {"enum": ["eu", "us"]}}}`)
	register(t, module.KeyDriverV1, module.Info[keys.Driver]{ID: "keys.test_schema", CoreAPI: module.CoreAPIv1_1, New: newDriver,
		ConfigSchema: schema})
	e, ok := module.Get("keys.test_schema")
	if !ok || string(e.ConfigSchema) != string(schema) {
		t.Fatalf("Get: %+v", e)
	}
	// The registry keeps a copy: a change of the bytes of the caller does not change it.
	schema[0], e.ConfigSchema[0] = ' ', ' '
	if e, _ := module.Get("keys.test_schema"); e.ConfigSchema[0] != '{' {
		t.Fatalf("the registry did not keep a copy: %s", e.ConfigSchema)
	}
	register(t, module.KeyDriverV1, module.Info[keys.Driver]{ID: "keys.test_no_schema", CoreAPI: module.CoreAPIv1_1, New: newDriver})
	if e, ok := module.Get("keys.test_no_schema"); !ok || e.ConfigSchema != nil {
		t.Fatalf("a module without a schema: %+v", e)
	}
	for _, c := range []struct {
		name, want string
		info       module.Info[keys.Driver]
	}{
		{"core API 1.0", "needs core API 1.1 or newer", module.Info[keys.Driver]{ID: "keys.test_schema_old", CoreAPI: module.CoreAPIv1_0,
			New: newDriver, ConfigSchema: []byte(`{}`)}},
		{"not JSON", "not a JSON object", module.Info[keys.Driver]{ID: "keys.test_schema_json", CoreAPI: module.CoreAPIv1_1,
			New: newDriver, ConfigSchema: []byte(`{"type":`)}},
		{"not an object", "not a JSON object", module.Info[keys.Driver]{ID: "keys.test_schema_array", CoreAPI: module.CoreAPIv1_1,
			New: newDriver, ConfigSchema: []byte(`[]`)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			expectPanic(t, c.want, func() { module.Register(module.KeyDriverV1, c.info) })
		})
	}
}
