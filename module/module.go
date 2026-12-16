// Package module is the registry of the modules of OathID at compile time, as in
// Caddy (record 0011).
//
// A module is Go code in the process that implements one interface of the catalog,
// for example keys.Driver/v1. OathID never loads code at runtime. To add a module,
// make a custom binary that imports the package of the module. The package registers
// the module from an init function:
//
//	func init() {
//		module.Register(module.KeyDriverV1, module.Info[keys.Driver]{
//			ID:      "keys.acme",
//			CoreAPI: module.CoreAPIv1_0,
//			New:     newDriver,
//		})
//	}
//
// The member settings.modules of a tenant selects a module for a slot by its module
// ID, for example {"keys.driver": "keys.acme"}. The member settings.module_config
// gives the configuration of the module of a slot for the tenant. The reference page
// of the interface catalog (docs/reference/interface-catalog.md) lists the
// interfaces, their slots and their built-in modules.
package module

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"sort"
	"sync"
)

// APIVersion is a version of the core API: this package, the Context and the
// interfaces of the catalog. A module cannot make an APIVersion: it uses one of the
// CoreAPI variables, for example CoreAPIv1_0.
//
// A core has a variable for each core API version that it supports. If a newer
// version is necessary for a module, an older core does not have its variable. Then
// the Go compiler stops the build of the binary with this message:
//
//	undefined: module.CoreAPIv1_5
//
// In a new major version of the core API, the core removes the variables of the
// previous major version. Then the build of a module for the previous major version
// stops in the same way.
type APIVersion struct {
	major, minor int
}

// The core API versions of this core.
var (
	// CoreAPIv1_0 is the core API version 1.0: the registry and the interfaces
	// keys.Driver/v1, intelligence.Source/v1, audit.Sink/v1 and
	// replication.Replicator/v1.
	CoreAPIv1_0 = APIVersion{major: 1, minor: 0}
	// CoreAPIv1_1 is the core API version 1.1: the configuration schema of a module
	// (Info.ConfigSchema) and the connector interfaces email.Sender/v1,
	// sms.Sender/v1 and social.Provider/v1.
	CoreAPIv1_1 = APIVersion{major: 1, minor: 1}
	// CoreAPIv1_2 is the core API version 1.2: the permissions of a module. These
	// are the members Name, Hosts and PII of Info, the member "x-oathid-secret" of
	// a configuration schema, and the methods Secret, HTTPClient and PII of
	// Context.
	CoreAPIv1_2 = APIVersion{major: 1, minor: 2}
	// CoreAPIv1_3 is the core API version 1.3: the hosts of the configuration of a
	// tenant. These are the member "x-oathid-host" of a configuration schema, and
	// the methods TenantHTTPClient and Dial of Context.
	CoreAPIv1_3 = APIVersion{major: 1, minor: 3}
	// CoreAPIv1_4 is the core API version 1.4: the interface
	// directory.Directory/v1.
	CoreAPIv1_4 = APIVersion{major: 1, minor: 4}
)

// CoreAPI returns the newest core API version of this core.
func CoreAPI() APIVersion { return CoreAPIv1_4 }

// Major returns the major version.
func (v APIVersion) Major() int { return v.major }

// Minor returns the minor version.
func (v APIVersion) Minor() int { return v.minor }

// String returns the version as "1.0".
func (v APIVersion) String() string { return fmt.Sprintf("%d.%d", v.major, v.minor) }

// IsZero tells if v is the zero value, which is not a version.
func (v APIVersion) IsZero() bool { return v == APIVersion{} }

// Less tells if v is older than w.
func (v APIVersion) Less(w APIVersion) bool {
	if v.major != w.major {
		return v.major < w.major
	}
	return v.minor < w.minor
}

// Context is the environment of a module when the core makes an instance of it.
//
// A module keeps the Context for its calls. It reads a tenant secret with Secret,
// calls an outbound host with the client of HTTPClient, and reads a PII field with
// PII. The core enforces the declarations of Info for each call. It writes each
// read of a secret or a PII field to the audit log of the tenant.
type Context struct {
	context.Context
	// Logger writes the logs of the module. The logs must not contain personal data
	// or secrets.
	Logger *slog.Logger
	// Core makes the access of the module to the data of the core. The core sets it
	// before it calls New. New gives the module an access for the module ID, and
	// removes Core from the Context of the module. Thus a module cannot get the
	// access of a different module. A module does not use Core.
	Core Core

	access Access
}

// Info is the registration of a module. T is the Go interface of the interface of
// the catalog that the module implements, for example keys.Driver.
type Info[T any] struct {
	// ID is the module ID: words of lowercase letters, digits and "_", with a "."
	// between two words, for example "keys.acme". The ID is unique in a binary.
	ID string
	// CoreAPI is the core API version that is necessary for the module. Use one of
	// the CoreAPI variables. It must not be older than the version that added the
	// interface.
	CoreAPI APIVersion
	// New makes an instance of the module. The core calls it one time for each
	// process, when it first needs the module.
	New func(Context) (T, error)
	// ConfigSchema is the JSON Schema (draft 2020-12) of the configuration of the
	// module for a tenant: the member of settings.module_config for the slot of
	// the module. The configuration is a JSON object. The Admin API refuses a
	// configuration that does not agree with the schema. If ConfigSchema is empty,
	// the module has no configuration: the Admin API accepts only an empty object.
	// The configuration must not contain secret values. Core API 1.1 or newer is
	// necessary for a module with a ConfigSchema.
	//
	// A member of the "properties" of the root schema with "x-oathid-secret": true
	// names a tenant secret. Its type must be "string", and the value in the
	// configuration is the name of a secret, never a secret value. The module reads
	// the secret with Context.Secret. Core API 1.2 or newer is necessary for such
	// a member.
	//
	// A member of the "properties" of the root schema with "x-oathid-host": true
	// gives an endpoint of the module for the tenant. An example is the URL of an
	// SMS gateway. Its type must be "string". The value is an absolute URL with a
	// host (for example "https://sms.example.com/send"), or a host with an optional
	// port (for example "smsc.example.com:2775"). Context.TenantHTTPClient and
	// Context.Dial let the module connect to the host of the value for the tenant.
	// Core API 1.3 or newer is necessary for such a member.
	ConfigSchema json.RawMessage
	// Name is the display name of the module, for example "Twilio". The Admin API
	// gives it. If Name is empty, the Admin API gives the module ID. Its maximum
	// length is 100 characters. Core API 1.2 or newer is necessary for a Name.
	Name string
	// Hosts are the outbound hosts that the module can call with the client of
	// Context.HTTPClient. A host is one of these values:
	//   - A DNS name in lowercase, for example "api.twilio.com".
	//   - "*." and a DNS name, for all its subdomains, for example "*.twilio.com".
	//   - An IP address.
	//
	// A host has no port: each port of the host is permitted. The client refuses
	// each request to a different host. Core API 1.2 or newer is necessary for
	// Hosts.
	Hosts []string
	// PII are the fields of personal data that the module can read with
	// Context.PII:
	//   - "traits.<name>" for a top-level member of the traits of an identity, for
	//     example "traits.name".
	//   - "identifiers.email" or "identifiers.phone" for the identifiers of a type.
	//
	// Context.PII refuses a different field. Core API 1.2 or newer is necessary for
	// PII.
	PII []string
}

// Entry gives the data of a registered module.
type Entry struct {
	// ID is the module ID, for example "keys.local".
	ID string
	// Interface is the ID of the interface that the module implements, for example
	// "keys.Driver/v1".
	Interface string
	// CoreAPI is the core API version that is necessary for the module.
	CoreAPI APIVersion
	// ConfigSchema is the JSON Schema of the configuration of the module, or nil
	// if the module has no configuration.
	ConfigSchema json.RawMessage
	// Name is the display name of the module, or an empty string.
	Name string
	// Secrets are the members of the configuration schema with "x-oathid-secret":
	// true, in sequence. The value of such a member in the configuration of a
	// tenant is the name of a tenant secret that the module can read.
	Secrets []string
	// HostMembers are the members of the configuration schema with
	// "x-oathid-host": true, in sequence. The host of the value of such a member in
	// the configuration of a tenant is an outbound host of the module for that
	// tenant.
	HostMembers []string
	// Hosts are the outbound hosts that the module can call.
	Hosts []string
	// PII are the fields of personal data that the module can read.
	PII []string
}

type registered struct {
	Entry
	newAny func(Context) (any, error)
}

var (
	mu      sync.RWMutex
	modules = map[string]*registered{}
)

var idRe = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$`)

// maxIDLength is the maximum length of a module ID.
const maxIDLength = 100

// ValidID tells if id has the form of a module ID.
func ValidID(id string) bool { return len(id) <= maxIDLength && idRe.MatchString(id) }

// Register adds a module to the registry. Call it from an init function. It panics
// if the registration is not correct, or if a module with the same ID is in the
// registry. Thus a binary with an incorrect module does not start.
func Register[T any](iface *Interface[T], m Info[T]) {
	if iface == nil {
		panic("module: Register: the interface is nil")
	}
	if !ValidID(m.ID) {
		panic(fmt.Sprintf("module: Register: %q is not a valid module ID", m.ID))
	}
	if m.New == nil {
		panic(fmt.Sprintf("module: Register: the module %s has no New function", m.ID))
	}
	if m.CoreAPI.IsZero() {
		panic(fmt.Sprintf("module: Register: the module %s does not give its core API version", m.ID))
	}
	if m.CoreAPI.Less(iface.info.Since) {
		panic(fmt.Sprintf("module: Register: the module %s implements %s, which needs core API %s or newer: the module gives %s",
			m.ID, iface.info.ID, iface.info.Since, m.CoreAPI))
	}
	var schema json.RawMessage
	var secrets, hostMembers []string
	if len(m.ConfigSchema) > 0 {
		if m.CoreAPI.Less(CoreAPIv1_1) {
			panic(fmt.Sprintf("module: Register: the module %s has a configuration schema, which needs core API 1.1 or newer: the module gives %s",
				m.ID, m.CoreAPI))
		}
		if !isObject(m.ConfigSchema) {
			panic(fmt.Sprintf("module: Register: the configuration schema of the module %s is not a JSON object", m.ID))
		}
		schema = bytes.Clone(m.ConfigSchema)
		var err error
		if secrets, hostMembers, err = markedMembers(schema); err != nil {
			panic(fmt.Sprintf("module: Register: the configuration schema of the module %s: %v", m.ID, err))
		}
	}
	if err := checkPermissions(m.Name, m.Hosts, m.PII); err != nil {
		panic(fmt.Sprintf("module: Register: the module %s: %v", m.ID, err))
	}
	if (m.Name != "" || len(m.Hosts) > 0 || len(m.PII) > 0 || len(secrets) > 0) && m.CoreAPI.Less(CoreAPIv1_2) {
		panic(fmt.Sprintf("module: Register: the module %s declares a name, hosts, PII fields or secrets, which need core API 1.2 or newer: the module gives %s",
			m.ID, m.CoreAPI))
	}
	if len(hostMembers) > 0 && m.CoreAPI.Less(CoreAPIv1_3) {
		panic(fmt.Sprintf("module: Register: the module %s has members with %s, which need core API 1.3 or newer: the module gives %s",
			m.ID, hostKeyword, m.CoreAPI))
	}
	newT := m.New
	r := &registered{
		Entry: Entry{ID: m.ID, Interface: iface.info.ID, CoreAPI: m.CoreAPI, ConfigSchema: schema,
			Name: m.Name, Secrets: secrets, HostMembers: hostMembers, Hosts: slices.Clone(m.Hosts), PII: slices.Clone(m.PII)},
		newAny: func(c Context) (any, error) { return newT(c) },
	}
	mu.Lock()
	defer mu.Unlock()
	if _, dup := modules[m.ID]; dup {
		panic(fmt.Sprintf("module: Register: the module %s is already registered", m.ID))
	}
	modules[m.ID] = r
}

// isObject tells if b is a valid JSON object.
func isObject(b []byte) bool {
	t := bytes.TrimSpace(b)
	return len(t) > 0 && t[0] == '{' && json.Valid(t)
}

// Get returns the registered module with the ID.
func Get(id string) (Entry, bool) {
	mu.RLock()
	defer mu.RUnlock()
	r, ok := modules[id]
	if !ok {
		return Entry{}, false
	}
	return r.entry(), true
}

// entry returns a copy of the entry. The caller cannot change the schema or the
// declarations of the registry.
func (r *registered) entry() Entry {
	e := r.Entry
	e.ConfigSchema = bytes.Clone(e.ConfigSchema)
	e.Secrets = slices.Clone(e.Secrets)
	e.HostMembers = slices.Clone(e.HostMembers)
	e.Hosts = slices.Clone(e.Hosts)
	e.PII = slices.Clone(e.PII)
	return e
}

// List returns the registered modules in the sequence of their IDs.
func List() []Entry {
	mu.RLock()
	out := make([]Entry, 0, len(modules))
	for _, r := range modules {
		out = append(out, r.entry())
	}
	mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// The errors of New and Check.
var (
	// ErrUnknownModule tells that the binary has no module with the ID.
	ErrUnknownModule = errors.New("module: the binary has no module with this ID")
	// ErrWrongInterface tells that the module does not implement the interface.
	ErrWrongInterface = errors.New("module: the module does not implement the interface")
	// ErrUnknownSlot tells that the catalog has no slot with the name.
	ErrUnknownSlot = errors.New("module: the catalog has no slot with this name")
)

// New makes an instance of the module with the ID. The module must implement the
// interface.
func New[T any](iface *Interface[T], id string, c Context) (T, error) {
	var zero T
	mu.RLock()
	r, ok := modules[id]
	mu.RUnlock()
	if !ok {
		return zero, fmt.Errorf("%w: %s", ErrUnknownModule, id)
	}
	if r.Interface != iface.info.ID {
		return zero, fmt.Errorf("%w: the module %s implements %s, not %s", ErrWrongInterface, id, r.Interface, iface.info.ID)
	}
	if c.Context == nil {
		c.Context = context.Background()
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	c.Logger = c.Logger.With("module", id)
	// The module gets an access for its own ID only.
	if c.Core != nil {
		c.access = c.Core.Access(r.entry())
	}
	c.Core = nil
	v, err := r.newAny(c)
	if err != nil {
		return zero, fmt.Errorf("module: make the module %s: %w", id, err)
	}
	// Register makes sure that the New function of the module returns a T. A nil
	// value is not an instance.
	t, ok := v.(T)
	if !ok {
		return zero, fmt.Errorf("module: the module %s gave no instance", id)
	}
	return t, nil
}

// Warnings returns a warning for each registered module that implements a
// deprecated interface. The build of a custom binary and the start of the server
// show them.
func Warnings() []string {
	var out []string
	for _, e := range List() {
		info, ok := LookupInterface(e.Interface)
		if ok && info.Deprecated != "" {
			out = append(out, fmt.Sprintf("the module %s implements %s, which is deprecated: %s", e.ID, e.Interface, info.Deprecated))
		}
	}
	return out
}
