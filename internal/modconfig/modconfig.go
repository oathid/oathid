// Package modconfig does the check of the configuration of a module for a tenant:
// the member of settings.module_config for the slot of the module. The configuration
// schema of the module (module.Info.ConfigSchema) is a JSON Schema, draft 2020-12.
//
// A member of the schema with "x-oathid-secret": true names a tenant secret. The
// package finds the secrets that the configurations of a tenant name. A member with
// "x-oathid-host": true gives an endpoint of the module. The package finds the hosts
// of these endpoints (record 0032, item 72).
package modconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"golang.org/x/text/language"
	"golang.org/x/text/message"

	"github.com/oathid/oathid/module"
)

// emptySchema is the schema of a module without a configuration schema: only an
// empty object agrees with it.
const emptySchema = `{"type": "object", "maxProperties": 0}`

var (
	mu       sync.Mutex
	compiled = map[string]*jsonschema.Schema{}
)

// compile returns the compiled configuration schema of the module e. The package
// keeps the result for the module ID and the schema.
func compile(e module.Entry) (*jsonschema.Schema, error) {
	key := e.ID + "\x00" + string(e.ConfigSchema)
	mu.Lock()
	defer mu.Unlock()
	if s, ok := compiled[key]; ok {
		return s, nil
	}
	raw := []byte(e.ConfigSchema)
	if len(raw) == 0 {
		raw = []byte(emptySchema)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("the configuration schema of the module %s is not valid JSON: %w", e.ID, err)
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	url := "oathid:///modules/" + e.ID + ".json"
	if err := c.AddResource(url, doc); err != nil {
		return nil, fmt.Errorf("the configuration schema of the module %s: %w", e.ID, err)
	}
	s, err := c.Compile(url)
	if err != nil {
		return nil, fmt.Errorf("the configuration schema of the module %s is not valid: %w", e.ID, err)
	}
	compiled[key] = s
	return s, nil
}

// CheckSchemas compiles the configuration schema of each module of the binary. The
// server calls it when it starts. Thus a binary with an incorrect schema does not
// start.
func CheckSchemas() error {
	var errs []error
	for _, e := range module.List() {
		if _, err := compile(e); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// FieldError is one part of a configuration that does not agree with the schema.
type FieldError struct {
	// Pointer is the JSON Pointer (RFC 6901) of the part in the configuration. It
	// is empty for the full configuration.
	Pointer string
	// Detail tells the cause.
	Detail string
}

var printer = message.NewPrinter(language.English)

// Validate does a check of the configuration cfg of the module with the ID. The
// configuration must be a JSON object that agrees with the configuration schema of
// the module. An empty cfg is an empty object. Validate returns
// module.ErrUnknownModule if the binary has no module with the ID.
func Validate(id string, cfg json.RawMessage) ([]FieldError, error) {
	e, ok := module.Get(id)
	if !ok {
		return nil, fmt.Errorf("%w: %s", module.ErrUnknownModule, id)
	}
	s, err := compile(e)
	if err != nil {
		return nil, err
	}
	raw := bytes.TrimSpace(cfg)
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	if raw[0] != '{' {
		return []FieldError{{Detail: "the configuration must be a JSON object"}}, nil
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return []FieldError{{Detail: "the configuration is not valid JSON"}}, nil
	}
	names := secretNames(e, raw)
	hosts := hostValues(e, raw)
	err = s.Validate(v)
	if err == nil {
		return append(names, hosts...), nil
	}
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return nil, err
	}
	var out []FieldError
	collect(ve, &out)
	if len(out) == 0 {
		out = append(out, FieldError{Detail: "the configuration does not agree with the schema of the module"})
	}
	// A member with an error of the schema gets no second error for its host.
	hosts = slices.DeleteFunc(hosts, func(h FieldError) bool {
		return slices.ContainsFunc(out, func(o FieldError) bool { return o.Pointer == h.Pointer })
	})
	return append(append(names, hosts...), out...), nil
}

// secretNames returns the field errors of the members of the configuration that
// name a tenant secret: each value must be a valid secret name. A value that is not
// a string gets an error from the schema.
func secretNames(e module.Entry, raw []byte) []FieldError {
	var cfg map[string]any
	if json.Unmarshal(raw, &cfg) != nil {
		return nil
	}
	var out []FieldError
	for _, m := range e.Secrets {
		if v, ok := cfg[m].(string); ok && !ValidSecretName(v) {
			out = append(out, FieldError{Pointer: "/" + pointerToken(m),
				Detail: "the value must be the name of a tenant secret: " + secretNamePattern})
		}
	}
	return out
}

// hostValues returns the field errors of the members of the configuration that give
// an endpoint: each value must have a valid host (Host). A value that is not a
// string gets an error from the schema.
func hostValues(e module.Entry, raw []byte) []FieldError {
	var cfg map[string]any
	if json.Unmarshal(raw, &cfg) != nil {
		return nil
	}
	var out []FieldError
	for _, m := range e.HostMembers {
		if v, ok := cfg[m].(string); ok {
			if _, _, err := Host(v); err != nil {
				out = append(out, FieldError{Pointer: "/" + pointerToken(m), Detail: err.Error()})
			}
		}
	}
	return out
}

// maxHostValue is the maximum length of the value of a member with
// "x-oathid-host": true.
const maxHostValue = 2048

// Host returns the host and the scheme of the value of a member with
// "x-oathid-host": true. The value is one of these forms:
//   - An absolute URL with a host and without user information, for example
//     "https://sms.example.com/send". The scheme is the scheme of the URL in
//     lowercase.
//   - A host with an optional port, for example "smsc.example.com:2775" or
//     "[2001:db8::1]:2775". The scheme is empty.
//
// The host is a DNS name in lowercase without a dot at the end, or an IP address in
// its canonical form. Thus it has the form of a host of module.Info.Hosts, and
// module.MatchHost can compare it. A wildcard is not a host.
func Host(value string) (host, scheme string, err error) {
	if value == "" || len(value) > maxHostValue {
		return "", "", errors.New("the value must be a URL with a host, or a host with an optional port")
	}
	h, bracketed := value, strings.HasPrefix(value, "[")
	if strings.Contains(value, "://") {
		u, err := url.Parse(value)
		if err != nil || u.Scheme == "" || u.Host == "" || u.Opaque != "" {
			return "", "", errors.New("the value must be an absolute URL with a host")
		}
		if u.User != nil {
			// User information in a URL is a secret: use a tenant secret.
			return "", "", errors.New("the URL must not contain user information: keep a password in a tenant secret")
		}
		h, scheme, bracketed = u.Hostname(), strings.ToLower(u.Scheme), strings.HasPrefix(u.Host, "[")
		if p := u.Port(); p != "" && !validPort(p) {
			return "", "", errors.New("the port of the URL is not valid")
		}
	} else if hh, p, err := net.SplitHostPort(value); err == nil {
		if !validPort(p) {
			return "", "", errors.New("the port is not valid: give a number from 1 to 65535")
		}
		h = hh
	} else if bracketed && strings.HasSuffix(value, "]") {
		h = value[1 : len(value)-1]
	}
	// Only an IPv6 address is in brackets.
	if bracketed {
		if ip := net.ParseIP(h); ip == nil || ip.To4() != nil {
			return "", "", errors.New("only an IPv6 address can be in brackets")
		}
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if ip := net.ParseIP(h); ip != nil {
		return ip.String(), scheme, nil
	}
	if strings.HasPrefix(h, "*") || !module.ValidHost(h) {
		return "", "", errors.New("the host must be a DNS name or an IP address")
	}
	return h, scheme, nil
}

// validPort tells if p is a port number from 1 to 65535.
func validPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == p
}

// HostRef is an endpoint in the module configuration of a tenant.
type HostRef struct {
	// Slot is the slot of the configuration.
	Slot string
	// Module is the module ID of the slot.
	Module string
	// Member is the member of the configuration with "x-oathid-host": true.
	Member string
	// Host is the host of the value (Host).
	Host string
	// Scheme is the scheme of a URL value in lowercase, or empty for a host value.
	Scheme string
}

// HostRefs returns the endpoints in the module configuration of a tenant, in the
// sequence of the slots and the members. The arguments are the members modules and
// module_config of the tenant settings. A value without a valid host gives no
// reference. A slot whose module the binary does not have gives no reference.
func HostRefs(modules map[string]string, configs map[string]json.RawMessage) []HostRef {
	var out []HostRef
	for _, slot := range slices.Sorted(maps.Keys(configs)) {
		id := module.Selected(modules, slot)
		e, ok := module.Get(id)
		if !ok || len(e.HostMembers) == 0 {
			continue
		}
		var cfg map[string]any
		if json.Unmarshal(configs[slot], &cfg) != nil {
			continue
		}
		for _, m := range e.HostMembers {
			v, ok := cfg[m].(string)
			if !ok {
				continue
			}
			if h, scheme, err := Host(v); err == nil {
				out = append(out, HostRef{Slot: slot, Module: id, Member: m, Host: h, Scheme: scheme})
			}
		}
	}
	return out
}

func pointerToken(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

// secretNamePattern is the pattern of the name of a tenant secret.
const secretNamePattern = `^[a-z][a-z0-9_.-]{0,62}$`

var secretNameRe = regexp.MustCompile(secretNamePattern)

// ValidSecretName tells if name is a valid name of a tenant secret.
func ValidSecretName(name string) bool { return secretNameRe.MatchString(name) }

// SecretRef is a reference of a module configuration to a tenant secret.
type SecretRef struct {
	// Slot is the slot of the configuration.
	Slot string
	// Module is the module ID of the slot.
	Module string
	// Member is the member of the configuration that names the secret.
	Member string
	// Name is the name of the secret.
	Name string
}

// SecretRefs returns the references to tenant secrets in the module configuration
// of a tenant, in the sequence of the slots and the members. The arguments are the
// members modules and module_config of the tenant settings. A slot whose module the
// binary does not have gives no reference.
func SecretRefs(modules map[string]string, configs map[string]json.RawMessage) []SecretRef {
	var out []SecretRef
	for _, slot := range slices.Sorted(maps.Keys(configs)) {
		id := module.Selected(modules, slot)
		e, ok := module.Get(id)
		if !ok || len(e.Secrets) == 0 {
			continue
		}
		var cfg map[string]any
		if json.Unmarshal(configs[slot], &cfg) != nil {
			continue
		}
		for _, m := range e.Secrets {
			if name, ok := cfg[m].(string); ok {
				out = append(out, SecretRef{Slot: slot, Module: id, Member: m, Name: name})
			}
		}
	}
	return out
}

// collect adds a field error for each leaf of the validation error.
func collect(ve *jsonschema.ValidationError, out *[]FieldError) {
	if len(ve.Causes) == 0 {
		var p strings.Builder
		for _, t := range ve.InstanceLocation {
			p.WriteString("/" + pointerToken(t))
		}
		*out = append(*out, FieldError{Pointer: p.String(), Detail: ve.ErrorKind.LocalizedString(printer)})
		return
	}
	for _, c := range ve.Causes {
		collect(c, out)
	}
}
