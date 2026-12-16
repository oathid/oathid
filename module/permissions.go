package module

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Core makes the access of a module to the data of the core. Only the core
// implements it.
type Core interface {
	// Access returns the access of the module of the entry. The access enforces
	// the declarations of the entry.
	Access(e Entry) Access
}

// Access is the access of one module to the data of the core. The core makes it
// for the module ID. A module uses it through the methods of Context.
type Access interface {
	// Secret returns the value of the tenant secret with the name.
	Secret(ctx context.Context, tenantID, name string) (string, error)
	// HTTPClient returns the HTTP client for the outbound calls of the module.
	HTTPClient() *http.Client
	// PII returns the value of a PII field of an identity.
	PII(ctx context.Context, tenantID, identityID, field string) (json.RawMessage, error)
	// TenantHTTPClient returns the HTTP client for the outbound calls of the module
	// for the tenant.
	TenantHTTPClient(ctx context.Context, tenantID string) (*http.Client, error)
	// Dial connects to the address on the network for the tenant.
	Dial(ctx context.Context, tenantID, network, address string) (net.Conn, error)
}

// The errors of the methods of Context.
var (
	// ErrNoCore tells that the core gave the module no access, for example in a
	// test that calls New without a Core.
	ErrNoCore = errors.New("module: the core gave the module no access")
	// ErrNotPermitted tells that the core refused an access of the module. Causes:
	//   - The configuration of the module for the tenant does not name the secret.
	//   - The module did not declare the host or the PII field, and the
	//     configuration of the module for the tenant does not give the host.
	//   - The tenant does not use the module.
	ErrNotPermitted = errors.New("module: the declarations of the module do not permit this access")
	// ErrNotFound tells that the tenant has no secret with the name, or no
	// identity with the ID.
	ErrNotFound = errors.New("module: the tenant has no secret or identity with this name or ID")
)

// Secret returns the value of the tenant secret with the name. The configuration
// of the module for the tenant must name the secret in a member with
// "x-oathid-secret": true. Else Secret returns ErrNotPermitted. The core writes
// each read to the audit log of the tenant. Do not write the value to a log or to
// an error.
func (c Context) Secret(ctx context.Context, tenantID, name string) (string, error) {
	if c.access == nil {
		return "", ErrNoCore
	}
	return c.access.Secret(ctx, tenantID, name)
}

// HTTPClient returns the HTTP client for the outbound calls of the module. The
// client refuses a request to a host that is not in Info.Hosts, with an error that
// wraps ErrNotPermitted. Its dialer applies the outbound rule of the server, as the
// dialer of TenantHTTPClient. Use only this client for outbound calls.
func (c Context) HTTPClient() *http.Client {
	if c.access == nil {
		return &http.Client{Transport: refuse{ErrNoCore}}
	}
	return c.access.HTTPClient()
}

// PII returns the value of a PII field of an identity of the tenant, as JSON. For
// "traits.<name>", the value is the member of the traits, or null if the identity
// does not have it. For "identifiers.<type>", the value is an array of the
// identifiers of the type. The field must be in Info.PII, and the tenant must use
// the module in a slot. Else PII returns ErrNotPermitted. The core writes each
// read to the audit log of the tenant, without the value. Do not write the value
// to a log or to an error.
func (c Context) PII(ctx context.Context, tenantID, identityID, field string) (json.RawMessage, error) {
	if c.access == nil {
		return nil, ErrNoCore
	}
	return c.access.PII(ctx, tenantID, identityID, field)
}

// TenantHTTPClient returns the HTTP client for the outbound calls of the module for
// the tenant. The client lets the module call these hosts:
//   - The hosts of Info.Hosts.
//   - The host of each member with "x-oathid-host": true of the configuration of
//     the module for the tenant. The core reads the configuration from the tenant
//     settings, not from the module.
//
// The client keeps the hosts of the time of the call: call TenantHTTPClient for
// each operation, and do not keep the client. The client refuses a request to a
// different host with an error that wraps ErrNotPermitted. It uses https only. Only the dev role of the server also accepts
// http. Its dialer applies the outbound rule of the server: it refuses loopback,
// link-local, private and other special addresses for each connection, except the
// networks of the operator configuration, and always the metadata addresses of the
// clouds.
// It does not follow redirects. Use only this client or the client of HTTPClient for
// outbound calls.
func (c Context) TenantHTTPClient(ctx context.Context, tenantID string) (*http.Client, error) {
	if c.access == nil {
		return nil, ErrNoCore
	}
	return c.access.TenantHTTPClient(ctx, tenantID)
}

// Dial connects to the address ("host:port") on the network "tcp", "tcp4" or
// "tcp6" for the tenant, for a protocol without HTTP, for example SMPP. The host
// must be one of the hosts of the client of TenantHTTPClient for the tenant. Else Dial returns an error that wraps ErrNotPermitted, and it does not
// connect. The dialer refuses the same addresses as the dialer of
// TenantHTTPClient. For TLS, start the TLS handshake on the connection that Dial
// returns.
func (c Context) Dial(ctx context.Context, tenantID, network, address string) (net.Conn, error) {
	if c.access == nil {
		return nil, ErrNoCore
	}
	return c.access.Dial(ctx, tenantID, network, address)
}

// refuse is a transport that refuses each request.
type refuse struct{ err error }

func (r refuse) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		req.Body.Close()
	}
	return nil, r.err
}

// The PII fields of the identifiers.
const (
	PIIEmail = "identifiers.email"
	PIIPhone = "identifiers.phone"
)

// traitFieldRe is a PII field for a top-level member of the traits.
var traitFieldRe = regexp.MustCompile(`^traits\.[A-Za-z0-9_-]{1,64}$`)

// ValidPIIField tells if field is a PII field that a module can declare.
func ValidPIIField(field string) bool {
	return field == PIIEmail || field == PIIPhone || traitFieldRe.MatchString(field)
}

// hostLabelRe is one label of a DNS name in lowercase.
var hostLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidHost tells if h is a host that a module can declare. A host is one of these
// values:
//   - A DNS name in lowercase. Its last label is not only digits, thus a DNS name is
//     never a part of an IPv4 address, for example "0.0.1".
//   - "*." and a DNS name with two or more labels.
//   - An IP address in its canonical form.
func ValidHost(h string) bool {
	if ip := net.ParseIP(h); ip != nil {
		return ip.String() == h
	}
	name, wildcard := strings.CutPrefix(h, "*.")
	if name == "" || len(name) > 253 {
		return false
	}
	labels := strings.Split(name, ".")
	if wildcard && len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if !hostLabelRe.MatchString(l) {
			return false
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// MatchHost tells if host is one of the declared hosts. host is the host of a URL
// without the port. The match ignores the case and a dot at the end.
// "*.example.com" matches each subdomain of example.com, but not example.com. A
// wildcard never matches an IP address.
func MatchHost(hosts []string, host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" {
		return false
	}
	ip := net.ParseIP(host)
	if ip != nil {
		host = ip.String()
	}
	for _, h := range hosts {
		if suffix, ok := strings.CutPrefix(h, "*"); ok {
			if ip == nil && len(host) > len(suffix) && strings.HasSuffix(host, suffix) {
				return true
			}
			continue
		}
		if host == h {
			return true
		}
	}
	return false
}

// maxNameLength is the maximum length of the display name of a module, in
// characters.
const maxNameLength = 100

// checkPermissions does a check of the declarations of a module.
func checkPermissions(name string, hosts, pii []string) error {
	if utf8.RuneCountInString(name) > maxNameLength || !utf8.ValidString(name) || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return fmt.Errorf("the name is not valid: a maximum of %d characters, without control characters", maxNameLength)
	}
	for i, h := range hosts {
		if !ValidHost(h) {
			return fmt.Errorf("the host %q is not valid: give a DNS name in lowercase, *. and a DNS name, or an IP address, without a port", h)
		}
		if slices.Contains(hosts[:i], h) {
			return fmt.Errorf("the host %q occurs two times", h)
		}
	}
	for i, f := range pii {
		if !ValidPIIField(f) {
			return fmt.Errorf("the PII field %q is not valid: give traits.<name>, %s or %s", f, PIIEmail, PIIPhone)
		}
		if slices.Contains(pii[:i], f) {
			return fmt.Errorf("the PII field %q occurs two times", f)
		}
	}
	return nil
}

// The members of a JSON Schema that mark a member of the configuration.
const (
	// secretKeyword marks a member as the name of a tenant secret.
	secretKeyword = "x-oathid-secret"
	// hostKeyword marks a member as an endpoint of the module for the tenant.
	hostKeyword = "x-oathid-host"
)

// nameMaps are the keywords of JSON Schema whose value is an object from a name to
// a schema. The names are not keywords.
var nameMaps = map[string]bool{
	"properties": true, "patternProperties": true, "dependentSchemas": true, "$defs": true, "definitions": true,
}

// dataKeywords are the keywords of JSON Schema whose value is data, not a schema.
var dataKeywords = map[string]bool{
	"enum": true, "const": true, "default": true, "examples": true,
}

// markedMembers returns the members of the "properties" of the root schema that
// have "x-oathid-secret": true (secrets) and "x-oathid-host": true (hosts), each
// in sequence. The rules for each marker:
//   - The marker must be true.
//   - The type of the member must be "string".
//   - The marker must not occur at a different location of the schema.
//
// A member cannot have the two markers.
func markedMembers(schema json.RawMessage) (secrets, hosts []string, err error) {
	d := json.NewDecoder(bytes.NewReader(schema))
	d.UseNumber()
	var root map[string]any
	if err := d.Decode(&root); err != nil {
		return nil, nil, err
	}
	props, _ := root["properties"].(map[string]any)
	for name, v := range props {
		member, ok := v.(map[string]any)
		if !ok {
			continue
		}
		var marks []string
		for _, kw := range []string{secretKeyword, hostKeyword} {
			marker, has := member[kw]
			if !has {
				continue
			}
			if marker != true {
				return nil, nil, fmt.Errorf("the member %q has %s with a value that is not true", name, kw)
			}
			if member["type"] != "string" {
				return nil, nil, fmt.Errorf("the member %q has %s, but its type is not \"string\"", name, kw)
			}
			marks = append(marks, kw)
		}
		switch {
		case len(marks) == 2:
			return nil, nil, fmt.Errorf("the member %q has %s and %s: a member can have only one of them", name, secretKeyword, hostKeyword)
		case len(marks) == 1 && marks[0] == secretKeyword:
			secrets = append(secrets, name)
		case len(marks) == 1:
			hosts = append(hosts, name)
		}
	}
	// A marker at a different location has no effect, thus it is an error.
	var walk func(v any, path string, top bool) error
	walk = func(v any, path string, top bool) error {
		switch v := v.(type) {
		case map[string]any:
			for k, child := range v {
				if (k == secretKeyword || k == hostKeyword) && !top {
					return fmt.Errorf("%s at %s: only a member of the properties of the root schema can have it", k, path)
				}
				if dataKeywords[k] {
					continue
				}
				if nameMaps[k] {
					names, _ := child.(map[string]any)
					for name, s := range names {
						// Only the members of the root properties can have a marker.
						if err := walk(s, path+"/"+k+"/"+name, k == "properties" && path == ""); err != nil {
							return err
						}
					}
					continue
				}
				if err := walk(child, path+"/"+k, false); err != nil {
					return err
				}
			}
		case []any:
			for i, child := range v {
				if err := walk(child, fmt.Sprintf("%s/%d", path, i), false); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(root, "", false); err != nil {
		return nil, nil, err
	}
	slices.Sort(secrets)
	slices.Sort(hosts)
	return secrets, hosts, nil
}
