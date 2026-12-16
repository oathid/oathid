// Package identity keeps identities, identifiers and credentials. It validates the
// traits with the identity schema of the tenant.
package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/mail"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"golang.org/x/net/idna"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

// NormalizeEmail returns the email address in lowercase, without spaces. It returns
// an error if the value is not an email address.
func NormalizeEmail(v string) (string, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" || len(v) > 320 {
		return "", errors.New("not an email address")
	}
	a, err := mail.ParseAddress(v)
	if err != nil || a.Address != v || !strings.Contains(v[strings.LastIndex(v, "@")+1:], ".") && !strings.HasSuffix(v, "@localhost") {
		return "", errors.New("not an email address")
	}
	return v, nil
}

// domainProfile converts a domain name to the IDNA ASCII form (RFC 5891, UTS #46):
// the mapping of a lookup (lowercase), the label rules and the DNS length limits.
var domainProfile = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.ValidateLabels(true),
	idna.StrictDomainName(true), idna.VerifyDNSLength(true), idna.Transitional(false))

// NormalizeDomain returns an email domain in lowercase and in the IDNA ASCII form,
// for example "xn--bcher-kva.example" for "Bücher.example". The domain must have two
// or more labels, without a dot at the end. It returns an error if the value is not
// a valid domain name.
func NormalizeDomain(v string) (string, error) {
	if v == "" || len(v) > 253 || strings.HasSuffix(v, ".") || !strings.Contains(v, ".") {
		return "", errors.New("not a domain name")
	}
	a, err := domainProfile.ToASCII(v)
	if err != nil || !strings.Contains(a, ".") {
		return "", errors.New("not a domain name")
	}
	return strings.ToLower(a), nil
}

// EmailDomain returns the domain of a normalized email address in lowercase and in
// the IDNA ASCII form (NormalizeDomain), or an empty string.
func EmailDomain(email string) string {
	at := strings.LastIndex(email, "@")
	if at < 0 {
		return ""
	}
	d, err := NormalizeDomain(email[at+1:])
	if err != nil {
		return ""
	}
	return d
}

// MaskEmail returns the email address with most of the local part hidden, for
// example "a...@example.com".
func MaskEmail(v string) string {
	at := strings.LastIndex(v, "@")
	if at <= 0 {
		return "..."
	}
	return v[:1] + "...@" + v[at+1:]
}

// MaskEmailPreview returns the email address of the preview of a sign-in link
// (record 0032, item 68): the first two characters and the last character of the
// local part, and the domain, for example "ad•••e@example.com". A local part of 4 or
// fewer characters keeps the first character only, for example "a•••@example.com".
func MaskEmailPreview(v string) string {
	at := strings.LastIndex(v, "@")
	if at <= 0 {
		return "•••"
	}
	local := []rune(v[:at])
	if len(local) <= 4 {
		return string(local[:1]) + "•••@" + v[at+1:]
	}
	return string(local[:2]) + "•••" + string(local[len(local)-1:]) + "@" + v[at+1:]
}

type schemaExt struct {
	Identifier string `json:"identifier"`
	Verifiable bool   `json:"verifiable"`
}

type schemaDoc struct {
	Properties map[string]struct {
		Ext *schemaExt `json:"x-oathid"`
	} `json:"properties"`
}

var (
	compiledMu sync.Mutex
	compiled   = map[string]*jsonschema.Schema{}
)

func compile(s *store.IdentitySchema) (*jsonschema.Schema, error) {
	key := s.TenantID + "/" + s.ID
	compiledMu.Lock()
	defer compiledMu.Unlock()
	if c, ok := compiled[key]; ok {
		return c, nil
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(s.Schema))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	url := "oathid:///" + key + ".json"
	if err := c.AddResource(url, doc); err != nil {
		return nil, err
	}
	sch, err := c.Compile(url)
	if err != nil {
		return nil, err
	}
	compiled[key] = sch
	return sch, nil
}

// CompileSchema does a check of a JSON Schema document. The Admin API calls it before
// it stores a schema.
func CompileSchema(raw json.RawMessage) error {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("oathid:///check.json", doc); err != nil {
		return err
	}
	_, err = c.Compile("oathid:///check.json")
	return err
}

// Validate does a check of the traits with the schema. It returns a validation_failed
// error with field errors.
func Validate(s *store.IdentitySchema, traits json.RawMessage) error {
	sch, err := compile(s)
	if err != nil {
		return fmt.Errorf("identity schema %s: %w", s.ID, err)
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(traits))
	if err != nil {
		return httpx.Invalid(httpx.FieldError{Pointer: "/traits", Code: "invalid_json"})
	}
	if err := sch.Validate(v); err != nil {
		var ve *jsonschema.ValidationError
		if errors.As(err, &ve) {
			var fields []httpx.FieldError
			collect(ve, &fields)
			if len(fields) == 0 {
				fields = append(fields, httpx.FieldError{Pointer: "/traits", Code: "invalid"})
			}
			return httpx.Invalid(fields...)
		}
		return httpx.Invalid(httpx.FieldError{Pointer: "/traits", Code: "invalid"})
	}
	return nil
}

func collect(ve *jsonschema.ValidationError, out *[]httpx.FieldError) {
	if len(ve.Causes) == 0 {
		ptr := "/traits"
		for _, p := range ve.InstanceLocation {
			ptr += "/" + strings.ReplaceAll(strings.ReplaceAll(p, "~", "~0"), "/", "~1")
		}
		*out = append(*out, httpx.FieldError{Pointer: ptr, Code: "invalid", Detail: ve.Error()})
		return
	}
	for _, c := range ve.Causes {
		collect(c, out)
	}
}

// Identifiers returns the normalized identifiers in the traits, from the properties
// of the schema with "x-oathid": {"identifier": "email"} or "x-oathid":
// {"identifier": "phone"}. A phone number has the E.164 format (NormalizePhone).
func Identifiers(s *store.IdentitySchema, traits json.RawMessage) ([]store.Identifier, error) {
	var doc schemaDoc
	if err := json.Unmarshal(s.Schema, &doc); err != nil {
		return nil, err
	}
	var values map[string]any
	if err := json.Unmarshal(traits, &values); err != nil {
		return nil, httpx.Invalid(httpx.FieldError{Pointer: "/traits", Code: "invalid_json"})
	}
	var out []store.Identifier
	// The sequence of the names makes the result and the first error the same at
	// each call.
	for _, name := range slices.Sorted(maps.Keys(doc.Properties)) {
		prop := doc.Properties[name]
		if prop.Ext == nil || prop.Ext.Identifier == "" {
			continue
		}
		raw, ok := values[name].(string)
		if !ok || raw == "" {
			continue
		}
		switch prop.Ext.Identifier {
		case TypeEmail:
			v, err := NormalizeEmail(raw)
			if err != nil {
				return nil, httpx.Invalid(httpx.FieldError{Pointer: "/traits/" + name, Code: "invalid_email"})
			}
			out = append(out, store.Identifier{Type: TypeEmail, Value: v})
		case TypePhone:
			v, err := NormalizePhone(raw)
			if err != nil {
				return nil, httpx.Invalid(httpx.FieldError{Pointer: "/traits/" + name, Code: "invalid_phone",
					Detail: "use the E.164 format: + and 7 to 15 digits, for example +442079460000"})
			}
			out = append(out, store.Identifier{Type: TypePhone, Value: v})
		}
	}
	return out, nil
}

// NormalizeTraits writes the normalized identifier values back into the traits: the
// email addresses in lowercase and the phone numbers in the E.164 format.
func NormalizeTraits(s *store.IdentitySchema, traits json.RawMessage) (json.RawMessage, error) {
	var doc schemaDoc
	if err := json.Unmarshal(s.Schema, &doc); err != nil {
		return nil, err
	}
	var values map[string]any
	if err := json.Unmarshal(traits, &values); err != nil {
		return nil, httpx.Invalid(httpx.FieldError{Pointer: "/traits", Code: "invalid_json"})
	}
	for name, prop := range doc.Properties {
		if prop.Ext == nil {
			continue
		}
		raw, ok := values[name].(string)
		if !ok {
			continue
		}
		switch prop.Ext.Identifier {
		case TypeEmail:
			if v, err := NormalizeEmail(raw); err == nil {
				values[name] = v
			}
		case TypePhone:
			if v, err := NormalizePhone(raw); err == nil {
				values[name] = v
			}
		}
	}
	return json.Marshal(values)
}

// IdentifierRef names an identifier by its type and its normalized value.
type IdentifierRef struct {
	Type  string
	Value string
}

// CreateParams are the values of a new identity.
type CreateParams struct {
	SchemaID string
	State    string
	Traits   json.RawMessage
	// Verified names the identifiers that get the state verified: an identifier that
	// the person proved in the flow, or an identifier that an operator declares as
	// verified. Each other identifier from the traits stays unverified. Create
	// normalizes an email address in this list before it compares the values.
	Verified []IdentifierRef
	// Source is the origin of the identifiers from the traits: a
	// store.IdentifierSource value. Sources gives a different origin to the named
	// identifiers. An empty origin is unknown.
	Source  string
	Sources map[IdentifierRef]string
}

// schemaOf reads the identity schema of a new identity. An empty schemaID is the
// default schema. An unknown schema gives a validation_failed error.
func schemaOf(ctx context.Context, q *store.Q, tenantID, schemaID string) (*store.IdentitySchema, error) {
	if schemaID == "" {
		schemaID = store.DefaultSchemaID
	}
	sch, err := q.GetSchema(ctx, tenantID, schemaID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, httpx.Invalid(httpx.FieldError{Pointer: "/schema_id", Code: "not_found"})
	}
	return sch, err
}

// TraitIdentifiers returns the identifiers that Create makes from the traits, after
// the same checks as Create. An empty schemaID is the default schema.
func TraitIdentifiers(ctx context.Context, q *store.Q, tenantID, schemaID string, traits json.RawMessage) ([]IdentifierRef, error) {
	sch, err := schemaOf(ctx, q, tenantID, schemaID)
	if err != nil {
		return nil, err
	}
	ident, err := Prepare(sch, CreateParams{Traits: traits})
	if err != nil {
		return nil, err
	}
	out := make([]IdentifierRef, 0, len(ident.Identifiers))
	for _, idf := range ident.Identifiers {
		out = append(out, IdentifierRef{Type: idf.Type, Value: idf.Value})
	}
	return out, nil
}

// Create validates the traits and inserts the identity with its identifiers, its
// audit event and its oathid.identity.created event. Only the identifiers in
// p.Verified get the state verified. A taken identifier gives the identifier_taken
// error. Call it in a transaction.
func Create(ctx context.Context, q *store.Q, tenantID string, p CreateParams) (*store.Identity, error) {
	sch, err := schemaOf(ctx, q, tenantID, p.SchemaID)
	if err != nil {
		return nil, err
	}
	ident, err := Prepare(sch, p)
	if err != nil {
		return nil, err
	}
	if err := Insert(ctx, q, ident, nil); err != nil {
		return nil, err
	}
	return ident, nil
}

// Prepare validates the traits with the schema sch. It returns a new identity of the
// tenant of the schema, with the normalized traits and the identifiers of the traits.
// Only the identifiers in p.Verified get the state verified. It does not write to the
// store: Insert does.
func Prepare(sch *store.IdentitySchema, p CreateParams) (*store.Identity, error) {
	if p.State == "" {
		p.State = "active"
	}
	traits, err := NormalizeTraits(sch, p.Traits)
	if err != nil {
		return nil, err
	}
	if err := Validate(sch, traits); err != nil {
		return nil, err
	}
	idents, err := Identifiers(sch, traits)
	if err != nil {
		return nil, err
	}
	verified := make([]IdentifierRef, 0, len(p.Verified))
	for _, ref := range p.Verified {
		verified = append(verified, normalizeRef(ref))
	}
	sources := make(map[IdentifierRef]string, len(p.Sources))
	for ref, src := range p.Sources {
		sources[normalizeRef(ref)] = src
	}
	now := time.Now().UTC()
	for i := range idents {
		ref := IdentifierRef{Type: idents[i].Type, Value: idents[i].Value}
		if slices.Contains(verified, ref) {
			idents[i].Verified, idents[i].VerifiedAt = true, &now
		}
		idents[i].Source = p.Source
		if src, ok := sources[ref]; ok {
			idents[i].Source = src
		}
	}
	return &store.Identity{
		TenantID: sch.TenantID, ID: id.New(id.Identity), SchemaID: sch.ID, State: p.State, Traits: traits,
		Identifiers: idents,
	}, nil
}

// Insert writes an identity of Prepare and its identifiers to the store. It also
// writes the audit event (with details) and the event oathid.identity.created. A
// taken identifier gives the identifier_taken error. Call it in a transaction.
func Insert(ctx context.Context, q *store.Q, ident *store.Identity, details map[string]any) error {
	if err := q.CreateIdentity(ctx, ident); err != nil {
		if errors.Is(err, store.ErrDuplicate) {
			return &httpx.Error{Code: httpx.ErrIdentifierTaken, Fields: []httpx.FieldError{{Pointer: "/traits", Code: "identifier_taken"}}}
		}
		return err
	}
	if err := audit.Write(ctx, q, ident.TenantID, audit.Entry{Action: "identity.created", TargetType: "identity", TargetID: ident.ID,
		Details: details}); err != nil {
		return err
	}
	actor := audit.ActorFrom(ctx)
	return events.Emit(ctx, q, ident.TenantID, events.IdentityCreated, ident.ID, map[string]any{
		"identity_id": ident.ID, "state": ident.State, "actor": map[string]any{"type": actor.Type, "id": nilIfEmpty(actor.ID)},
	})
}

// normalizeRef returns the reference with a normalized email address.
func normalizeRef(ref IdentifierRef) IdentifierRef {
	if ref.Type == "email" {
		if v, err := NormalizeEmail(ref.Value); err == nil {
			ref.Value = v
		}
	}
	return ref
}

// Update validates the new traits and writes the identity with its identifiers, its
// audit event and its oathid.identity.updated event. A new identifier gets the
// origin source (a store.IdentifierSource value). An identifier that stays keeps
// its verified state and its origin. Call it in a transaction.
func Update(ctx context.Context, q *store.Q, ident *store.Identity, expectedVersion int, source string) error {
	sch, err := q.GetSchema(ctx, ident.TenantID, ident.SchemaID)
	if err != nil {
		return err
	}
	traits, err := NormalizeTraits(sch, ident.Traits)
	if err != nil {
		return err
	}
	if err := Validate(sch, traits); err != nil {
		return err
	}
	idents, err := Identifiers(sch, traits)
	if err != nil {
		return err
	}
	for i := range idents {
		idents[i].Source = source
	}
	ident.Traits = traits
	if err := q.UpdateIdentity(ctx, ident, expectedVersion); err != nil {
		return err
	}
	if err := q.ReplaceIdentifiers(ctx, ident.TenantID, ident.ID, idents); err != nil {
		if errors.Is(err, store.ErrDuplicate) {
			return &httpx.Error{Code: httpx.ErrIdentifierTaken, Fields: []httpx.FieldError{{Pointer: "/traits", Code: "identifier_taken"}}}
		}
		return err
	}
	if ident.Identifiers, err = q.ListIdentifiers(ctx, ident.TenantID, ident.ID); err != nil {
		return err
	}
	if err := audit.Write(ctx, q, ident.TenantID, audit.Entry{Action: "identity.updated", TargetType: "identity", TargetID: ident.ID}); err != nil {
		return err
	}
	actor := audit.ActorFrom(ctx)
	return events.Emit(ctx, q, ident.TenantID, events.IdentityUpdated, ident.ID, map[string]any{
		"identity_id": ident.ID, "state": ident.State, "actor": map[string]any{"type": actor.Type, "id": nilIfEmpty(actor.ID)},
	})
}

// RemoveUnproved removes an identifier from its identity after a person proved the
// address with a code in the flow flowID (record 0032, items 12 and 28). It removes
// only an unverified identifier that a hook, a connection or the profile step added
// (store.DeleteUnprovedIdentifier). If owned is true, it removes each unverified
// identifier, also from an import, from an operator or of unknown source. Only the
// registration flow sets owned (the flow package, proof.go). The identity also loses
// each trait that holds the address. RemoveUnproved writes the audit event
// identifier.removed and the oathid.identity.updated event of that identity. It
// returns the ID of that identity, or an empty string if no identifier was removed.
// Call it in a transaction, before the identifier goes to the identity of the
// person. Thus the identifier is never on two identities.
func RemoveUnproved(ctx context.Context, q *store.Q, tenantID, typ, value, flowID string, owned bool) (string, error) {
	idf, err := q.FindIdentifier(ctx, tenantID, typ, value)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if idf.Verified {
		return "", nil
	}
	// Lock the identity before its identifiers, as Update does.
	other, err := q.GetIdentityForUpdate(ctx, tenantID, idf.IdentityID)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	source, err := q.DeleteUnprovedIdentifier(ctx, tenantID, other.ID, typ, value, owned)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	sch, err := q.GetSchema(ctx, tenantID, other.SchemaID)
	if err != nil {
		return "", err
	}
	traits, err := withoutIdentifier(sch, other.Traits, typ, value)
	if err != nil {
		return "", err
	}
	// The traits can lose a necessary trait: OathID does not validate them here.
	other.Traits = traits
	if err := q.UpdateIdentity(ctx, other, 0); err != nil {
		return "", err
	}
	if err := audit.Write(ctx, q, tenantID, audit.Entry{
		Action: "identifier.removed", TargetType: "identity", TargetID: other.ID,
		Details: map[string]any{"identifier_type": typ, "source": source, "flow_id": flowID},
	}); err != nil {
		return "", err
	}
	actor := audit.ActorFrom(ctx)
	if err := events.Emit(ctx, q, tenantID, events.IdentityUpdated, other.ID, map[string]any{
		"identity_id": other.ID, "state": other.State, "actor": map[string]any{"type": actor.Type, "id": nilIfEmpty(actor.ID)},
	}); err != nil {
		return "", err
	}
	return other.ID, nil
}

// withoutIdentifier returns the traits without each identifier trait of the type
// typ that holds the normalized value.
func withoutIdentifier(s *store.IdentitySchema, traits json.RawMessage, typ, value string) (json.RawMessage, error) {
	var doc schemaDoc
	if err := json.Unmarshal(s.Schema, &doc); err != nil {
		return nil, err
	}
	var values map[string]any
	if err := json.Unmarshal(traits, &values); err != nil {
		return nil, err
	}
	for name, prop := range doc.Properties {
		if prop.Ext == nil || prop.Ext.Identifier != typ {
			continue
		}
		raw, ok := values[name].(string)
		if !ok {
			continue
		}
		if normalizeRef(IdentifierRef{Type: typ, Value: raw}).Value == value {
			delete(values, name)
		}
	}
	return json.Marshal(values)
}

// Delete removes an identity and its personal data (store.EraseIdentity), and
// writes its audit event and its oathid.identity.deleted event. The audit event
// holds only the identity ID. Call it in a transaction.
func Delete(ctx context.Context, q *store.Q, tenantID, identityID string) error {
	return DeleteInFlow(ctx, q, tenantID, identityID, "")
}

// DeleteInFlow is Delete for an account deletion in the flow flowID. The flow stays,
// and the caller removes the personal data from it.
func DeleteInFlow(ctx context.Context, q *store.Q, tenantID, identityID, flowID string) error {
	if _, err := q.RevokeIdentitySessions(ctx, tenantID, identityID, "identity_deleted", time.Now().UTC()); err != nil {
		return err
	}
	if err := q.EraseIdentity(ctx, tenantID, identityID, flowID); err != nil {
		return err
	}
	if err := audit.Write(ctx, q, tenantID, audit.Entry{Action: "identity.deleted", TargetType: "identity", TargetID: identityID}); err != nil {
		return err
	}
	actor := audit.ActorFrom(ctx)
	return events.Emit(ctx, q, tenantID, events.IdentityDeleted, identityID, map[string]any{
		"identity_id": identityID, "state": "deleted", "actor": map[string]any{"type": actor.Type, "id": nilIfEmpty(actor.ID)},
	})
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}
