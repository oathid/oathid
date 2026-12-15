package hooks

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"unicode"

	"github.com/oathid/oathid/internal/store"
)

// The actions of a migrate_credential result.
const (
	// MigrateAction: the earlier store has the account, and the password is correct.
	// OathID makes the identity.
	MigrateAction = "migrate"
	// RejectAction: the earlier store has the account, and the password is not
	// correct.
	RejectAction = "reject"
	// NotFoundAction: the earlier store does not have the account.
	NotFoundAction = "not_found"
)

// MigrateRequest is the body of a migrate_credential call.
type MigrateRequest struct {
	// IdentifierType is email or phone. IdentifierValue is the normalized identifier.
	IdentifierType  string
	IdentifierValue string
	// Password is the password of the sign-in, as the person typed it. Only the
	// request body contains it.
	Password string
	Context  Context
}

// MigrateResult is the result of a migrate_credential call.
type MigrateResult struct {
	// Action is MigrateAction, RejectAction or NotFoundAction.
	Action string
	// Traits and Identifiers are the identity of the action migrate. Identifiers has
	// the values of the response: the caller normalizes them.
	Traits      json.RawMessage
	Identifiers []MigratedIdentifier
	// Verified tells that the response gives the verified state to the identifier
	// of the request. The response cannot give that state to a different
	// identifier: OathID has no proof for it.
	Verified bool
}

// MigratedIdentifier is an identifier of the identity of a migrate result.
type MigratedIdentifier struct {
	Type  string
	Value string
}

// The failures of a migrate_credential call that are not failures of the transport or
// of the schema. The errors contain no value of the request or of the response.
var (
	// errNotHTTPS tells that OathID did not send the request, because the URL of the
	// hook does not use https.
	errNotHTTPS            = errors.New("hooks: the URL of the migrate_credential hook does not use https: OathID did not send the password")
	errNoIdentity          = errors.New("the result has the action migrate, but no identity")
	errNoRequestIdentifier = errors.New("the identifiers of the result do not contain the identifier of the request")
	errDuplicateIdentifier = errors.New("the identifiers of the result contain one identifier two times")
)

// MigrateCredential calls the migrate_credential hook for a password sign-in with an
// identifier that is not in the store. The request contains the password. Thus OathID
// sends it only to an https URL, and to an http URL only in the dev role (SetDev). No
// log line, trace attribute or error contains the request body.
//
// A failure of the hook gives its failure policy (MigrateFailure). These results are
// also failures, and the breaker counts them:
//   - The action migrate without the member identity
//   - Identifiers that do not contain the identifier of the request
//   - Identifiers that contain one identifier two times
//
// If the tenant has no migrate_credential hook, the result is the action not_found.
func (c *Client) MigrateCredential(ctx context.Context, t *store.Tenant, r MigrateRequest) (MigrateResult, error) {
	hc := t.Settings.Hooks.MigrateCredential
	if hc == nil || hc.URL == "" {
		return MigrateResult{Action: NotFoundAction}, nil
	}
	if !c.dev && !strings.HasPrefix(hc.URL, "https://") {
		logFailure(ctx, MigrateCredentialHook, t.ID, errNotHTTPS)
		return MigrateFailure(t)
	}
	var d decision
	want := identifierKey(r.IdentifierType, r.IdentifierValue)
	verified := false
	check := func() error {
		if d.Action != MigrateAction {
			return nil
		}
		if d.Identity == nil {
			return errNoIdentity
		}
		found, seen := false, map[string]bool{}
		for _, idf := range d.Identity.Identifiers {
			k := identifierKey(idf.Type, idf.Value)
			if seen[k] {
				return errDuplicateIdentifier
			}
			seen[k] = true
			if k == want {
				found, verified = true, idf.Verified
			}
		}
		if !found {
			return errNoRequestIdentifier
		}
		return nil
	}
	if _, err := c.call(ctx, t, MigrateCredentialHook, hc, map[string]any{
		"identifier": map[string]any{"type": r.IdentifierType, "value": r.IdentifierValue},
		"password":   r.Password, "context": r.Context,
	}, &d, check); err != nil {
		logFailure(ctx, MigrateCredentialHook, t.ID, err)
		return MigrateFailure(t)
	}
	res := MigrateResult{Action: d.Action}
	if d.Action == MigrateAction {
		res.Traits, res.Verified = d.Identity.Traits, verified
		for _, idf := range d.Identity.Identifiers {
			res.Identifiers = append(res.Identifiers, MigratedIdentifier{Type: idf.Type, Value: idf.Value})
		}
	}
	return res, nil
}

// MigrateFailure returns the result of the failure policy of the migrate_credential
// hook of the tenant: the action not_found for fail_open, else ErrFailed. The caller
// also uses it when it cannot make the identity of a result, for example when the
// identity schema does not accept the traits.
func MigrateFailure(t *store.Tenant) (MigrateResult, error) {
	if failOpen(t.Settings.Hooks.MigrateCredential) {
		return MigrateResult{Action: NotFoundAction}, nil
	}
	return MigrateResult{}, ErrFailed
}

// identifierKey returns the form of an identifier for a comparison. An email address
// is in lowercase. A phone number has no separators: spaces, hyphens, dots and
// parentheses, as identity.NormalizePhone removes them. The two have no spaces at the
// ends.
func identifierKey(typ, value string) string {
	value = strings.TrimSpace(value)
	switch typ {
	case "email":
		value = strings.ToLower(value)
	case "phone":
		value = strings.Map(func(r rune) rune {
			if unicode.IsSpace(r) || strings.ContainsRune("-.()", r) {
				return -1
			}
			return r
		}, value)
	}
	return typ + "\x00" + value
}
