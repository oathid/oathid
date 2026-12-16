package hooks

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"
	"unicode"

	"github.com/oathid/oathid/ext/directory"
	"github.com/oathid/oathid/internal/store"
)

// ModuleDirectory is the value of the member module of a migrate_credential hook
// that does the check of the password with a bind to the directory module of the
// tenant (record 0032, item 71).
const ModuleDirectory = "directory"

// Directories gives the directory module of a tenant. connectors.Set implements it.
type Directories interface {
	// TenantDirectory returns the directory module of the tenant and the request
	// for its calls.
	TenantDirectory(tenantID string, modules map[string]string, configs map[string]json.RawMessage) (directory.Directory, directory.Request, error)
}

// SetDirectories sets the directory modules for the migrate_credential hooks with
// the module directory. Call it before the first hook call.
func (c *Client) SetDirectories(d Directories) { c.directories = d }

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
	errNoDirectories       = errors.New("hooks: the migrate_credential hook names a module that this process does not have")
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
// A hook with the module directory does the check with the directory module of the
// tenant (migrateDirectory).
func (c *Client) MigrateCredential(ctx context.Context, t *store.Tenant, r MigrateRequest) (MigrateResult, error) {
	hc := t.Settings.Hooks.MigrateCredential
	if !hc.Configured() {
		return MigrateResult{Action: NotFoundAction}, nil
	}
	if hc.URL == "" {
		return c.migrateDirectory(ctx, t, hc, r)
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

// migrateDirectory does the check of the password with a bind to the directory
// module of the tenant, in place of a hook call (record 0032, items 41 and 71):
//   - The password is correct: the action migrate with the traits of the account.
//     The identifier of the request stays unverified: the directory does not prove
//     that the person owns the address.
//   - The password is not correct: the action reject.
//   - The directory has no account with the identifier: the action not_found.
//   - A different error: the failure policy of the hook.
//
// The timeout, the failure policy and the circuit breaker of the hook apply. The
// breaker does not count the first three results. It also does not count
// directory.ErrAmbiguous (more than one account has the identifier): the person
// selects the identifier, thus a count would let a person open the breaker of the
// tenant. That error gives the failure policy and a warning in the log. No log line
// contains the identifier or the password.
func (c *Client) migrateDirectory(ctx context.Context, t *store.Tenant, hc *store.HookConfig, r MigrateRequest) (MigrateResult, error) {
	if hc.Module != ModuleDirectory || c.directories == nil {
		logFailure(ctx, MigrateCredentialHook, t.ID, errNoDirectories)
		return MigrateFailure(t)
	}
	ok, trial := c.breakers.allow(t.ID, MigrateCredentialHook)
	if !ok {
		logFailure(ctx, MigrateCredentialHook, t.ID, errOpen)
		return MigrateFailure(t)
	}
	timeout := time.Duration(hc.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	acct, err := c.authenticate(cctx, t, r)
	cancel()
	failure := err
	if errors.Is(err, directory.ErrNoAccount) || errors.Is(err, directory.ErrWrongPassword) || errors.Is(err, directory.ErrAmbiguous) {
		failure = nil
	}
	c.breakers.done(t.ID, MigrateCredentialHook, trial, outcomeOf(ctx, failure))
	switch {
	case err == nil:
		return MigrateResult{Action: MigrateAction, Traits: acct.Traits,
			Identifiers: []MigratedIdentifier{{Type: r.IdentifierType, Value: r.IdentifierValue}}}, nil
	case errors.Is(err, directory.ErrNoAccount):
		return MigrateResult{Action: NotFoundAction}, nil
	case errors.Is(err, directory.ErrWrongPassword):
		return MigrateResult{Action: RejectAction}, nil
	case errors.Is(err, directory.ErrAmbiguous):
		slog.WarnContext(ctx, "migrate_credential: more than one account of the directory has the identifier: correct the directory or login_attribute",
			"tenant", t.ID)
		return MigrateFailure(t)
	}
	logFailure(ctx, MigrateCredentialHook, t.ID, err)
	return MigrateFailure(t)
}

// authenticate does the check of the password with the directory module of the
// tenant.
func (c *Client) authenticate(ctx context.Context, t *store.Tenant, r MigrateRequest) (directory.Account, error) {
	d, req, err := c.directories.TenantDirectory(t.ID, t.Settings.Modules, t.Settings.ModuleConfig)
	if err != nil {
		return directory.Account{}, err
	}
	return d.Authenticate(ctx, req, r.IdentifierValue, r.Password)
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
