// Package directory has the interface directory.Directory/v1 of the catalog. A
// directory module reads the accounts of a directory, for example LDAP or Active
// Directory, and does a check of the password of an account.
//
// The member settings.modules of a tenant selects the directory of the tenant for the
// slot directory. The slot has no built-in module. The core uses the directory for
// two operations:
//   - The identity import with the source directory reads all the accounts.
//   - The migrate_credential hook with the module directory does a check of the
//     password of an identifier that is not in the store.
//
// The package module registers the modules: module.DirectoryV1 is this interface.
package directory

import (
	"context"
	"encoding/json"
	"errors"
)

// Request gives the tenant of a call.
type Request struct {
	// TenantID is the ID of the tenant.
	TenantID string
	// Config is the configuration of the module for the tenant: the member
	// "directory" of settings.module_config. It agrees with the configuration schema
	// of the module. It is nil if the tenant has no configuration.
	Config json.RawMessage
}

// Account is one account of the directory.
type Account struct {
	// Traits are the traits of the identity of the account: a JSON object. The
	// configuration of the module gives the traits and their source in the
	// account. The traits are personal data: do not write them to a log.
	Traits json.RawMessage
}

// The errors of Authenticate.
var (
	// ErrNoAccount tells that the directory has no account with the login
	// identifier.
	ErrNoAccount = errors.New("directory: no account has the login identifier")
	// ErrWrongPassword tells that the directory has the account, and that the
	// password is not correct.
	ErrWrongPassword = errors.New("directory: the password is not correct")
	// ErrAmbiguous tells that more than one account has the login identifier. The
	// directory does not identify one account, thus the module does no check of
	// the password. The cause is in the data or in the configuration of the
	// directory, not in the service of the directory.
	ErrAmbiguous = errors.New("directory: more than one account has the login identifier")
	// ErrConfig tells that the configuration of the module for the tenant is not
	// usable, for example a connection without TLS outside the dev role. A module
	// wraps it in its error.
	ErrConfig = errors.New("directory: the configuration of the module is not usable")
)

// Directory reads the accounts of a directory and does a check of passwords. The
// core calls the methods from more than one goroutine at the same time.
//
// The errors must not contain personal data or a password: the core writes them to
// its log. For example, do not copy the diagnostic message of a directory server
// into an error, because it can contain the name of an account.
type Directory interface {
	// Accounts reads all the accounts of the directory, page by page. It calls page
	// for each page, in sequence. If page returns an error, Accounts stops and
	// returns that error.
	Accounts(ctx context.Context, r Request, page func([]Account) error) error
	// Authenticate does a check of the password of the account with the login
	// identifier, for example an email address. It returns the account if the
	// password is correct. It returns ErrNoAccount if the directory has no such
	// account, ErrAmbiguous if more than one account has the login identifier, and
	// ErrWrongPassword if the password is not correct. An empty password is never
	// correct.
	Authenticate(ctx context.Context, r Request, login, password string) (Account, error)
}
