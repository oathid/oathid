// Package connectors has the built-in connector modules of the core, and keeps the
// instances of the connector modules of a process.
//
// The built-in modules are email.smtp (email.Sender/v1), sms.console
// (sms.Sender/v1, only in the dev role), social.oidc and social.oauth2
// (social.Provider/v1), and directory.ldap (directory.Directory/v1). The SAML 2.0
// service provider of the connections of the type saml is also built in, but it is
// not a module (saml.go). The core gives the modules their configuration in
// the context of module.New. Thus a module of a different package cannot read the
// configuration, for example the password in OATHID_SMTP_URL.
package connectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/oathid/oathid/ext/directory"
	"github.com/oathid/oathid/ext/email"
	"github.com/oathid/oathid/ext/sms"
	"github.com/oathid/oathid/ext/social"
	"github.com/oathid/oathid/module"
)

// The module IDs of the built-in connectors.
const (
	// EmailSMTP sends the emails through the SMTP server of OATHID_SMTP_URL. In the
	// dev role without SMTP, it writes each email to the standard output.
	EmailSMTP = "email.smtp"
	// SMSConsole writes each SMS to the standard output. It operates only in the
	// dev role.
	SMSConsole = "sms.console"
)

// Config is the configuration of the built-in connectors of a process.
type Config struct {
	// SMTPURL is the SMTP server of email.smtp (OATHID_SMTP_URL), for example
	// smtp://mailpit:1025.
	SMTPURL string
	// ConsoleEmail makes email.smtp write each email to Out: the dev role without
	// SMTP.
	ConsoleEmail bool
	// Dev is the dev role. Only the dev role can make sms.console.
	Dev bool
	// Out receives the messages of the console. The default is the standard output.
	Out io.Writer
	// Core gives each connector module the accesses that it declared: tenant
	// secrets, outbound hosts and PII fields (module.Context). Without Core, a
	// module gets module.ErrNoCore for each access.
	Core module.Core
}

// EmailReady tells if email.smtp can send an email: through SMTP or to the console.
// If it cannot, the emails of the tenants with email.smtp stay in the outbox.
func (c Config) EmailReady() bool { return c.SMTPURL != "" || c.ConsoleEmail }

// configKey is the context key of the Config. Only the context of a built-in module
// has it.
type configKey struct{}

// codeKey is the context key of the one-time code of a message.
type codeKey struct{}

// WithCode returns a context with the one-time code of a message. The console of
// the dev role shows the code. A module of a different package cannot read it.
func WithCode(ctx context.Context, code string) context.Context {
	return context.WithValue(ctx, codeKey{}, code)
}

func codeFrom(ctx context.Context) string {
	c, _ := ctx.Value(codeKey{}).(string)
	return c
}

// SMSProvider returns the module ID of the slot sms.provider of a tenant. The slot
// has no built-in module. In the dev role, a tenant without a module uses
// sms.console. Else SMSProvider returns an empty string: the tenant cannot send an
// SMS.
func SMSProvider(modules map[string]string, dev bool) string {
	if id := module.Selected(modules, module.SlotSMSProvider); id != "" {
		return id
	}
	if dev {
		return SMSConsole
	}
	return ""
}

// DevOnly tells if the module with the ID operates only in the dev role.
func DevOnly(id string) bool { return id == SMSConsole }

// Set makes one instance of each connector module of a process, and keeps it. All
// tenants use the same instance.
type Set struct {
	cfg       Config
	email     instances[email.Sender]
	sms       instances[sms.Sender]
	social    instances[social.Provider]
	directory instances[directory.Directory]
	saml      *SAML
}

// NewSet makes a set with the configuration of the built-in connectors.
func NewSet(cfg Config) *Set {
	if cfg.Out == nil {
		cfg.Out = os.Stdout
	}
	return &Set{
		cfg:       cfg,
		email:     instances[email.Sender]{iface: module.EmailSenderV1, core: cfg.Core},
		sms:       instances[sms.Sender]{iface: module.SMSSenderV1, core: cfg.Core},
		social:    instances[social.Provider]{iface: module.SocialProviderV1, core: cfg.Core},
		directory: instances[directory.Directory]{iface: module.DirectoryV1, core: cfg.Core},
		saml:      NewSAML(),
	}
}

// SAML returns the SAML 2.0 part of the connectors: OathID as the service provider
// of the connections of the type saml. It is not a module.
func (s *Set) SAML() *SAML { return s.saml }

// Config returns the configuration of the built-in connectors.
func (s *Set) Config() Config { return s.cfg }

// Email returns the instance of the email module with the ID.
func (s *Set) Email(id string) (email.Sender, error) {
	return s.email.get(s.contextFor(id), id)
}

// SMS returns the instance of the SMS module with the ID.
func (s *Set) SMS(id string) (sms.Sender, error) {
	return s.sms.get(s.contextFor(id), id)
}

// Social returns the instance of the social provider module with the ID.
func (s *Set) Social(id string) (social.Provider, error) {
	return s.social.get(s.contextFor(id), id)
}

// Directory returns the instance of the directory module with the ID.
func (s *Set) Directory(id string) (directory.Directory, error) {
	return s.directory.get(s.contextFor(id), id)
}

// ErrNoDirectory tells that the tenant has no module in the slot directory.
var ErrNoDirectory = errors.New("connectors: the tenant has no directory module: select a module for the slot directory")

// TenantDirectory returns the directory module of a tenant and the request for its
// calls. The arguments are the tenant ID and the members modules and module_config
// of the tenant settings. It returns ErrNoDirectory if the slot directory of the
// tenant has no module.
func (s *Set) TenantDirectory(tenantID string, modules map[string]string, configs map[string]json.RawMessage) (directory.Directory, directory.Request, error) {
	id := module.Selected(modules, module.SlotDirectory)
	if id == "" {
		return nil, directory.Request{}, ErrNoDirectory
	}
	d, err := s.Directory(id)
	if err != nil {
		return nil, directory.Request{}, err
	}
	return d, directory.Request{TenantID: tenantID, Config: configs[module.SlotDirectory]}, nil
}

// contextFor returns the context of module.New for the module. Only a built-in
// module gets the configuration.
func (s *Set) contextFor(id string) context.Context {
	ctx := context.Background()
	if id == EmailSMTP || id == SMSConsole || id == DirectoryLDAP {
		ctx = context.WithValue(ctx, configKey{}, s.cfg)
	}
	return ctx
}

// retryAfter is the time after a failed start of a module before the set starts it
// again. In this time, the set gives the error again.
const retryAfter = 10 * time.Second

// instances keeps the instances of the modules of one interface.
type instances[T any] struct {
	iface *module.Interface[T]
	core  module.Core
	mu    sync.Mutex
	slots map[string]*slot[T]
}

// slot holds the instance of one module. Its lock makes sure that only one
// goroutine starts the module. The start of a different module does not wait.
type slot[T any] struct {
	mu     sync.Mutex
	v      T
	ok     bool
	err    error
	failed time.Time
}

func (in *instances[T]) get(ctx context.Context, id string) (T, error) {
	in.mu.Lock()
	if in.slots == nil {
		in.slots = map[string]*slot[T]{}
	}
	sl := in.slots[id]
	if sl == nil {
		sl = &slot[T]{}
		in.slots[id] = sl
	}
	in.mu.Unlock()

	sl.mu.Lock()
	defer sl.mu.Unlock()
	if sl.ok {
		return sl.v, nil
	}
	if sl.err != nil && time.Since(sl.failed) < retryAfter {
		var zero T
		return zero, sl.err
	}
	v, err := module.New(in.iface, id, module.Context{Context: ctx, Logger: slog.Default(), Core: in.core})
	if err != nil {
		sl.err, sl.failed = fmt.Errorf("connectors: %w", err), time.Now()
		var zero T
		return zero, sl.err
	}
	sl.v, sl.ok, sl.err = v, true, nil
	return v, nil
}
