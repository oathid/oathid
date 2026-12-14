// Package email has the interface email.Sender/v1 of the catalog. An email sender
// sends the emails of OathID, for example the one-time codes, through a mail server
// or the API of an email service.
//
// The member settings.modules of a tenant selects the sender of the tenant for the
// slot email.sender. The built-in module email.smtp sends through the SMTP server
// of OATHID_SMTP_URL.
//
// The package module registers the modules: module.EmailSenderV1 is this interface.
package email

import (
	"context"
	"encoding/json"
)

// Message is one email.
type Message struct {
	// TenantID is the ID of the tenant of the email.
	TenantID string
	// Config is the configuration of the module for the tenant: the member
	// "email.sender" of settings.module_config. It agrees with the configuration
	// schema of the module. It is nil if the tenant has no configuration.
	Config json.RawMessage
	// From is the sender: an address, or a name and an address in the form
	// "OathID <no-reply@example.com>". It is empty if the tenant has no sender
	// address. Then the module uses its default.
	From string
	// To is the address of the recipient. The address is personal data: do not
	// write it to a log.
	To string
	// Subject is the subject.
	Subject string
	// Text is the body as plain text. It is never empty.
	Text string
	// HTML is the body as HTML, or an empty string. If it is not empty, the email
	// has the two parts.
	HTML string
	// Kind is the kind of the template of the email, for example "code". A module
	// can use it to select a template of the email service.
	Kind string
}

// Sender sends emails. The core calls the methods from more than one goroutine at
// the same time.
type Sender interface {
	// Send sends one email. If Send returns an error, the core sends the email
	// again after a time. The error must not contain personal data: the core
	// writes it to its log. The texts of an email contain one-time codes: do not
	// write them to a log.
	Send(ctx context.Context, m Message) error
}
