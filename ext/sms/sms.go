// Package sms has the interface sms.Sender/v1 of the catalog. An SMS sender sends
// the text messages of OathID, for example the one-time codes, through an SMS
// gateway.
//
// The member settings.modules of a tenant selects the sender of the tenant for the
// slot sms.provider. The slot has no built-in module: a tenant must select a module
// before it can send an SMS. Only in the dev role, a tenant without a module uses
// the module sms.console, which writes each message to the standard output.
//
// The package module registers the modules: module.SMSSenderV1 is this interface.
package sms

import (
	"context"
	"encoding/json"
)

// Message is one text message.
type Message struct {
	// TenantID is the ID of the tenant of the message.
	TenantID string
	// Config is the configuration of the module for the tenant: the member
	// "sms.provider" of settings.module_config. It agrees with the configuration
	// schema of the module. It is nil if the tenant has no configuration.
	Config json.RawMessage
	// To is the phone number of the recipient in the E.164 format, for example
	// "+447700900123". The phone number is personal data: do not write it to a log.
	To string
	// Text is the text of the message.
	Text string
	// Kind is the kind of the template of the message, for example "code". A
	// module can use it to select a template of the SMS gateway.
	Kind string
}

// Sender sends text messages. The core calls the methods from more than one
// goroutine at the same time.
type Sender interface {
	// Send sends one message. If Send returns an error, the core can send the
	// message again. The error must not contain personal data: the core writes it
	// to its log. The text of a message contains a one-time code: do not write it to
	// a log.
	Send(ctx context.Context, m Message) error
}
