package flow

import (
	"net/http"
	"slices"
	"strings"

	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/store"
)

// The identifier of the sign_in, registration and verification flows is an email
// address or a phone number in the E.164 format (issue #33, record 0032, items 2
// and 3). The methods of the flow select the identifiers that the input accepts:
//
//   - The email methods (email_code, magic_link and password) and a flow without
//     sms_code accept an email address.
//   - The method sms_code accepts a phone number. The password method accepts a
//     phone number only if the flow also has sms_code.
//
// If the flow has an email code method (email_code or magic_link) and sms_code, the
// type of the identifier selects the code method. A phone number gets a code through an SMS only if the tenant setting
// sms_countries has its region (item 7a).

// The labels and messages of the identifier input and of the SMS codes.
var (
	lblIdentifier      = label{Key: "field.identifier", Text: "Email address"}
	lblIdentifierPhone = label{Key: "field.identifier_phone", Text: "Phone number"}
	lblIdentifierAny   = label{Key: "field.identifier_any", Text: "Email address or phone number"}
	lblHintPhone       = label{Key: "hint.identifier_phone", Text: "Use the international format, for example +44 20 7946 0000."}
	lblSMSCode         = label{Key: "button.sms_code", Text: "Text me a code"}
	msgPhoneInvalid    = message{Key: "error.phone_invalid", Text: "Enter the phone number in the international format, for example +44 20 7946 0000.", Type: "error"}
	msgIdentifierAny   = message{Key: "error.identifier_any_invalid", Text: "Enter a valid email address or phone number.", Type: "error"}
	msgPhoneCountry    = message{Key: "error.phone_country", Text: "You cannot use a phone number from this country.", Type: "error"}
)

// acceptsPhone tells if the identifier input of the flow accepts a phone number.
func (d *flowData) acceptsPhone() bool { return d.has(methodSMSCode) }

// acceptsEmail tells if the identifier input of the flow accepts an email address.
func (d *flowData) acceptsEmail() bool {
	return !d.has(methodSMSCode) || d.has(methodEmailCode) || d.has(methodMagicLink) || d.has(methodPassword)
}

// phone tells if the identifier of the flow is a phone number. Then the code of the
// flow goes in an SMS.
func (d *flowData) phone() bool { return d.IdentifierType == identity.TypePhone }

// identifierType returns the type of the identifier of the flow.
func (d *flowData) identifierType() string {
	if d.phone() {
		return identity.TypePhone
	}
	return identity.TypeEmail
}

// identifierOf returns the identifier of an identity for a flow of its session: the
// email address, else the phone number.
func identifierOf(i *store.Identity) (typ, value string) {
	if v := emailOf(i); v != "" {
		return identity.TypeEmail, v
	}
	for _, idf := range i.Identifiers {
		if idf.Type == identity.TypePhone {
			return identity.TypePhone, idf.Value
		}
	}
	return identity.TypeEmail, ""
}

// setIdentifier sets the identifier of the flow and its type.
func (d *flowData) setIdentifier(typ, value string) {
	d.Identifier, d.IdentifierType = value, typ
	if typ == identity.TypeEmail {
		// A flow of an earlier release reads an empty type as an email address.
		d.IdentifierType = ""
	}
}

// identifierLabel is the label of the identifier input of the flow (record 0032,
// item 3).
func identifierLabel(d *flowData) label {
	switch {
	case d.acceptsPhone() && d.acceptsEmail():
		return lblIdentifierAny
	case d.acceptsPhone():
		return lblIdentifierPhone
	}
	return lblIdentifier
}

// identifierInput returns the input identifier of the identifier step. The methods of
// the flow give its input type, its label, its autocomplete value and its hint.
func identifierInput(f *store.Flow, d *flowData) node {
	typ, ac := "email", "email"
	switch {
	case d.acceptsPhone() && d.acceptsEmail():
		typ, ac = "text", "username"
	case d.acceptsPhone():
		typ, ac = "tel", "tel"
	}
	if f.Type == typeSignIn {
		ac = "username webauthn"
	}
	n := inputNode("identifier", typ, true, identifierLabel(d), map[string]string{"autocomplete": ac})
	if d.acceptsPhone() {
		h := lblHintPhone
		n.Hint = &h
	}
	return n
}

// identifierInvalid returns the node message for an identifier that is not valid. It
// agrees with the input type of the flow.
func identifierInvalid(d *flowData) message {
	switch {
	case d.acceptsPhone() && d.acceptsEmail():
		return msgIdentifierAny
	case d.acceptsPhone():
		return msgPhoneInvalid
	}
	return msgIdentifierInvalid
}

// normalizeIdentifier returns the type and the normalized value of an identifier that
// the input of the flow accepts. A value with "@" is an email address. ok is false if
// the value is not valid.
func (d *flowData) normalizeIdentifier(raw string) (typ, value string, ok bool) {
	if d.acceptsPhone() && (!d.acceptsEmail() || !strings.Contains(raw, "@")) {
		v, err := identity.NormalizePhone(raw)
		return identity.TypePhone, v, err == nil
	}
	v, err := identity.NormalizeEmail(raw)
	return identity.TypeEmail, v, err == nil
}

// parseIdentifier normalizes the identifier of a submit at the identifier step for
// the method. The methods email_code and magic_link accept only an email address,
// and the method sms_code accepts only a phone number. If code is true, the submit can send a code: then a phone
// number must be of a region of the tenant setting sms_countries. The check comes
// before the identity lookup, thus the response is the same for a known and an
// unknown number. If the value is not correct, parseIdentifier sets the node message
// and the status 400 and returns ok false.
func (o *op) parseIdentifier(raw, method string, code bool) (typ, value string, ok bool) {
	typ, value, ok = o.d.normalizeIdentifier(raw)
	var msg *message
	switch {
	case !ok:
		m := identifierInvalid(o.d)
		msg = &m
	case isEmail(method) && typ != identity.TypeEmail:
		msg = &msgIdentifierInvalid
	case method == methodSMSCode && typ != identity.TypePhone:
		msg = &msgPhoneInvalid
	case code && typ == identity.TypePhone && !slices.Contains(o.t.Settings.SMSCountries, identity.PhoneRegion(value)):
		msg = &msgPhoneCountry
	}
	if msg != nil {
		o.status = http.StatusBadRequest
		o.fb.node("identifier", *msg)
		return "", "", false
	}
	return typ, value, true
}
