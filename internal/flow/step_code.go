package flow

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"time"

	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/i18n"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/store"
)

func init() {
	registerStep(stepCode, stepDef{handle: handleCode, build: buildCode})
}

// handleCode processes a submit at the code step: a code, or the resend action.
func handleCode(o *op, values map[string]json.RawMessage) error {
	if o.d.EmailChange.pending() {
		return handleEmailChangeCode(o, values)
	}
	if action, found := values["action"]; found {
		var a string
		if err := json.Unmarshal(action, &a); err != nil || (a != "resend" && a != "submit" && a != "cancel") {
			return invalidValue("action")
		}
		if a == "resend" {
			return o.resend()
		}
		if a == "cancel" {
			k := flowKinds[o.f.Type]
			if k.cancel == nil {
				return invalidValue("action")
			}
			return k.cancel(o)
		}
	}
	code, ok := str(values, "code")
	if !ok {
		return invalidValue("code")
	}
	return o.code(code)
}

// buildCode adds the nodes of the code step.
func buildCode(f *store.Flow, d *flowData, s *step) {
	sent := message{
		Key: "info.code_sent", Text: "We sent a code to {address}.", Type: "info",
		Context: map[string]any{"address": d.maskedCodeAddress()},
	}
	if d.LinkChosen {
		sent.Key, sent.Text = msgLinkSent.Key, msgLinkSent.Text
	}
	s.Nodes = append(s.Nodes,
		node{Type: "text", Name: "code_sent", Text: &sent},
		inputNode("code", "code", true, label{Key: "field.code", Text: "Code"}, map[string]string{
			"autocomplete": "one-time-code", "inputmode": "numeric", "maxlength": "6", "pattern": "[0-9]{6}",
		}),
		buttonNode("action", "submit", label{Key: "button.continue", Text: "Continue"}),
		buttonNode("action", "resend", label{Key: "button.resend", Text: "Send a new code"}),
	)
	if flowKinds[f.Type].cancel != nil {
		s.Nodes = append(s.Nodes, buttonNode("action", "cancel", lblCancel))
	}
}

// maskedCodeAddress returns the address of the code step for the person: an email
// address with most of the local part hidden, or a phone number with the country
// code and the last two digits only.
func (d *flowData) maskedCodeAddress() string {
	if d.phone() && !d.EmailChange.pending() {
		return identity.MaskPhone(d.codeAddress())
	}
	return identity.MaskEmail(d.codeAddress())
}

// The limits of the code step.
const (
	maxCodeAttempts = 5
	maxResends      = 3
	resendInterval  = 30 * time.Second
	blockRetryAfter = 60
)

// sixDigits returns a random 6-digit code.
func sixDigits() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

// issueCode makes a new code and keeps its hash. If send is true, it writes the
// email or the SMS to the outbox, in the locale of the flow. After the method
// magic_link in browser mode, the email is the email magic_link, with a sign-in link
// and the code. After a known address in the registration flow of the sign-in form
// uniform, it writes the email account_exists in place of the code. With the sign-in
// form uniform, a code that it does not send writes a decoy entry, after the same
// render of the template (uniform.go).
func (o *op) issueCode(send bool) error {
	code, err := sixDigits()
	if err != nil {
		return err
	}
	ttl := o.t.Settings.CodeTTL()
	exp := o.now.Add(ttl)
	sent := o.now
	o.d.CodeHash = id.Hash(o.f.ID + ":" + code)
	o.d.CodeExpires, o.d.CodeSentAt = &exp, &sent
	// The email of the method magic_link has a link with the code (link.go). Each
	// code gets a new link, thus the last link is the link of the current code.
	link := ""
	if o.d.LinkChosen {
		link = o.newLink()
	}
	if !send && o.d.AccountExists == "" && !o.uniform() {
		return nil
	}
	if o.d.phone() && !o.d.EmailChange.pending() {
		return o.sendSMSCode(code, ttl, send)
	}
	from := o.t.Settings.EmailFrom
	if from == "" {
		from = "OathID <no-reply@localhost>"
	}
	kind := i18n.KindCode
	if k := flowKinds[o.f.Type]; k.codeEmail != "" {
		kind = k.codeEmail
	}
	var data any = i18n.CodeData{Code: code, Minutes: int(math.Ceil(ttl.Minutes()))}
	if link != "" {
		kind, data = i18n.KindMagicLink, i18n.LinkData{Code: code, Link: link, Minutes: int(math.Ceil(ttl.Minutes()))}
	}
	if o.d.AccountExists != "" {
		kind, data = i18n.KindAccountExists, nil
	}
	msg, err := renderEmail(i18n.ChannelEmail, kind, o.d.Locale, data)
	if err != nil {
		return err
	}
	switch {
	case o.d.AccountExists != "":
		return events.SendEmail(o.ctx, o.q, o.t.ID, events.Email{
			From: from, To: o.d.codeAddress(), Subject: msg.Subject, Text: msg.Text, Kind: kind,
			IdentityID: o.d.AccountExists,
		})
	case !send:
		return events.SendDecoy(o.ctx, o.q, o.t.ID, o.now)
	}
	return events.SendEmail(o.ctx, o.q, o.t.ID, events.Email{
		From: from, To: o.d.codeAddress(), Subject: msg.Subject, Text: msg.Text, Code: code,
		Kind: kind, IdentityID: o.d.IdentityID,
	})
}

// renderEmail renders the email of a code. Tests replace it to count the renders.
var renderEmail = i18n.Render

// sendSMSCode writes the SMS with the code to the outbox, in the locale of the flow.
// The worker sends it through the SMS module of the tenant. If send is false (the
// sign-in form uniform), it writes a decoy entry after the same render of the
// template. A phone number gets no SMS account_exists: a known number in the
// registration flow of the form uniform also gets the decoy entry.
func (o *op) sendSMSCode(code string, ttl time.Duration, send bool) error {
	msg, err := i18n.Render(i18n.ChannelSMS, i18n.KindCode, o.d.Locale, i18n.CodeData{
		Code: code, Minutes: int(math.Ceil(ttl.Minutes())),
	})
	if err != nil {
		return err
	}
	if !send {
		return events.SendDecoy(o.ctx, o.q, o.t.ID, o.now)
	}
	return events.SendSMS(o.ctx, o.q, o.t.ID, events.SMS{
		To: o.d.codeAddress(), Text: msg.Text, Code: code, Kind: i18n.KindCode, IdentityID: o.d.IdentityID,
	})
}

// resend makes a new code, at most maxResends times and after resendInterval.
func (o *op) resend() error {
	// A block of the source can start after the risk engine evaluated this submit.
	if until, err := o.e.d.Risk.SourceBlocked(o.ctx, o.q, o.t, o.codeRiskInput()); err != nil || until != nil {
		if until != nil {
			o.problem = o.rateLimited(until)
		}
		return err
	}
	if o.d.Resends >= maxResends || (o.d.CodeSentAt != nil && o.now.Sub(*o.d.CodeSentAt) < resendInterval) {
		o.status = http.StatusBadRequest
		o.fb.step = append(o.fb.step, msgResendLimit)
		return nil
	}
	// A flow of the current session sends the email code to the verified email
	// address of the identity at this time, as emailFactor. The code of a change of
	// the email address goes to the new address.
	if flowKinds[o.f.Type].session && !o.d.EmailChange.pending() && !o.d.phone() {
		if ok, err := o.useFactorEmail(); err != nil || !ok {
			if err != nil {
				return err
			}
			return invalidValue("action")
		}
	}
	if minutes, err := o.codeSendWait(o.d.Identifier, o.d.IdentityID); err != nil || minutes > 0 {
		if minutes > 0 {
			o.status = http.StatusBadRequest
			o.fb.step = append(o.fb.step, msgResendWait(minutes))
		}
		return err
	}
	o.d.Resends++
	o.dirty = true
	return o.issueCode(!o.d.NoCode)
}

// codeSendWait requests a new code for the address from the risk engine. The address
// can be known or unknown (issue #14). It returns the minutes that are left to wait,
// rounded up, or 0. With 0, the caller must issue the code.
func (o *op) codeSendWait(address, identityID string) (int, error) {
	in := o.riskInput()
	in.Identifier, in.IdentityID = address, identityID
	wait, err := o.e.d.Risk.CodeSend(o.ctx, o.q, o.t, in)
	if err != nil || wait <= 0 {
		return 0, err
	}
	return int(math.Ceil(wait.Minutes())), nil
}

// validCode tells if v has the syntax of a code.
func validCode(v string) bool {
	if len(v) != 6 {
		return false
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// code processes the code step.
func (o *op) code(v string) error {
	if o.d.CodeExpires == nil || o.now.After(*o.d.CodeExpires) {
		o.status = http.StatusBadRequest
		o.fb.node("code", msgCodeExpired)
		return nil
	}
	// The email code and the SMS code ignore a lock of the identity: the risk engine
	// delays the guesses for an identifier and blocks their source, but it does not
	// lock the identifier (record 0023). A block of the source can start after the
	// risk engine evaluated this submit, thus the step examines the block again.
	if until, err := o.e.d.Risk.SourceBlocked(o.ctx, o.q, o.t, o.codeRiskInput()); err != nil || until != nil {
		if until != nil {
			o.problem = o.rateLimited(until)
		}
		return err
	}
	ok := !o.d.NoCode && len(o.d.CodeHash) > 0 && validCode(v) &&
		subtle.ConstantTimeCompare(id.Hash(o.f.ID+":"+v), o.d.CodeHash) == 1
	if !ok {
		o.d.Attempts++
		o.dirty = true
		// The code failures count for each identifier, known or unknown, and for
		// each source.
		until, err := o.e.d.Risk.CodeFailure(o.ctx, o.q, o.t, o.codeRiskInput())
		if err != nil {
			return err
		}
		// After maxCodeAttempts incorrect tries, the code stops: the flow gets the state
		// failed.
		failed := o.d.Attempts >= maxCodeAttempts
		if failed {
			if err := failFlow(o.ctx, o.q, o.t, o.f, o.d, "too_many_attempts"); err != nil {
				return err
			}
		}
		if until != nil {
			o.problem = o.rateLimited(until)
			return nil
		}
		o.status = http.StatusBadRequest
		if !failed {
			o.fb.node("code", msgCodeInvalid)
		}
		return nil
	}

	// The code is correct.
	return o.codeAccepted()
}

// codeAccepted continues the flow after a correct code, or after the sign-in link of
// the code (link.go).
func (o *op) codeAccepted() error {
	switch {
	case o.d.IdentityID != "":
		// The row lock of the identity: the credentials of proofAlone do not change
		// before the end of the transaction (proof.go).
		ident, err := o.q.GetIdentityForUpdate(o.ctx, o.t.ID, o.d.IdentityID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && ident.State != "active") {
			return o.codeRefused("identity_inactive")
		}
		if err != nil {
			return err
		}
		idf := identifierOfIdentity(ident, o.d.identifierType(), o.d.Identifier)
		if idf == nil {
			// The identifier left the identity after the code went to it: the code is
			// not a proof for that identity.
			return o.codeRefused("identifier_removed")
		}
		alone, err := o.proofAlone(ident, idf)
		if err != nil {
			return err
		}
		switch {
		case alone:
		case o.f.Type == typeVerification:
			// The verification flow has no step for a factor (proof.go, rule 4).
			if ok, err := o.requestSessionOf(ident.ID); err != nil || !ok {
				if err != nil {
					return err
				}
				return o.codeRefused("identifier_unproved")
			}
		default:
			// The code to an unverified identifier is not a factor (proof.go, rule 2).
			return o.holdProof(idf)
		}
		// The code proves the identifier: the email address or the phone number.
		if err := o.q.SetIdentifierVerified(o.ctx, o.t.ID, ident.ID, idf.Type, idf.Value, o.now); err != nil {
			return err
		}
		o.consumeCode()
		o.addCodeFactor()
		if o.f.Type == typeVerification {
			return o.complete()
		}
		return o.factorDone()
	case o.d.Registration:
		return o.startRegistration()
	default:
		o.status = http.StatusBadRequest
		o.fb.node("code", msgCodeInvalid)
		return nil
	}
}

// codeRefused refuses a correct code for the identity of the flow: the identity is
// not active, or the identifier left the identity after the code went to it. A code
// submit gets code_invalid. A sign-in link (link.go) used the code: it gives the
// problem flow_expired, and the flow gets the state failed with the failure code.
func (o *op) codeRefused(failure string) error {
	if o.linkUsed {
		o.problem = linkCheck{f: o.f, known: true}.gone()
		return failFlow(o.ctx, o.q, o.t, o.f, o.d, failure)
	}
	o.status = http.StatusBadRequest
	o.fb.node("code", msgCodeInvalid)
	return nil
}

// addCodeFactor records the factor of a correct code: email_code (magic_link after a
// sign-in link) with the AMR value otp, or sms_code with the AMR value sms (record
// 0032, item 16).
func (o *op) addCodeFactor() {
	if o.d.phone() {
		o.addFactor(methodSMSCode, []string{"sms"}, false)
		return
	}
	o.addFactor(o.codeMethod(), []string{"otp"}, false)
}

func (o *op) consumeCode() {
	o.d.CodeHash, o.d.CodeExpires = nil, nil
	o.dirty = true
}
