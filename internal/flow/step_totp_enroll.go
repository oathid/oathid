package flow

import (
	"encoding/json"
	"net/http"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

func init() {
	registerStep(stepTOTPEnroll, stepDef{handle: handleTOTPEnroll, build: buildTOTPEnroll, view: viewTOTPEnroll})
}

// startTOTPEnroll makes a new TOTP secret, keeps it encrypted in the flow and goes
// to the totp_enroll step. An identity has at most one authenticator app.
func (o *op) startTOTPEnroll() error {
	m, err := o.loadMethods()
	if err != nil {
		return err
	}
	if len(m.totp) > 0 {
		return invalidValue("action")
	}
	secret, err := newTOTPSecret()
	if err != nil {
		return err
	}
	o.d.TOTPEnroll = o.e.d.Keys.MasterKey().Seal(secret, enrollAD(o.t.ID, o.f.ID))
	next := stepTOTPEnroll
	o.f.Step = &next
	o.dirty = true
	return nil
}

// viewTOTPEnroll makes the QR code of the new secret.
func viewTOTPEnroll(v *viewCtx) error {
	if len(v.d.TOTPEnroll) == 0 {
		return nil
	}
	secret, err := v.e.d.Keys.MasterKey().Open(v.d.TOTPEnroll, enrollAD(v.t.ID, v.f.ID))
	if err != nil {
		return err
	}
	src, key, err := totpImage(v.t, v.d.Identifier, secret)
	if err != nil {
		return err
	}
	v.d.totpView = &totpView{src: src, secret: key}
	return nil
}

// buildTOTPEnroll adds the nodes of the totp_enroll step: the QR code with the key as
// text, the code input and the buttons.
func buildTOTPEnroll(f *store.Flow, d *flowData, s *step) {
	if d.totpView != nil {
		l, vl := lblTOTPQR, lblTOTPSecret
		s.Nodes = append(s.Nodes, node{
			Type: "image", Name: "totp_qr", Src: d.totpView.src, Width: totpImageSize, Height: totpImageSize,
			Label: &l, Value: d.totpView.secret, ValueLabel: &vl,
		})
	}
	s.Nodes = append(s.Nodes,
		inputNode("totp_code", "code", true, lblTOTPCode, totpAttributes()),
		buttonNode("action", "submit", lblContinue),
		buttonNode("action", "cancel", lblCancel),
	)
}

// handleTOTPEnroll processes a submit at the totp_enroll step: a code of the new
// secret, or the cancel action.
func handleTOTPEnroll(o *op, values map[string]json.RawMessage) error {
	if raw, found := values["action"]; found {
		var a string
		if err := json.Unmarshal(raw, &a); err != nil || (a != "submit" && a != "cancel") {
			return invalidValue("action")
		}
		if a == "cancel" {
			o.d.TOTPEnroll = nil
			return o.toSettings(nil)
		}
	}
	code, ok := str(values, "totp_code")
	if !ok {
		return invalidValue("totp_code")
	}
	if len(o.d.TOTPEnroll) == 0 {
		return o.toSettings(nil)
	}
	mk := o.e.d.Keys.MasterKey()
	secret, err := mk.Open(o.d.TOTPEnroll, enrollAD(o.t.ID, o.f.ID))
	if err != nil {
		return err
	}
	step, ok := totpMatch(secret, code, o.now)
	if !ok {
		o.status = http.StatusBadRequest
		o.fb.node("totp_code", msgCodeInvalid)
		return nil
	}
	// An identity has at most one authenticator app. The row lock of the identity
	// makes this check safe against a second flow.
	if _, err := o.q.GetIdentityForUpdate(o.ctx, o.t.ID, o.d.IdentityID); err != nil {
		return err
	}
	if ok, err := o.mayWriteCredential(o.d.IdentityID); err != nil || !ok {
		if err != nil {
			return err
		}
		o.status = http.StatusBadRequest
		o.fb.node("totp_code", msgCodeInvalid)
		return nil
	}
	methods, err := o.loadMethods()
	if err != nil {
		return err
	}
	if len(methods.totp) > 0 {
		o.d.TOTPEnroll = nil
		return o.toSettings(nil)
	}
	cid := id.New(id.Credential)
	// The code of the enrollment cannot sign in later: its time step is the last
	// accepted step.
	data, err := json.Marshal(totpData{
		SecretEnc: mk.Seal(secret, credentialAD(o.t.ID, cid)), Algorithm: "SHA1", Digits: 6, Period: totpPeriod, LastStep: step,
	})
	if err != nil {
		return err
	}
	c := &store.Credential{TenantID: o.t.ID, ID: cid, IdentityID: o.d.IdentityID, Type: store.CredentialTOTP, Data: data}
	if err := o.q.CreateCredential(o.ctx, c); err != nil {
		return err
	}
	if err := o.credentialChanged(true, c); err != nil {
		return err
	}
	o.d.TOTPEnroll = nil
	return o.secondFactorAdded(store.CredentialTOTP)
}
