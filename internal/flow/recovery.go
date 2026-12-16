package flow

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/store"
)

// The recovery codes: 10 codes of 80 bits, each 16 base32 characters in the form
// xxxx-xxxx-xxxx-xxxx.
const (
	recoveryCodeCount = 10
	recoveryCodeBytes = 10
)

// recoveryEncoding is base32 (RFC 4648) with the lowercase alphabet.
var recoveryEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// recoveryEntry is one recovery code in the credential: only the hash, and the time
// of the use.
type recoveryEntry struct {
	Hash   []byte     `json:"hash"`
	UsedAt *time.Time `json:"used_at,omitempty"`
}

// recoveryData is the data of a recovery_codes credential.
type recoveryData struct {
	Codes []recoveryEntry `json:"codes"`
}

// left returns the number of unused codes.
func (r *recoveryData) left() int {
	n := 0
	for _, c := range r.Codes {
		if c.UsedAt == nil {
			n++
		}
	}
	return n
}

// recoveryLeft returns the number of unused codes of a recovery_codes credential.
func recoveryLeft(c *store.Credential) int {
	var r recoveryData
	if json.Unmarshal(c.Data, &r) != nil {
		return 0
	}
	return r.left()
}

// recoveryHash returns the hash of a normalized recovery code. The tenant ID and the
// identity ID separate the domains: the same code of a different identity has a
// different hash.
func recoveryHash(tenantID, identityID, code string) []byte {
	h := sha256.Sum256([]byte("oathid-recovery-code\x00" + tenantID + "\x00" + identityID + "\x00" + code))
	return h[:]
}

// normalizeRecoveryCode returns the code without separators and in lowercase. ok is
// false if the code does not have the syntax of a recovery code.
func normalizeRecoveryCode(v string) (string, bool) {
	v = strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(v))
	if len(v) != 16 {
		return "", false
	}
	if _, err := recoveryEncoding.DecodeString(v); err != nil {
		return "", false
	}
	return v, true
}

// newRecoveryCodes returns new random codes in the form xxxx-xxxx-xxxx-xxxx.
func newRecoveryCodes() ([]string, error) {
	out := make([]string, 0, recoveryCodeCount)
	for range recoveryCodeCount {
		b := make([]byte, recoveryCodeBytes)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		s := recoveryEncoding.EncodeToString(b)
		out = append(out, s[0:4]+"-"+s[4:8]+"-"+s[8:12]+"-"+s[12:16])
	}
	return out, nil
}

// makeRecoveryCodes makes a new set of recovery codes. The new set makes the
// previous set invalid. The credential holds only the hashes. Only the response of
// this submit shows the codes: the flow data does not store them.
func (o *op) makeRecoveryCodes() error {
	codes, err := newRecoveryCodes()
	if err != nil {
		return err
	}
	if _, err := o.q.GetIdentityForUpdate(o.ctx, o.t.ID, o.d.IdentityID); err != nil {
		return err
	}
	if ok, err := o.mayWriteCredential(o.d.IdentityID); err != nil || !ok {
		if err != nil {
			return err
		}
		return invalidValue("action")
	}
	creds, err := o.q.ListCredentials(o.ctx, o.t.ID, o.d.IdentityID)
	if err != nil {
		return err
	}
	for _, c := range creds {
		if c.Type != store.CredentialRecoveryCodes {
			continue
		}
		if err := o.q.DeleteCredential(o.ctx, o.t.ID, o.d.IdentityID, c.ID); err != nil {
			return err
		}
		if err := o.credentialChanged(false, c); err != nil {
			return err
		}
	}
	var r recoveryData
	for _, code := range codes {
		norm, _ := normalizeRecoveryCode(code)
		r.Codes = append(r.Codes, recoveryEntry{Hash: recoveryHash(o.t.ID, o.d.IdentityID, norm)})
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	c := &store.Credential{TenantID: o.t.ID, ID: id.New(id.Credential), IdentityID: o.d.IdentityID,
		Type: store.CredentialRecoveryCodes, Data: data}
	if err := o.q.CreateCredential(o.ctx, c); err != nil {
		return err
	}
	if err := o.credentialChanged(true, c); err != nil {
		return err
	}
	o.d.newCodes = codes
	next := stepRecoveryCodes
	o.f.Step = &next
	o.dirty = true
	return nil
}

// checkRecoveryCode does a check of a recovery code of the identity. It compares the
// hash with each unused code in constant time. Only a match locks the credential row:
// the function then compares again with the lock and marks the code used in the
// same transaction. Thus an incorrect code costs the same database work for an
// identity with codes, an identity without codes and an unknown identifier (the
// recovery flow).
func (o *op) checkRecoveryCode(v string) (bool, error) {
	norm, ok := normalizeRecoveryCode(v)
	if !ok {
		return false, nil
	}
	creds, err := o.q.ListCredentials(o.ctx, o.t.ID, o.d.IdentityID)
	if err != nil {
		return false, err
	}
	want := recoveryHash(o.t.ID, o.d.IdentityID, norm)
	for _, c := range creds {
		if c.Type != store.CredentialRecoveryCodes {
			continue
		}
		if _, match, err := unusedRecoveryCode(c.Data, want); err != nil || match < 0 {
			if err != nil {
				return false, err
			}
			continue
		}
		c, err := o.q.GetCredentialForUpdate(o.ctx, o.t.ID, o.d.IdentityID, c.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return false, err
		}
		// A parallel submit can use the code before the lock.
		r, match, err := unusedRecoveryCode(c.Data, want)
		if err != nil {
			return false, err
		}
		if match < 0 {
			continue
		}
		now := o.now
		r.Codes[match].UsedAt = &now
		data, err := json.Marshal(r)
		if err != nil {
			return false, err
		}
		if err := o.q.UpdateCredentialUse(o.ctx, o.t.ID, c.ID, data, o.now); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

// unusedRecoveryCode decodes the data of a recovery_codes credential and returns the
// index of the unused code with the hash want, or -1. It compares each code in
// constant time.
func unusedRecoveryCode(data, want []byte) (recoveryData, int, error) {
	var r recoveryData
	if err := json.Unmarshal(data, &r); err != nil {
		return r, -1, err
	}
	match := -1
	for i, e := range r.Codes {
		if subtle.ConstantTimeCompare(e.Hash, want) == 1 && e.UsedAt == nil {
			match = i
		}
	}
	return r, match, nil
}

// recoveryFactor does a check of a recovery code at the recovery_code step.
// Incorrect codes count for each identity in the risk engine.
func (o *op) recoveryFactor(code string) error {
	in := o.riskInput()
	until, err := o.e.d.Risk.FactorBlocked(o.ctx, o.q, o.t, in, risk.CauseRecoveryGuessing)
	if err != nil {
		return err
	}
	if until != nil {
		o.problem = o.rateLimited(until)
		return nil
	}
	ok, err := o.checkRecoveryCode(code)
	if err != nil {
		return err
	}
	if !ok {
		until, err := o.e.d.Risk.FactorFailure(o.ctx, o.q, o.t, in, risk.CauseRecoveryGuessing)
		if err != nil {
			return err
		}
		if until != nil {
			o.problem = o.rateLimited(until)
			return nil
		}
		o.status = http.StatusBadRequest
		o.fb.node("recovery_code", msgCodeInvalid)
		return nil
	}
	o.addFactor(methodRecoveryCode, []string{"otp"}, false)
	return o.factorDone()
}
