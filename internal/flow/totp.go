package flow

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image/png"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/oathid/oathid/internal/store"
)

// The TOTP parameters (RFC 6238): a secret of 160 bits, HMAC-SHA1, 6 digits and a
// time step of 30 seconds. A check accepts one time step of skew.
const (
	totpSecretSize = 20
	totpPeriod     = 30
	totpSkew       = 1
	totpImageSize  = 256
)

// totpData is the data of a TOTP credential. The secret is encrypted with the master
// key. LastStep is the time step of the last accepted code: a code of that step or
// of an earlier step is a replay (RFC 6238, section 5.2).
type totpData struct {
	SecretEnc []byte `json:"secret_enc"`
	Algorithm string `json:"algorithm"`
	Digits    int    `json:"digits"`
	Period    int    `json:"period"`
	LastStep  int64  `json:"last_step"`
}

// totpView is the data of the totp_enroll step for one render. The flow does not
// store it.
type totpView struct {
	src    string
	secret string
}

var totpOpts = totp.ValidateOpts{Period: totpPeriod, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}

// b32 is the base32 form of a TOTP secret, without padding.
var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// newTOTPSecret returns a new random TOTP secret.
func newTOTPSecret() ([]byte, error) {
	s := make([]byte, totpSecretSize)
	if _, err := rand.Read(s); err != nil {
		return nil, err
	}
	return s, nil
}

// credentialAD is the additional data of the encrypted secret of a credential.
func credentialAD(tenantID, credentialID string) string {
	return tenantID + ":" + credentialID + ":totp"
}

// enrollAD is the additional data of the encrypted secret of a totp_enroll step.
func enrollAD(tenantID, flowID string) string {
	return tenantID + ":" + flowID + ":totp_enroll"
}

// totpMatch returns the time step of the code in the skew window around now, or
// false. It compares each candidate code in constant time.
func totpMatch(secret []byte, code string, now time.Time) (int64, bool) {
	if !validCode(code) {
		return 0, false
	}
	key := b32.EncodeToString(secret)
	cur := now.Unix() / totpPeriod
	var found int64
	ok := false
	for step := cur - totpSkew; step <= cur+totpSkew; step++ {
		want, err := totp.GenerateCodeCustom(key, time.Unix(step*totpPeriod, 0), totpOpts)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			found, ok = step, true
		}
	}
	return found, ok
}

// checkTOTP does a check of a TOTP code against the TOTP credentials of the
// identity. It locks each credential row (SELECT ... FOR UPDATE), refuses a code of
// the last accepted time step or of an earlier step, and records the time step of
// an accepted code in the same transaction.
func (o *op) checkTOTP(code string) (bool, error) {
	creds, err := o.q.ListCredentials(o.ctx, o.t.ID, o.d.IdentityID)
	if err != nil {
		return false, err
	}
	for _, c := range creds {
		if c.Type != store.CredentialTOTP {
			continue
		}
		c, err := o.q.GetCredentialForUpdate(o.ctx, o.t.ID, o.d.IdentityID, c.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return false, err
		}
		var td totpData
		if err := json.Unmarshal(c.Data, &td); err != nil {
			return false, err
		}
		secret, err := o.e.d.Keys.MasterKey().Open(td.SecretEnc, credentialAD(o.t.ID, c.ID))
		if err != nil {
			return false, err
		}
		step, ok := totpMatch(secret, code, o.now)
		if !ok || step <= td.LastStep {
			continue
		}
		td.LastStep = step
		data, err := json.Marshal(td)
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

// totpImage returns the QR code of the key URI of the secret as a data URL of a PNG
// image, and the secret in base32.
func totpImage(t *store.Tenant, account string, secret []byte) (string, string, error) {
	issuer := t.Name
	if issuer == "" {
		issuer = "OathID"
	}
	if account == "" {
		account = issuer
	}
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer: issuer, AccountName: account, Period: totpPeriod, SecretSize: totpSecretSize, Secret: secret,
		Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil {
		return "", "", err
	}
	img, err := key.Image(totpImageSize, totpImageSize)
	if err != nil {
		return "", "", err
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return "", "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()), key.Secret(), nil
}
