package flow

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/session"
)

// softAuthenticator is a minimal software passkey authenticator for tests. It makes
// ES256 credentials with the attestation format "none".
type softAuthenticator struct {
	rpID       string
	origin     string
	key        *ecdsa.PrivateKey
	credID     []byte
	userHandle []byte
	count      uint32
	// noUV makes assertions without user verification.
	noUV bool
	// transports are the transports of a new credential. The default is internal.
	transports []string
}

var b64 = base64.RawURLEncoding

// cborBytes encodes a CBOR byte string.
func cborBytes(b []byte) []byte {
	switch {
	case len(b) < 24:
		return append([]byte{0x40 | byte(len(b))}, b...)
	case len(b) < 256:
		return append([]byte{0x58, byte(len(b))}, b...)
	default:
		return append([]byte{0x59, byte(len(b) >> 8), byte(len(b))}, b...)
	}
}

// cborText encodes a short CBOR text string.
func cborText(s string) []byte { return append([]byte{0x60 | byte(len(s))}, s...) }

func (a *softAuthenticator) coseKey() []byte {
	x := a.key.X.FillBytes(make([]byte, 32))
	y := a.key.Y.FillBytes(make([]byte, 32))
	out := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21}
	out = append(out, cborBytes(x)...)
	out = append(out, 0x22)
	return append(out, cborBytes(y)...)
}

func (a *softAuthenticator) authData(flags byte, attested bool) []byte {
	h := sha256.Sum256([]byte(a.rpID))
	out := append([]byte{}, h[:]...)
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, a.count)
	if attested {
		out = append(out, make([]byte, 16)...)
		out = binary.BigEndian.AppendUint16(out, uint16(len(a.credID)))
		out = append(out, a.credID...)
		out = append(out, a.coseKey()...)
	}
	return out
}

func (a *softAuthenticator) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": a.origin, "crossOrigin": false})
	return b
}

// create answers creation options with a new credential.
func (a *softAuthenticator) create(t *testing.T, opts map[string]any) map[string]any {
	t.Helper()
	var err error
	if a.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	a.credID = make([]byte, 16)
	_, _ = rand.Read(a.credID)
	if a.userHandle, err = b64.DecodeString(opts["user"].(map[string]any)["id"].(string)); err != nil {
		t.Fatal(err)
	}
	ad := a.authData(0x45, true)
	att := []byte{0xa3}
	att = append(att, cborText("fmt")...)
	att = append(att, cborText("none")...)
	att = append(att, cborText("attStmt")...)
	att = append(att, 0xa0)
	att = append(att, cborText("authData")...)
	att = append(att, cborBytes(ad)...)
	return map[string]any{
		"id": b64.EncodeToString(a.credID), "rawId": b64.EncodeToString(a.credID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(a.clientData("webauthn.create", opts["challenge"].(string))),
			"attestationObject": b64.EncodeToString(att),
			"transports":        a.transportList(),
		},
		"clientExtensionResults": map[string]any{},
	}
}

// get answers request options with an assertion of the credential.
func (a *softAuthenticator) get(t *testing.T, opts map[string]any) map[string]any {
	t.Helper()
	a.count++
	flags := byte(0x05)
	if a.noUV {
		flags = 0x01
	}
	ad := a.authData(flags, false)
	cd := a.clientData("webauthn.get", opts["challenge"].(string))
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"id": b64.EncodeToString(a.credID), "rawId": b64.EncodeToString(a.credID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(cd),
			"authenticatorData": b64.EncodeToString(ad),
			"signature":         b64.EncodeToString(sig),
			"userHandle":        b64.EncodeToString(a.userHandle),
		},
		"clientExtensionResults": map[string]any{},
	}
}

func TestPasskeyEnrollAndSignIn(t *testing.T) {
	h := newHarness(t)
	auth := &softAuthenticator{rpID: "localhost", origin: "http://localhost:8000"}

	// Registration with an email code, then a passkey.
	b := h.browser()
	res := b.start(map[string]any{"type": "registration", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	_, nodes := stepOf(t, res)
	if nodeByName(nodes, "input", "name") == nil || nodeByName(nodes, "passkey", "passkey") != nil {
		t.Fatalf("registration nodes: %s", res.raw)
	}
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "grace@example.com", "name": "Grace", "method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	_, nodes = stepOf(t, res)
	copts := nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)

	// A credential for a different challenge is not valid.
	badOpts := map[string]any{"user": copts["user"], "challenge": b64.EncodeToString([]byte("0123456789abcdef0123"))}
	bad := b.submit(flowID, "passkey_enroll", map[string]any{"passkey": auth.create(t, badOpts)})
	expectStatus(t, bad, http.StatusBadRequest, "")
	_, nodes = stepOf(t, bad)
	if nodeMessageKey(nodes, "passkey", "passkey") != "error.passkey_invalid" {
		t.Fatalf("message: %s", bad.raw)
	}
	copts = nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)

	res = b.submit(flowID, "passkey_enroll", map[string]any{"passkey": auth.create(t, copts)})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" || res.body["result"].(map[string]any)["type"] != "session" {
		t.Fatalf("enroll: %s", res.raw)
	}
	ses := b.do("GET", "/v1/session", nil, nil)
	identityID := ses.body["identity"].(map[string]any)["id"].(string)
	if ses.body["identity"].(map[string]any)["traits"].(map[string]any)["name"] != "Grace" {
		t.Fatalf("traits: %s", ses.raw)
	}
	if string(auth.userHandle) != identityID {
		t.Fatalf("user handle %q, identity %q", auth.userHandle, identityID)
	}
	creds, err := h.s.Q().ListCredentials(context.Background(), h.ten.ID, identityID)
	if err != nil || len(creds) != 1 || creds[0].Type != "passkey" || creds[0].Name != nil {
		t.Fatalf("credentials: %v %v", creds, err)
	}

	// A lock after code guesses stops email codes for the identity, but not the
	// passkey sign-in.
	until := time.Now().Add(15 * time.Minute)
	if err := h.s.Q().LockIdentity(context.Background(), h.ten.ID, identityID, until, "code_guessing"); err != nil {
		t.Fatal(err)
	}
	b3 := h.browser()
	res = b3.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	expectStatus(t, b3.submit(res.body["id"].(string), "identifier", map[string]any{"identifier": "grace@example.com", "method": "email_code"}),
		http.StatusTooManyRequests, "email_code_locked")

	// Sign-in with the passkey in a new browser.
	b2 := h.browser()
	res = b2.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	flowID = res.body["id"].(string)
	_, nodes = stepOf(t, res)
	gopts := nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)

	// A wrong signature is not valid.
	assertion := auth.get(t, gopts)
	assertion["response"].(map[string]any)["signature"] = b64.EncodeToString([]byte("not a signature"))
	bad = b2.submit(flowID, "identifier", map[string]any{"passkey": assertion})
	expectStatus(t, bad, http.StatusBadRequest, "")
	_, nodes = stepOf(t, bad)
	if nodeMessageKey(nodes, "passkey", "passkey") != "error.passkey_invalid" {
		t.Fatalf("message: %s", bad.raw)
	}
	newOpts := nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)
	if newOpts["challenge"] == gopts["challenge"] {
		t.Fatal("the challenge did not change after a failure")
	}
	// The old challenge is not valid now.
	bad = b2.submit(flowID, "identifier", map[string]any{"passkey": auth.get(t, gopts)})
	expectStatus(t, bad, http.StatusBadRequest, "")
	_, nodes = stepOf(t, bad)
	newOpts = nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)

	res = b2.submit(flowID, "identifier", map[string]any{"passkey": auth.get(t, newOpts)})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" || res.body["result"].(map[string]any)["type"] != "session" {
		t.Fatalf("sign-in: %s", res.raw)
	}
	ses = b2.do("GET", "/v1/session", nil, nil)
	expectStatus(t, ses, http.StatusOK, "")
	amr := ses.body["amr"].([]any)
	if len(amr) != 2 || amr[0] != "hwk" || amr[1] != "user" || ses.body["acr"] != session.AAL2 {
		t.Fatalf("session: %s", ses.raw)
	}
	creds, _ = h.s.Q().ListCredentials(context.Background(), h.ten.ID, identityID)
	if creds[0].LastUsedAt == nil {
		t.Fatal("last_used_at is not set")
	}
}

func (a *softAuthenticator) transportList() []string {
	if len(a.transports) == 0 {
		return []string{"internal"}
	}
	return a.transports
}
