package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/oathid/oathid/internal/flow"
)

var b64 = base64.RawURLEncoding

// s256 returns the PKCE challenge S256 of a verifier (RFC 7636, section 4.2).
func s256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return b64.EncodeToString(sum[:])
}

// pkceVector is a vector of pkce.json.
type pkceVector struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	// VerifierOctets are the random octets of the verifier, in hex, if the
	// verifier is their base64url form.
	VerifierOctets string `json:"verifier_octets,omitempty"`
	CodeVerifier   string `json:"code_verifier"`
	CodeChallenge  string `json:"code_challenge"`
	Method         string `json:"code_challenge_method"`
}

// The example of RFC 7636, appendix B.
const (
	rfc7636Verifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	rfc7636Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

func buildPKCE(*spec) (any, int, error) {
	var out []pkceVector
	for _, c := range pkceCases {
		v := pkceVector{ID: c.id, Description: c.desc, CodeVerifier: c.verifier, Method: "S256"}
		if c.octets != "" {
			raw, err := hex.DecodeString(c.octets)
			if err != nil {
				return nil, 0, fmt.Errorf("%s: %w", c.id, err)
			}
			if b64.EncodeToString(raw) != c.verifier {
				return nil, 0, fmt.Errorf("%s: the verifier is not the base64url form of the octets", c.id)
			}
			v.VerifierOctets = c.octets
		}
		if n := len(c.verifier); n < 43 || n > 128 || !pkceChallengePattern.MatchString(c.verifier) {
			return nil, 0, fmt.Errorf("%s: the verifier is not valid (RFC 7636, section 4.1)", c.id)
		}
		v.CodeChallenge = s256(c.verifier)
		out = append(out, v)
	}
	// The program agrees with the RFC.
	if out[0].CodeVerifier != rfc7636Verifier || out[0].CodeChallenge != rfc7636Challenge {
		return nil, 0, fmt.Errorf("the first vector is not the example of RFC 7636, appendix B")
	}
	return out, len(out), nil
}

// base64urlVector is a vector of base64url.json.
type base64urlVector struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Valid       bool   `json:"valid"`
	// Bytes is the hex form of the bytes. It is empty for an invalid value.
	Bytes     string `json:"bytes"`
	Base64url string `json:"base64url"`
}

func buildBase64url(*spec) (any, int, error) {
	var out []base64urlVector
	for _, c := range base64urlCases {
		v := base64urlVector{ID: c.id, Description: c.desc, Valid: c.invalid == ""}
		if c.invalid != "" {
			if _, err := b64.DecodeString(c.invalid); err == nil {
				return nil, 0, fmt.Errorf("%s: %q is valid base64url", c.id, c.invalid)
			}
			v.Base64url = c.invalid
		} else {
			raw, err := hex.DecodeString(c.hex)
			if err != nil {
				return nil, 0, fmt.Errorf("%s: %w", c.id, err)
			}
			v.Bytes, v.Base64url = c.hex, b64.EncodeToString(raw)
		}
		out = append(out, v)
	}
	return out, len(out), nil
}

// binaryMember is one base64url member of a WebAuthn object and its bytes in hex.
type binaryMember struct {
	Pointer string `json:"pointer"`
	Bytes   string `json:"bytes"`
}

// webauthnVector is a vector of webauthn.json.
type webauthnVector struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	// Kind is creation_options, request_options, registration or assertion.
	Kind string `json:"kind"`
	// JSON is the JSON form: the options of a passkey node, or the value of a
	// submit (PublicKeyCredential.toJSON()).
	JSON any `json:"json"`
	// Binary gives the bytes of each base64url member of JSON.
	Binary []binaryMember `json:"binary"`
}

// binaryOf returns the bytes of the base64url string at each pointer of doc.
func binaryOf(doc any, pointers []string) ([]binaryMember, error) {
	var out []binaryMember
	for _, p := range pointers {
		v, err := resolve(doc, p)
		if err != nil {
			return nil, err
		}
		sv, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("no string at %s", p)
		}
		raw, err := b64.DecodeString(sv)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		out = append(out, binaryMember{Pointer: p, Bytes: hex.EncodeToString(raw)})
	}
	return out, nil
}

// optionPointers returns the pointers of the binary members of passkey options.
func optionPointers(doc any) []string {
	m, _ := doc.(map[string]any)
	out := []string{"/challenge"}
	if u, ok := m["user"].(map[string]any); ok {
		if _, ok := u["id"]; ok {
			out = append(out, "/user/id")
		}
	}
	for _, list := range []string{"allowCredentials", "excludeCredentials"} {
		items, _ := m[list].([]any)
		for i := range items {
			out = append(out, fmt.Sprintf("/%s/%d/id", list, i))
		}
	}
	return out
}

func buildWebAuthn(*spec) (any, int, error) {
	samples, err := flow.ContractSamples()
	if err != nil {
		return nil, 0, err
	}
	bodies := map[string]any{}
	for _, c := range samples {
		if bodies[c.ID], err = decode(c.Flow); err != nil {
			return nil, 0, err
		}
	}
	var out []webauthnVector
	for _, c := range optionCases {
		body, ok := bodies[c.sample]
		if !ok {
			return nil, 0, fmt.Errorf("%s: no sample %s", c.id, c.sample)
		}
		n := passkeyNode(body, c.node)
		if n == nil {
			return nil, 0, fmt.Errorf("%s: the sample %s has no passkey node %s", c.id, c.sample, c.node)
		}
		opts := n["options"]
		kind := "request_options"
		if n["ceremony"] == "create" {
			kind = "creation_options"
		}
		bin, err := binaryOf(opts, optionPointers(opts))
		if err != nil {
			return nil, 0, fmt.Errorf("%s: %w", c.id, err)
		}
		// The WebAuthn library of the server reads the same bytes.
		text, err := json.Marshal(opts)
		if err != nil {
			return nil, 0, err
		}
		var challenge []byte
		if kind == "creation_options" {
			var o protocol.PublicKeyCredentialCreationOptions
			if err := json.Unmarshal(text, &o); err != nil {
				return nil, 0, fmt.Errorf("%s: %w", c.id, err)
			}
			challenge = o.Challenge
		} else {
			var o protocol.PublicKeyCredentialRequestOptions
			if err := json.Unmarshal(text, &o); err != nil {
				return nil, 0, fmt.Errorf("%s: %w", c.id, err)
			}
			challenge = o.Challenge
		}
		if hex.EncodeToString(challenge) != bin[0].Bytes {
			return nil, 0, fmt.Errorf("%s: the challenge of the server library is different", c.id)
		}
		out = append(out, webauthnVector{ID: c.id, Description: c.desc, Kind: kind, JSON: opts, Binary: bin})
	}
	for _, c := range credentialCases {
		v, err := c.vector()
		if err != nil {
			return nil, 0, fmt.Errorf("%s: %w", c.id, err)
		}
		out = append(out, v)
	}
	return out, len(out), nil
}

// passkeyNode returns the passkey node with the name in the flow body, or nil.
func passkeyNode(body any, name string) map[string]any {
	nodes, _ := resolve(body, "/step/nodes")
	list, _ := nodes.([]any)
	for _, raw := range list {
		if n, ok := raw.(map[string]any); ok && n["type"] == "passkey" && n["name"] == name {
			return n
		}
	}
	return nil
}

// vector makes the JSON form of the credential and checks it with the WebAuthn
// library of the server.
func (c credentialCase) vector() (webauthnVector, error) {
	parts := map[string][]byte{"clientDataJSON": []byte(c.clientData)}
	hexParts := map[string]string{"rawId": c.rawID}
	if c.kind == "registration" {
		hexParts["attestationObject"] = c.attestationObject
	} else {
		hexParts["authenticatorData"], hexParts["signature"], hexParts["userHandle"] = c.authenticatorData, c.signature, c.userHandle
	}
	for name, h := range hexParts {
		raw, err := hex.DecodeString(h)
		if err != nil || len(raw) == 0 {
			return webauthnVector{}, fmt.Errorf("%s: no bytes or not hex", name)
		}
		parts[name] = raw
	}
	if !json.Valid(parts["clientDataJSON"]) {
		return webauthnVector{}, fmt.Errorf("clientDataJSON is not JSON")
	}
	resp := map[string]any{"clientDataJSON": b64.EncodeToString(parts["clientDataJSON"])}
	pointers := []string{"/rawId", "/response/clientDataJSON"}
	switch c.kind {
	case "registration":
		resp["attestationObject"] = b64.EncodeToString(parts["attestationObject"])
		resp["transports"] = c.transports
		pointers = append(pointers, "/response/attestationObject")
	case "assertion":
		for _, k := range []string{"authenticatorData", "signature", "userHandle"} {
			resp[k] = b64.EncodeToString(parts[k])
			pointers = append(pointers, "/response/"+k)
		}
	default:
		return webauthnVector{}, fmt.Errorf("unknown kind %q", c.kind)
	}
	id := b64.EncodeToString(parts["rawId"])
	doc := map[string]any{
		"id": id, "rawId": id, "type": "public-key", "authenticatorAttachment": "platform",
		"response": resp, "clientExtensionResults": map[string]any{},
	}
	text, err := json.Marshal(doc)
	if err != nil {
		return webauthnVector{}, err
	}
	// The member names and the encoding agree with the WebAuthn library of the
	// server: it reads each part back.
	got := map[string][]byte{}
	if c.kind == "registration" {
		var r protocol.CredentialCreationResponse
		if err := json.Unmarshal(text, &r); err != nil {
			return webauthnVector{}, err
		}
		got["rawId"], got["clientDataJSON"], got["attestationObject"] = r.RawID, r.AttestationResponse.ClientDataJSON, r.AttestationResponse.AttestationObject
	} else {
		var r protocol.CredentialAssertionResponse
		if err := json.Unmarshal(text, &r); err != nil {
			return webauthnVector{}, err
		}
		got["rawId"], got["clientDataJSON"] = r.RawID, r.AssertionResponse.ClientDataJSON
		got["authenticatorData"], got["signature"], got["userHandle"] = r.AssertionResponse.AuthenticatorData, r.AssertionResponse.Signature, r.AssertionResponse.UserHandle
	}
	for name, want := range parts {
		if !bytes.Equal(got[name], want) {
			return webauthnVector{}, fmt.Errorf("the WebAuthn library of the server reads a different %s", name)
		}
	}
	var docAny any
	if docAny, err = decode(text); err != nil {
		return webauthnVector{}, err
	}
	bin, err := binaryOf(docAny, pointers)
	if err != nil {
		return webauthnVector{}, err
	}
	return webauthnVector{ID: c.id, Description: c.desc, Kind: c.kind, JSON: docAny, Binary: bin}, nil
}
