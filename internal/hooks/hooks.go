// Package hooks calls the synchronous hooks of a tenant: before_registration,
// after_registration, before_token and migrate_credential. Each request has the
// Standard Webhooks signature headers. Each hook of each tenant has a circuit breaker.
// When the breaker is open, the failure policy of the hook applies immediately,
// without a call.
package hooks

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/outbound"
	"github.com/oathid/oathid/internal/store"
)

// The hook names.
const (
	BeforeRegistrationHook = "before_registration"
	AfterRegistrationHook  = "after_registration"
	BeforeTokenHook        = "before_token"
	MigrateCredentialHook  = "migrate_credential"
)

// Context is the context of a hook call.
type Context struct {
	FlowID    string `json:"flow_id,omitempty"`
	FlowType  string `json:"flow_type,omitempty"`
	ClientID  string `json:"client_id,omitempty"`
	IPAddress string `json:"ip_address,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
}

// Message is the message of a deny decision.
type Message struct {
	Key  string `json:"key"`
	Text string `json:"text,omitempty"`
}

// ErrDenied is the error of a hook that stopped the operation. Its message is for the
// person.
type ErrDenied struct {
	Hook    string
	Message Message
}

func (e *ErrDenied) Error() string {
	return "hook " + e.Hook + " denied the operation: " + e.Message.Key
}

// ErrFailed tells that a fail_closed hook has a failure, or that its circuit breaker
// is open.
var ErrFailed = errors.New("hooks: a fail_closed hook failed")

// Client calls hooks. Each hook of each tenant has a circuit breaker in the client.
type Client struct {
	mk       *keys.MasterKey
	http     *http.Client
	breakers *breakers
	// dev is the dev role: the migrate_credential hook can then use an http URL.
	dev bool
	// directories gives the directory module of a tenant for a
	// migrate_credential hook with the module directory.
	directories Directories
}

// New makes a hook client. Its calls apply the outbound rule of the policy (package
// outbound).
func New(mk *keys.MasterKey, policy *outbound.Policy) *Client {
	return &Client{mk: mk, http: OutboundClient(policy, 10*time.Second), breakers: newBreakers(time.Now)}
}

// SetDev sets the dev role. In the dev role, the migrate_credential hook can use an
// http URL, for local tests. Call it before the first hook call.
func (c *Client) SetDev(dev bool) { c.dev = dev }

// Sign returns the Standard Webhooks signature of a message with a secret
// ("whsec_" and Base64).
func Sign(secret, msgID string, ts int64, body []byte) (string, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil {
		return "", fmt.Errorf("hooks: the secret is not valid Base64: %w", err)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(msgID + "." + strconv.FormatInt(ts, 10) + "."))
	mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil)), nil
}

// NewSecret returns a new Standard Webhooks secret.
func NewSecret() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "whsec_" + base64.StdEncoding.EncodeToString(b)
}

// call sends the hook request through the circuit breaker of the hook, and decodes
// the response into out. It returns (false, nil) if the hook is not configured. If
// the breaker is open, it returns errOpen immediately and does not call the hook.
// check, if not nil, does a check of the decoded response. Its error is a failure of
// the call, and the breaker counts it.
func (c *Client) call(ctx context.Context, t *store.Tenant, name string, hc *store.HookConfig, body map[string]any, out *decision, check func() error) (bool, error) {
	if hc == nil || hc.URL == "" {
		return false, nil
	}
	ok, trial := c.breakers.allow(t.ID, name)
	if !ok {
		return true, errOpen
	}
	err := c.send(ctx, t, name, hc, body, out)
	if err == nil && check != nil {
		if err = check(); err != nil {
			err = fmt.Errorf("hooks: %s: %w", name, err)
		}
	}
	c.breakers.done(t.ID, name, trial, outcomeOf(ctx, err))
	return true, err
}

// send sends the hook request and decodes the response into out. It gives an error
// for these items:
//   - A timeout or a transport error
//   - A status other than 200
//   - A request that OathID cannot sign
//   - A response body that is not valid or does not agree with the schema of the hook
//
// A response with status 200 and the action deny that does not agree with the schema
// gives errDenyNotValid, for a hook with the action deny (hasDeny). The result is then
// a deny. outcomeOf tells which errors the breaker counts as failures.
func (c *Client) send(ctx context.Context, t *store.Tenant, name string, hc *store.HookConfig, body map[string]any, out *decision) error {
	body["hook"] = name
	body["tenant_id"] = t.ID
	reqID := id.New("hok")
	body["request_id"] = reqID
	body["time"] = time.Now().UTC().Format(time.RFC3339)
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	timeout := time.Duration(hc.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hc.URL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	ts := time.Now().Unix()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("webhook-id", reqID)
	req.Header.Set("webhook-timestamp", strconv.FormatInt(ts, 10))
	if hc.Secret != "" {
		sig, err := Sign(hc.Secret, reqID, ts, payload)
		if err != nil {
			return err
		}
		req.Header.Set("webhook-signature", sig)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("hooks: %s returned status %d", name, resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	err = validateResponse(name, data)
	if err == nil {
		if *out, err = decodeDecision(name, data); err != nil {
			err = errDecode
		}
	}
	if err != nil {
		if hasDeny(name) && isDeny(data) {
			return fmt.Errorf("hooks: %s: %w", name, errDenyNotValid)
		}
		return fmt.Errorf("hooks: %s: %w", name, err)
	}
	return nil
}

func failOpen(hc *store.HookConfig) bool { return hc != nil && hc.FailurePolicy == "fail_open" }

// deniedAfterFailure tells if the failure of a call is a response with the action
// deny. Then the result is a deny with the default message, for the two failure
// policies.
func deniedAfterFailure(err error) bool { return errors.Is(err, errDenyNotValid) }

// logFailure logs a failed hook call, a call that an open breaker stopped, and a deny
// that does not agree with the schema. The log line does not contain the body.
func logFailure(ctx context.Context, name, tenantID string, err error) {
	if errors.Is(err, errOpen) {
		slog.WarnContext(ctx, "hook not called: the circuit breaker is open", "hook", name, "tenant", tenantID)
		return
	}
	if errors.Is(err, errDenyNotValid) {
		slog.WarnContext(ctx, "hook deny does not agree with the schema: OathID denies with the default message", "hook", name, "tenant", tenantID)
		return
	}
	slog.WarnContext(ctx, "hook failed", "hook", name, "tenant", tenantID, "err", err)
}

// decision is the result of a hook.
type decision struct {
	Action            string
	Traits            json.RawMessage
	AccessTokenClaims map[string]any
	IDTokenClaims     map[string]any
	Message           *Message
	// Identity is the identity of a migrate_credential result, or nil.
	Identity *migratedIdentity
}

// migratedIdentity is the member identity of a migrate_credential result.
type migratedIdentity struct {
	Traits      json.RawMessage
	Identifiers []migratedIdentifier
}

// migratedIdentifier is an identifier of a migrate_credential result.
type migratedIdentifier struct {
	Type     string
	Value    string
	Verified bool
}

// decodeDecision decodes a response body that agrees with the schema of the hook. It
// reads each member by its exact name, as the schema does. The decoder of
// encoding/json also accepts a name with different letter case, for example ACTION in
// place of action.
func decodeDecision(name string, data []byte) (decision, error) {
	if name == MigrateCredentialHook {
		return decodeMigrate(data)
	}
	var d decision
	var msg json.RawMessage
	err := decodeMembers(data, map[string]any{
		"action": &d.Action, "traits": &d.Traits, "access_token_claims": &d.AccessTokenClaims,
		"id_token_claims": &d.IDTokenClaims, "message": &msg,
	})
	if err != nil {
		return decision{}, err
	}
	if len(msg) > 0 && string(msg) != "null" {
		d.Message = &Message{}
		if err := decodeMembers(msg, map[string]any{"key": &d.Message.Key, "text": &d.Message.Text}); err != nil {
			return decision{}, err
		}
	}
	return d, nil
}

// decodeMigrate decodes a migrate_credential result. It reads only the members of the
// schema of the hook, by their exact names.
func decodeMigrate(data []byte) (decision, error) {
	var d decision
	var ident json.RawMessage
	if err := decodeMembers(data, map[string]any{"action": &d.Action, "identity": &ident}); err != nil {
		return decision{}, err
	}
	if len(ident) == 0 || string(ident) == "null" {
		return d, nil
	}
	mi := &migratedIdentity{}
	var items []json.RawMessage
	if err := decodeMembers(ident, map[string]any{"traits": &mi.Traits, "identifiers": &items}); err != nil {
		return decision{}, err
	}
	for _, raw := range items {
		var v migratedIdentifier
		if err := decodeMembers(raw, map[string]any{"type": &v.Type, "value": &v.Value, "verified": &v.Verified}); err != nil {
			return decision{}, err
		}
		mi.Identifiers = append(mi.Identifiers, v)
	}
	d.Identity = mi
	return d, nil
}

// decodeMembers decodes the members of a JSON object with the exact names into their
// destinations. It ignores the other members.
func decodeMembers(data []byte, dst map[string]any) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	for name, v := range dst {
		if raw, ok := m[name]; ok {
			if err := json.Unmarshal(raw, v); err != nil {
				return err
			}
		}
	}
	return nil
}

// BeforeRegistration calls the before_registration hook. It returns the changed
// traits, or nil if the traits do not change. A deny gives *ErrDenied.
func (c *Client) BeforeRegistration(ctx context.Context, t *store.Tenant, schemaID string, traits json.RawMessage, hctx Context) (json.RawMessage, error) {
	hc := t.Settings.Hooks.BeforeRegistration
	var d decision
	called, err := c.call(ctx, t, BeforeRegistrationHook, hc, map[string]any{
		"traits": traits, "schema_id": schemaID, "context": hctx,
	}, &d, nil)
	if !called {
		return nil, nil
	}
	if err != nil {
		logFailure(ctx, BeforeRegistrationHook, t.ID, err)
		switch {
		case deniedAfterFailure(err):
			d = decision{Action: "deny"}
		case failOpen(hc):
			return nil, nil
		default:
			return nil, ErrFailed
		}
	}
	if d.Action == "deny" {
		m := Message{Key: "error.registration_denied", Text: "The registration is not permitted."}
		if d.Message != nil && d.Message.Key != "" {
			m = *d.Message
		}
		return nil, &ErrDenied{Hook: BeforeRegistrationHook, Message: m}
	}
	if len(d.Traits) > 0 && string(d.Traits) != "null" {
		return d.Traits, nil
	}
	return nil, nil
}

// AfterRegistration calls the after_registration hook in the background. OathID does
// not wait for the result.
func (c *Client) AfterRegistration(t *store.Tenant, identityID string, traits json.RawMessage, hctx Context) {
	hc := t.Settings.Hooks.AfterRegistration
	if hc == nil || hc.URL == "" {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if _, err := c.call(ctx, t, AfterRegistrationHook, hc, map[string]any{
			"identity": map[string]any{"id": identityID, "traits": traits}, "context": hctx,
		}, nil, nil); err != nil {
			logFailure(ctx, AfterRegistrationHook, t.ID, err)
		}
	}()
}

// TokenRequest is the body of a before_token call.
type TokenRequest struct {
	GrantType string
	ClientID  string
	Subject   string
	SessionID string
	Scopes    []string
	Claims    map[string]any
}

// TokenResult holds the claims that the hook adds.
type TokenResult struct {
	AccessTokenClaims map[string]any
	IDTokenClaims     map[string]any
}

// BeforeToken calls the before_token hook. A deny gives *ErrDenied. If the hook is not
// configured, the result is empty.
func (c *Client) BeforeToken(ctx context.Context, t *store.Tenant, r TokenRequest) (TokenResult, error) {
	hc := t.Settings.Hooks.BeforeToken
	var d decision
	var subject, sid any
	if r.Subject != "" {
		subject = r.Subject
	}
	if r.SessionID != "" {
		sid = r.SessionID
	}
	called, err := c.call(ctx, t, BeforeTokenHook, hc, map[string]any{
		"grant_type": r.GrantType, "client_id": r.ClientID, "subject": subject, "session_id": sid,
		"scopes": r.Scopes, "claims": r.Claims,
	}, &d, nil)
	if !called {
		return TokenResult{}, nil
	}
	if err != nil {
		logFailure(ctx, BeforeTokenHook, t.ID, err)
		switch {
		case deniedAfterFailure(err):
			d = decision{Action: "deny"}
		case failOpen(hc):
			return TokenResult{}, nil
		default:
			return TokenResult{}, ErrFailed
		}
	}
	if d.Action == "deny" {
		m := Message{Key: "error.token_denied", Text: "The token issue is not permitted."}
		if d.Message != nil && d.Message.Key != "" {
			m = *d.Message
		}
		return TokenResult{}, &ErrDenied{Hook: BeforeTokenHook, Message: m}
	}
	return TokenResult{AccessTokenClaims: strip(d.AccessTokenClaims), IDTokenClaims: strip(d.IDTokenClaims)}, nil
}

var registered = map[string]bool{
	"iss": true, "sub": true, "aud": true, "exp": true, "iat": true, "nbf": true, "jti": true, "client_id": true,
	"scope": true, "auth_time": true, "acr": true, "amr": true, "sid": true, "nonce": true, "azp": true,
	"at_hash": true, "c_hash": true,
}

// strip removes the registered claims, which a hook cannot change.
func strip(m map[string]any) map[string]any {
	for k := range m {
		if registered[k] {
			delete(m, k)
		}
	}
	return m
}
