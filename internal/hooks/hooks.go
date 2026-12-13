// Package hooks calls the synchronous hooks of a tenant: before_registration,
// after_registration and before_token. Each request has the Standard Webhooks
// signature headers.
package hooks

import (
	"bytes"
	"context"
	"crypto/hmac"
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
	"github.com/oathid/oathid/internal/store"
)

// The hook names.
const (
	BeforeRegistrationHook = "before_registration"
	AfterRegistrationHook  = "after_registration"
	BeforeTokenHook        = "before_token"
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

func (e *ErrDenied) Error() string { return "hook " + e.Hook + " denied the operation: " + e.Message.Key }

// ErrFailed tells that a fail_closed hook failed.
var ErrFailed = errors.New("hooks: a fail_closed hook failed")

// Client calls hooks.
type Client struct {
	mk   *keys.MasterKey
	http *http.Client
}

// New makes a hook client.
func New(mk *keys.MasterKey) *Client {
	return &Client{mk: mk, http: &http.Client{Timeout: 10 * time.Second}}
}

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
	raw, _ := base64.RawURLEncoding.DecodeString(id.Secret(24))
	copy(b, raw)
	return "whsec_" + base64.StdEncoding.EncodeToString(b)
}

// call sends the hook request and decodes the response into out. It returns
// (false, nil) if the hook is not configured.
func (c *Client) call(ctx context.Context, t *store.Tenant, name string, hc *store.HookConfig, body map[string]any, out any) (bool, error) {
	if hc == nil || hc.URL == "" {
		return false, nil
	}
	body["hook"] = name
	body["tenant_id"] = t.ID
	reqID := id.New("hok")
	body["request_id"] = reqID
	body["time"] = time.Now().UTC().Format(time.RFC3339)
	payload, err := json.Marshal(body)
	if err != nil {
		return true, err
	}
	timeout := time.Duration(hc.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hc.URL, bytes.NewReader(payload))
	if err != nil {
		return true, err
	}
	ts := time.Now().Unix()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("webhook-id", reqID)
	req.Header.Set("webhook-timestamp", strconv.FormatInt(ts, 10))
	if hc.Secret != "" {
		sig, err := Sign(hc.Secret, reqID, ts, payload)
		if err != nil {
			return true, err
		}
		req.Header.Set("webhook-signature", sig)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return true, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return true, err
	}
	if resp.StatusCode != http.StatusOK {
		return true, fmt.Errorf("hooks: %s returned status %d", name, resp.StatusCode)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return true, fmt.Errorf("hooks: %s returned a body that is not valid: %w", name, err)
		}
	}
	return true, nil
}

func failOpen(hc *store.HookConfig) bool { return hc != nil && hc.FailurePolicy == "fail_open" }

type decision struct {
	Action              string          `json:"action"`
	Traits              json.RawMessage `json:"traits,omitempty"`
	AccessTokenClaims   map[string]any  `json:"access_token_claims,omitempty"`
	IDTokenClaims       map[string]any  `json:"id_token_claims,omitempty"`
	Message             *Message        `json:"message,omitempty"`
}

// BeforeRegistration calls the before_registration hook. It returns the changed
// traits, or nil if the traits do not change. A deny gives *ErrDenied.
func (c *Client) BeforeRegistration(ctx context.Context, t *store.Tenant, schemaID string, traits json.RawMessage, hctx Context) (json.RawMessage, error) {
	hc := t.Settings.Hooks.BeforeRegistration
	var d decision
	called, err := c.call(ctx, t, BeforeRegistrationHook, hc, map[string]any{
		"traits": traits, "schema_id": schemaID, "context": hctx,
	}, &d)
	if !called {
		return nil, nil
	}
	if err != nil {
		slog.WarnContext(ctx, "hook failed", "hook", BeforeRegistrationHook, "tenant", t.ID, "err", err)
		if failOpen(hc) {
			return nil, nil
		}
		return nil, ErrFailed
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

// AfterRegistration calls the after_registration hook in the background. OathId does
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
		}, nil); err != nil {
			slog.Warn("hook failed", "hook", AfterRegistrationHook, "tenant", t.ID, "err", err)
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
	}, &d)
	if !called {
		return TokenResult{}, nil
	}
	if err != nil {
		slog.WarnContext(ctx, "hook failed", "hook", BeforeTokenHook, "tenant", t.ID, "err", err)
		if failOpen(hc) {
			return TokenResult{}, nil
		}
		return TokenResult{}, ErrFailed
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
