package hooks

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/outbound"
	"github.com/oathid/oathid/internal/store"
)

// The test vector of the Standard Webhooks specification.
func TestSignStandardWebhooksVector(t *testing.T) {
	got, err := Sign("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", "msg_p5jXN8AQM9LWM0D4loKWxJek", 1614265330, []byte(`{"test": 2432232314}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="; got != want {
		t.Fatalf("signature %s, want %s", got, want)
	}
}

func tenantWith(h store.HookSettings) *store.Tenant {
	return &store.Tenant{ID: "ten_1", Settings: store.TenantSettings{Hooks: h}}
}

func TestBeforeRegistration(t *testing.T) {
	secret := NewSecret()
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts, _ := strconv.ParseInt(r.Header.Get("webhook-timestamp"), 10, 64)
		want, _ := Sign(secret, r.Header.Get("webhook-id"), ts, body)
		if r.Header.Get("webhook-signature") != want {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.Unmarshal(body, &gotBody)
		traits := gotBody["traits"].(map[string]any)
		if traits["email"] == "blocked@example.com" {
			_, _ = w.Write([]byte(`{"action":"deny","message":{"key":"error.custom","text":"No."}}`))
			return
		}
		_, _ = w.Write([]byte(`{"action":"allow","traits":{"email":"ada@example.com","name":"Ada"}}`))
	}))
	defer srv.Close()
	c := New(nil, testPolicy)
	tn := tenantWith(store.HookSettings{BeforeRegistration: &store.HookConfig{URL: srv.URL, Secret: secret}})
	traits, err := c.BeforeRegistration(context.Background(), tn, "sch_default", []byte(`{"email":"ada@example.com"}`), Context{FlowID: "flw_1"})
	if err != nil {
		t.Fatal(err)
	}
	if string(traits) != `{"email":"ada@example.com","name":"Ada"}` || gotBody["hook"] != "before_registration" || gotBody["tenant_id"] != "ten_1" {
		t.Fatalf("traits %s body %v", traits, gotBody)
	}
	_, err = c.BeforeRegistration(context.Background(), tn, "sch_default", []byte(`{"email":"blocked@example.com"}`), Context{})
	var denied *ErrDenied
	if !errors.As(err, &denied) || denied.Message.Key != "error.custom" {
		t.Fatalf("err %v", err)
	}
	// No hook: no change.
	traits, err = c.BeforeRegistration(context.Background(), tenantWith(store.HookSettings{}), "sch_default", []byte(`{}`), Context{})
	if err != nil || traits != nil {
		t.Fatalf("traits %s err %v", traits, err)
	}
}

func TestFailurePolicy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
	}))
	defer srv.Close()
	c := New(nil, testPolicy)
	closed := tenantWith(store.HookSettings{BeforeToken: &store.HookConfig{URL: srv.URL, TimeoutMS: 100}})
	if _, err := c.BeforeToken(context.Background(), closed, TokenRequest{GrantType: "client_credentials"}); !errors.Is(err, ErrFailed) {
		t.Fatalf("fail_closed: err %v", err)
	}
	open := tenantWith(store.HookSettings{BeforeToken: &store.HookConfig{URL: srv.URL, TimeoutMS: 100, FailurePolicy: "fail_open"}})
	if _, err := c.BeforeToken(context.Background(), open, TokenRequest{GrantType: "client_credentials"}); err != nil {
		t.Fatalf("fail_open: err %v", err)
	}
}

func TestBeforeTokenStripsRegisteredClaims(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"action":"allow","access_token_claims":{"sub":"evil","tier":"gold"}}`))
	}))
	defer srv.Close()
	c := New(nil, testPolicy)
	tn := tenantWith(store.HookSettings{BeforeToken: &store.HookConfig{URL: srv.URL}})
	res, err := c.BeforeToken(context.Background(), tn, TokenRequest{GrantType: "authorization_code"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := res.AccessTokenClaims["sub"]; ok || res.AccessTokenClaims["tier"] != "gold" {
		t.Fatalf("claims %v", res.AccessTokenClaims)
	}
}

func TestOutboundClientRefusesMetadataAndRedirects(t *testing.T) {
	c := OutboundClient(testPolicy, 2*time.Second)
	// The dialer control, without a connection: a failure on a runner of a cloud
	// does not reach its metadata service.
	if err := testPolicy.Dialer(0).Control("tcp4", "169.254.169.254:80", nil); !errors.Is(err, outbound.ErrBlockedAddress) {
		t.Fatalf("link-local: err %v", err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusSeeOther)
	}))
	defer redir.Close()
	resp, err := c.Get(redir.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("the client followed a redirect: status %d", resp.StatusCode)
	}
}

// testPolicy is the outbound rule of the tests: the test servers listen on the
// loopback addresses.
var testPolicy = outbound.New([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")})

// TestHookOutboundRule: a hook goes only to an address that the outbound rule
// permits. A loopback address and a private address need a permitted network. A
// metadata address of a cloud stays blocked, also in a permitted network.
func TestHookOutboundRule(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"action":"allow"}`))
	}))
	defer srv.Close()
	everything := outbound.New([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")})
	private := outbound.New([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	// A metadata address with all networks permitted: the dialer control, without a
	// connection.
	if err := everything.Dialer(0).Control("tcp4", "169.254.169.254:80", nil); !errors.Is(err, outbound.ErrBlockedAddress) {
		t.Fatalf("metadata address with all networks permitted: %v", err)
	}
	for _, tt := range []struct {
		name   string
		url    string
		policy *outbound.Policy
		ok     bool
	}{
		{"loopback by default", srv.URL, nil, false},
		{"a DNS name of a loopback address by default", strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), nil, false},
		{"private address by default", "http://10.255.255.1:9/hook", nil, false},
		{"private address of a different permitted network", "http://192.168.255.1:9/hook", private, false},
		{"loopback with a permitted network", srv.URL, testPolicy, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := calls.Load()
			c := New(nil, tt.policy)
			tn := tenantWith(store.HookSettings{BeforeToken: &store.HookConfig{URL: tt.url, TimeoutMS: 2000}})
			_, err := c.BeforeToken(context.Background(), tn, TokenRequest{GrantType: "client_credentials"})
			if tt.ok {
				if err != nil || calls.Load() != before+1 {
					t.Fatalf("err %v, %d calls", err, calls.Load()-before)
				}
				return
			}
			if !errors.Is(err, ErrFailed) || calls.Load() != before {
				t.Fatalf("err %v, %d calls", err, calls.Load()-before)
			}
			// The cause is the outbound rule.
			if _, err := OutboundClient(tt.policy, 2*time.Second).Get(tt.url); !errors.Is(err, outbound.ErrBlockedAddress) {
				t.Fatalf("the outbound client: %v", err)
			}
		})
	}
}

// The transport of the outbound client has no proxy: a proxy would get the
// connection in place of the destination, and the dialer could not examine the
// address of the destination.
func TestOutboundClientHasNoProxy(t *testing.T) {
	tr := OutboundClient(nil, time.Second).Transport.(tracingTransport).next.(*http.Transport)
	if tr.Proxy != nil {
		t.Fatal("the transport of the outbound client has a proxy")
	}
}
