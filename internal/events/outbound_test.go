package events_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/outbound"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/tenant"
)

// loopbackPolicy is the outbound rule of the tests: the test servers listen on the
// loopback addresses.
var loopbackPolicy = outbound.New([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")})

// TestWebhookOutboundRule: the worker sends a webhook only to an address that the
// outbound rule permits. A loopback address and a private address need a permitted
// network. A metadata address of a cloud stays blocked, also in a permitted network.
func TestWebhookOutboundRule(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	// A metadata address with all networks permitted: the dialer control of the
	// policy of the worker, without a connection.
	everything := outbound.New([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")})
	if err := everything.Dialer(0).Control("tcp4", "169.254.169.254:80", nil); !errors.Is(err, outbound.ErrBlockedAddress) {
		t.Fatalf("metadata address with all networks permitted: %v", err)
	}
	for _, tt := range []struct {
		name      string
		url       string
		policy    *outbound.Policy
		delivered bool
	}{
		{"loopback by default", srv.URL, nil, false},
		{"private address by default", "http://10.255.255.1:9/hook", nil, false},
		{"loopback with a permitted network", srv.URL, loopbackPolicy, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := storetest.New(t)
			ctx := context.Background()
			mk := storetest.MasterKey(t)
			km := keys.NewManager(s, mk)
			tn := &store.Tenant{Slug: "acme", Name: "Acme", Issuer: "http://localhost:9999/t/acme", UIURL: "http://localhost:9999"}
			if err := s.Tx(ctx, func(q *store.Q) error { return tenant.Create(ctx, q, km, tn) }); err != nil {
				t.Fatal(err)
			}
			whID := id.New(id.Webhook)
			err := s.Tx(ctx, func(q *store.Q) error {
				if err := q.CreateWebhook(ctx, &store.Webhook{
					TenantID: tn.ID, ID: whID, URL: tt.url, EventTypes: []string{events.RiskDecision}, Enabled: true,
					SecretEnc: mk.Seal([]byte(hooks.NewSecret()), tn.ID+":"+whID),
				}); err != nil {
					return err
				}
				return events.Emit(ctx, q, tn.ID, events.RiskDecision, "", map[string]any{"action": "block"})
			})
			if err != nil {
				t.Fatal(err)
			}
			before := calls.Load()
			w := events.NewWorker(events.WorkerConfig{Store: s, MasterKey: mk, Outbound: tt.policy})
			if n, err := w.RunOnce(ctx); err != nil || n != 1 {
				t.Fatalf("n=%d err=%v", n, err)
			}
			entries, err := s.Q().ListOutbox(ctx, tn.ID, store.OutboxWebhook, 10)
			if err != nil || len(entries) != 1 {
				t.Fatalf("entries=%v err=%v", entries, err)
			}
			e := entries[0]
			if tt.delivered {
				if e.DeliveredAt == nil || calls.Load() != before+1 {
					t.Fatalf("not delivered: %+v", e)
				}
				return
			}
			if e.DeliveredAt != nil || e.LastError == nil || !strings.Contains(*e.LastError, "not permitted") || calls.Load() != before {
				t.Fatalf("entry %+v, last error %v", e, e.LastError)
			}
		})
	}
}
