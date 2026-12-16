package server

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/telemetry"
)

// An invalid OATHID_OUTBOUND_ALLOWED_NETWORKS stops the start with an error that
// names the variable.
func TestInvalidOutboundNetworksStopTheStart(t *testing.T) {
	s := storetest.New(t)
	km := keys.NewManager(s, storetest.MasterKey(t))
	_, err := New(config.Config{Role: config.RoleAll, OutboundAllowedNetworks: "10.0.0.0/33"}, s, km)
	if err == nil || !strings.Contains(err.Error(), "OATHID_OUTBOUND_ALLOWED_NETWORKS") {
		t.Fatalf("error %v", err)
	}
}

// The start writes a warning to the log for a very wide network and for a network
// that contains a loopback address.
func TestWideOutboundNetworkWarnsAtTheStart(t *testing.T) {
	buf := &syncBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(telemetry.NewLogHandler(buf, slog.LevelDebug)))
	t.Cleanup(func() { slog.SetDefault(old) })
	s := storetest.New(t)
	km := keys.NewManager(s, storetest.MasterKey(t))
	if _, err := New(config.Config{Role: config.RoleAll, OutboundAllowedNetworks: "0.0.0.0/0"}, s, km); err != nil {
		t.Fatal(err)
	}
	logs := buf.String()
	if !strings.Contains(logs, "0.0.0.0/0 is a very wide network") || !strings.Contains(logs, "0.0.0.0/0 contains a loopback address") {
		t.Fatalf("logs:\n%s", logs)
	}
}

// The worker of server.New sends a webhook with the outbound rule of the
// configuration: a loopback listener gets the webhook only with the variable.
func TestWorkerWebhookUsesTheOutboundRule(t *testing.T) {
	for _, tt := range []struct {
		networks  string
		delivered bool
	}{{"", false}, {"127.0.0.1/32", true}} {
		t.Run("networks "+tt.networks, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			defer srv.Close()
			e := newE2EConfig(t, config.Config{Role: config.RoleAll, SeedDev: true, OutboundAllowedNetworks: tt.networks})
			ctx := context.Background()
			whID := id.New(id.Webhook)
			mk := e.km.MasterKey()
			err := e.s.Tx(ctx, func(q *store.Q) error {
				if err := q.CreateWebhook(ctx, &store.Webhook{
					TenantID: e.tn.ID, ID: whID, URL: srv.URL, EventTypes: []string{events.RiskDecision}, Enabled: true,
					SecretEnc: mk.Seal([]byte(hooks.NewSecret()), e.tn.ID+":"+whID),
				}); err != nil {
					return err
				}
				return events.Emit(ctx, q, e.tn.ID, events.RiskDecision, "", map[string]any{"action": "block"})
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.app.Worker.RunOnce(ctx); err != nil {
				t.Fatal(err)
			}
			if got := calls.Load() == 1; got != tt.delivered {
				t.Fatalf("delivered %v, want %v", got, tt.delivered)
			}
		})
	}
}
