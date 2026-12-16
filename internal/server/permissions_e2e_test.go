package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/oathid/oathid/ext/email"
	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/modaccess"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/module"
)

// email.test_perm is an email module that reads the tenant secret of its member
// api_key, and sends each email to the URL of its member endpoint with the secret
// in the Authorization header. It declares the host 127.0.0.1.
func init() {
	module.Register(module.EmailSenderV1, module.Info[email.Sender]{ID: "email.test_perm", CoreAPI: module.CoreAPIv1_2,
		Name: "Test API", Hosts: []string{"127.0.0.1"},
		New: func(c module.Context) (email.Sender, error) { return &permSender{c: c}, nil },
		ConfigSchema: json.RawMessage(`{"type": "object", "properties": {
			"api_key": {"type": "string", "x-oathid-secret": true},
			"endpoint": {"type": "string"}}, "required": ["api_key", "endpoint"]}`)})
}

type permSender struct {
	c    module.Context
	mu   sync.Mutex
	errs []error
}

func (s *permSender) Send(ctx context.Context, m email.Message) (err error) {
	defer func() {
		s.mu.Lock()
		s.errs = append(s.errs, err)
		s.mu.Unlock()
	}()
	var cfg struct {
		APIKey   string `json:"api_key"`
		Endpoint string `json:"endpoint"`
	}
	if err := json.Unmarshal(m.Config, &cfg); err != nil {
		return err
	}
	token, err := s.c.Secret(ctx, m.TenantID, cfg.APIKey)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.Endpoint, strings.NewReader(m.Subject))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := s.c.HTTPClient().Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// The server gives each connector module of the worker its accesses: the module
// reads the tenant secret that its configuration names, and calls its declared host.
// A call to a host that it did not declare fails. The read has an audit event.
func TestModuleAccessesInTheWorker(t *testing.T) {
	const secret = "test-only-api-key-77c1"
	var mu sync.Mutex
	var auth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auth = append(auth, r.Header.Get("Authorization"))
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	// The SMS gateway listens on the loopback address.
	e := newE2EConfig(t, config.Config{Role: config.RoleAll, SeedDev: true, OutboundAllowedNetworks: "127.0.0.1/32"})
	if e.km.ModuleCore() == nil {
		t.Fatal("the key manager has no core part for the modules")
	}
	adm := map[string]string{"Authorization": "Bearer " + devKey}
	base := e.adm.URL + "/admin/v1/tenants/" + e.tn.ID
	if st := e.jsonDo("PUT", base+"/secrets/mail_key", map[string]any{"value": secret}, adm, nil); st != 200 {
		t.Fatalf("put the secret: %d", st)
	}
	setEndpoint := func(endpoint string) {
		t.Helper()
		resp, _ := e.do("GET", base, nil, adm)
		hdr := map[string]string{"Authorization": "Bearer " + devKey, "If-Match": resp.Header.Get("ETag")}
		var out map[string]any
		st := e.jsonDo("PATCH", base, map[string]any{"settings": map[string]any{
			"modules":       map[string]any{"email.sender": "email.test_perm"},
			"module_config": map[string]any{"email.sender": map[string]any{"api_key": "mail_key", "endpoint": endpoint}},
		}}, hdr, &out)
		if st != 200 {
			t.Fatalf("patch the tenant: %d %v", st, out)
		}
	}
	send := func() *permSender {
		t.Helper()
		ctx := context.Background()
		if err := e.s.Tx(ctx, func(q *store.Q) error {
			return events.SendEmail(ctx, q, e.tn.ID, events.Email{To: "ada@example.com", Subject: "Hello", Text: "Hello"})
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.app.Worker.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		sender, err := e.app.Worker.Connectors().Email("email.test_perm")
		if err != nil {
			t.Fatal(err)
		}
		return sender.(*permSender)
	}

	setEndpoint(srv.URL + "/send")
	s := send()
	mu.Lock()
	got := append([]string(nil), auth...)
	mu.Unlock()
	if len(got) != 1 || got[0] != "Bearer "+secret {
		t.Fatalf("the declared host got %v; module errors %v", got, s.errs)
	}
	var reads int
	evs, _, err := e.s.Q().ListAuditEvents(context.Background(), e.tn.ID, store.AuditFilter{Action: modaccess.ActionSecretRead}, store.Page{})
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range evs {
		if *ev.TargetID == "mail_key" && strings.Contains(string(ev.Details), `"email.test_perm"`) && !strings.Contains(string(ev.Details), secret) {
			reads++
		}
	}
	if reads != 1 {
		t.Fatalf("audit events of the read: %+v", evs)
	}

	// localhost is the same test server, but the module did not declare it.
	setEndpoint("http://localhost:" + u.Port() + "/send")
	s = send()
	s.mu.Lock()
	last := s.errs[len(s.errs)-1]
	s.mu.Unlock()
	if !errors.Is(last, module.ErrNotPermitted) {
		t.Fatalf("the call to an undeclared host: %v", last)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(auth) != 1 {
		t.Fatalf("the server got %d requests, want 1", len(auth))
	}
}
