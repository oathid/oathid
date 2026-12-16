package connectors_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/oathid/oathid/ext/sms"
	"github.com/oathid/oathid/internal/connectors"
	"github.com/oathid/oathid/internal/connectors/smpptest"
	"github.com/oathid/oathid/internal/modaccess"
	"github.com/oathid/oathid/internal/outbound"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/upstream"
	"github.com/oathid/oathid/module"
)

// coreEnv has a store with tenants, their SMS modules and their tenant secrets.
type coreEnv struct {
	t *testing.T
	s *store.Store
}

func newCoreEnv(t *testing.T) *coreEnv {
	t.Helper()
	return &coreEnv{t: t, s: storetest.New(t)}
}

// tenant makes a tenant with the SMS module, its configuration and one tenant
// secret.
func (e *coreEnv) tenant(id, smsModule string, cfg json.RawMessage, secret, value string) {
	e.t.Helper()
	ctx := context.Background()
	err := e.s.Q().CreateTenant(ctx, &store.Tenant{ID: id, Slug: strings.ReplaceAll(id, "_", "-"), Name: id,
		Issuer: "https://" + id + ".example.com", UIURL: "https://" + id + ".example.com/ui",
		Settings: store.TenantSettings{
			Modules:      map[string]string{module.SlotSMSProvider: smsModule},
			ModuleConfig: map[string]json.RawMessage{module.SlotSMSProvider: cfg},
		}})
	if err != nil {
		e.t.Fatal(err)
	}
	mk := storetest.MasterKey(e.t)
	if _, _, err := e.s.Q().PutTenantSecret(ctx, id, secret, modaccess.SealSecret(mk, id, secret, value)); err != nil {
		e.t.Fatal(err)
	}
}

// sender makes the SMS module with the core of the modules and the upstream
// configuration of the operator.
func (e *coreEnv) sender(id string, up upstream.Config) sms.Sender {
	e.t.Helper()
	core := modaccess.New(e.s, storetest.MasterKey(e.t), modaccess.Upstream(up))
	return newSMS(e.t, id, core)
}

var loopback = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}

// sms.http and sms.smpp connect to the configured host of the tenant through the
// core. The core refuses the loopback address of the test servers, unless the
// operator configuration lets OathID use that network. Without the dev role, the
// HTTP connector uses https only.
func TestSMSConnectorsRefusePrivateAddresses(t *testing.T) {
	e := newCoreEnv(t)
	g := newGateway(t)
	srv := smpptest.New(t)
	httpCfg := config(t, map[string]any{"url": g.URL + "/send", "body": `{"to": "{{to}}", "text": "{{text}}"}`,
		"auth_header": "X-Api-Key", "auth_secret": "gw_key"})
	e.tenant("ten_http", connectors.SMSHTTP, httpCfg, "gw_key", testAPIKey)
	e.tenant("ten_smpp", connectors.SMSSMPP, config(t, smppConfig(srv, nil)), "smsc_pw", testSMSCPW)
	text := "Your code is " + testCode
	send := func(s sms.Sender, tenantID string, cfg json.RawMessage) error {
		return s.Send(context.Background(), sms.Message{TenantID: tenantID, Config: cfg, To: testPhone, Text: text, Kind: "code"})
	}
	smppCfg := config(t, smppConfig(srv, nil))

	// No allowed network: the dialer refuses 127.0.0.1.
	err := send(e.sender(connectors.SMSHTTP, upstream.Config{AllowHTTP: true}), "ten_http", httpCfg)
	if !errors.Is(err, outbound.ErrBlockedAddress) {
		t.Fatalf("sms.http to a loopback address: %v", err)
	}
	noPersonalData(t, err, text)
	err = send(e.sender(connectors.SMSSMPP, upstream.Config{}), "ten_smpp", smppCfg)
	if !errors.Is(err, outbound.ErrBlockedAddress) {
		t.Fatalf("sms.smpp to a loopback address: %v", err)
	}
	noPersonalData(t, err, text)
	if len(g.requests()) != 0 || len(srv.Binds()) != 0 {
		t.Fatalf("a server got a connection: %d requests, %d binds", len(g.requests()), len(srv.Binds()))
	}

	// Outside the dev role, the HTTP connector refuses an http URL.
	err = send(e.sender(connectors.SMSHTTP, upstream.Config{Policy: outbound.New(loopback)}), "ten_http", httpCfg)
	if !errors.Is(err, upstream.ErrNotHTTPS) {
		t.Fatalf("sms.http with http outside the dev role: %v", err)
	}

	// The operator configuration lets OathID use the network: the connectors send,
	// with the secret of the tenant.
	if err := send(e.sender(connectors.SMSHTTP, upstream.Config{Policy: outbound.New(loopback), AllowHTTP: true}), "ten_http", httpCfg); err != nil {
		t.Fatal(err)
	}
	if err := send(e.sender(connectors.SMSSMPP, upstream.Config{Policy: outbound.New(loopback)}), "ten_smpp", smppCfg); err != nil {
		t.Fatal(err)
	}
	if r := g.requests(); len(r) != 1 || r[0].header.Get("X-Api-Key") != testAPIKey {
		t.Fatalf("gateway requests: %+v", r)
	}
	if b := srv.Binds(); len(b) != 1 || b[0].Password != testSMSCPW || len(srv.Messages()) != 1 {
		t.Fatalf("binds: %+v", b)
	}
}

// The core takes the host from the configuration of the tenant in the store, not
// from the message. A message with a different host in its configuration gets
// module.ErrNotPermitted, and the server gets no connection.
func TestSMSConnectorsUseOnlyTheHostOfTheTenant(t *testing.T) {
	e := newCoreEnv(t)
	g := newGateway(t)
	srv := smpptest.New(t)
	e.tenant("ten_http", connectors.SMSHTTP, config(t, map[string]any{"url": "https://sms.example.com/send", "body": `{"to": "{{to}}"}`}),
		"gw_key", testAPIKey)
	e.tenant("ten_smpp", connectors.SMSSMPP, config(t, smppConfig(srv, map[string]any{"host": "smsc.example.com"})), "smsc_pw", testSMSCPW)
	up := upstream.Config{Policy: outbound.New(loopback), AllowHTTP: true}
	text := "Your code is " + testCode

	err := e.sender(connectors.SMSHTTP, up).Send(context.Background(), sms.Message{TenantID: "ten_http", To: testPhone, Text: text,
		Config: config(t, map[string]any{"url": g.URL + "/send", "body": `{"to": "{{to}}"}`})})
	if !errors.Is(err, module.ErrNotPermitted) {
		t.Fatalf("sms.http to a host of a different configuration: %v", err)
	}
	err = e.sender(connectors.SMSSMPP, up).Send(context.Background(), sms.Message{TenantID: "ten_smpp", To: testPhone, Text: text,
		Config: config(t, smppConfig(srv, nil))})
	if !errors.Is(err, module.ErrNotPermitted) {
		t.Fatalf("sms.smpp to a host of a different configuration: %v", err)
	}
	if len(g.requests()) != 0 || len(srv.Binds()) != 0 {
		t.Fatalf("a server got a connection: %d requests, %d binds", len(g.requests()), len(srv.Binds()))
	}
}
