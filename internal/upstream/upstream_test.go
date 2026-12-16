package upstream

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/outbound"
)

// tlsServer starts a TLS test server on 127.0.0.1 and returns it with a pool that
// has its certificate.
func tlsServer(t *testing.T, h http.Handler) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv, pool
}

var loopback = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}

func get(c *http.Client, u string) error {
	resp, err := c.Get(u)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func TestClientRefusesLoopbackWithoutAllowedNetwork(t *testing.T) {
	srv, pool := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	err := get(NewClient(Config{RootCAs: pool}), srv.URL)
	if !errors.Is(err, outbound.ErrBlockedAddress) {
		t.Fatalf("a call to 127.0.0.1 gave %v, want outbound.ErrBlockedAddress", err)
	}
	if err := get(NewClient(Config{RootCAs: pool, Policy: outbound.New(loopback)}), srv.URL); err != nil {
		t.Fatalf("a call to an allowed network failed: %v", err)
	}
}

// The dialer examines the address after the DNS lookup: a name that resolves to a
// loopback address fails (DNS rebinding).
func TestClientRefusesNameOfLoopbackAddress(t *testing.T) {
	srv, pool := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	u, _ := url.Parse(srv.URL)
	u.Host = "localhost:" + u.Port()
	err := get(NewClient(Config{RootCAs: pool}), u.String())
	if !errors.Is(err, outbound.ErrBlockedAddress) {
		t.Fatalf("a call to localhost gave %v, want outbound.ErrBlockedAddress", err)
	}
}

func TestClientRefusesHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	err := get(NewClient(Config{Policy: outbound.New(loopback)}), srv.URL)
	if !errors.Is(err, ErrNotHTTPS) {
		t.Fatalf("an http call gave %v, want ErrNotHTTPS", err)
	}
}

// A redirect to a private address fails at the dialer, and a redirect to http
// fails before the dialer.
func TestClientRefusesRedirects(t *testing.T) {
	var target string
	srv, pool := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target, http.StatusFound)
	}))
	c := NewClient(Config{RootCAs: pool, Policy: outbound.New(loopback)})
	for _, tc := range []struct {
		target string
		want   error
	}{
		{"https://127.0.0.2:" + strings.Split(srv.Listener.Addr().String(), ":")[1] + "/", outbound.ErrBlockedAddress},
		{"https://192.0.2.10/", outbound.ErrBlockedAddress}, // documentation range: no real destination
		{"https://[::1]/", outbound.ErrBlockedAddress},
		{"http://127.0.0.1/", ErrNotHTTPS},
	} {
		target = tc.target
		if err := get(c, srv.URL); !errors.Is(err, tc.want) {
			t.Errorf("redirect to %s gave %v, want %v", tc.target, err, tc.want)
		}
	}
}

// In the dev role only, the client accepts http. The dialer still refuses an
// address that is not in an allowed network.
func TestClientHTTPInDevRole(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	if err := get(NewClient(Config{AllowHTTP: true, Policy: outbound.New(loopback)}), srv.URL); err != nil {
		t.Fatalf("dev role with an allowed network: %v", err)
	}
	if err := get(NewClient(Config{AllowHTTP: true}), srv.URL); !errors.Is(err, outbound.ErrBlockedAddress) {
		t.Fatalf("dev role without an allowed network: %v, want outbound.ErrBlockedAddress", err)
	}
	if err := get(NewClient(Config{Policy: outbound.New(loopback)}), srv.URL); !errors.Is(err, ErrNotHTTPS) {
		t.Fatalf("outside the dev role: %v, want ErrNotHTTPS", err)
	}
	// Other schemes stay refused in the dev role.
	if err := get(NewClient(Config{AllowHTTP: true, Policy: outbound.New(loopback)}), "ftp://127.0.0.1/"); !errors.Is(err, ErrNotHTTPS) {
		t.Fatalf("ftp in the dev role: %v", err)
	}
	if !(Config{AllowHTTP: true}).SchemeOK("http") || (Config{}).SchemeOK("http") || !(Config{}).SchemeOK("https") {
		t.Fatal("SchemeOK")
	}
}

// DialContext is the TCP path for the connectors without HTTP (SMPP, LDAP). It
// refuses a private address, also through a name, as the HTTP client does. An
// allowed network opens the address.
func TestDialRefusesPrivateAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	ctx := context.Background()
	for _, addr := range []string{ln.Addr().String(), net.JoinHostPort("localhost", port)} {
		if c, err := (Config{}).DialContext(ctx, "tcp", addr); !errors.Is(err, outbound.ErrBlockedAddress) {
			if c != nil {
				c.Close()
			}
			t.Errorf("a dial to %s gave %v, want outbound.ErrBlockedAddress", addr, err)
		}
	}
	for _, addr := range []string{"10.0.0.1:389", "[fd00::1]:2775", "192.0.2.10:80"} {
		if _, err := (Config{}).DialContext(ctx, "tcp", addr); !errors.Is(err, outbound.ErrBlockedAddress) {
			t.Errorf("a dial to %s gave %v, want outbound.ErrBlockedAddress", addr, err)
		}
	}
	// Only TCP: a Unix socket or UDP gives an error.
	for _, network := range []string{"unix", "udp"} {
		if _, err := (Config{Policy: outbound.New(loopback)}).DialContext(ctx, network, ln.Addr().String()); err == nil {
			t.Errorf("the network %s is permitted", network)
		}
	}
	c, err := (Config{Policy: outbound.New(loopback)}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("a dial to an allowed network failed: %v", err)
	}
	c.Close()
}

// The dialer of the upstream client and of DialContext (the connections, the HTTP
// clients and the connections of the modules, SMPP and LDAP) applies the outbound
// rule: a metadata address of a cloud stays blocked, also with all networks
// permitted. The test calls the Control function of the dialer and makes no
// connection: a failure on a runner of a cloud does not reach its metadata service.
func TestMetadataBlockedWithAllNetworksPermitted(t *testing.T) {
	everything, err := outbound.Parse("0.0.0.0/0, ::/0")
	if err != nil {
		t.Fatal(err)
	}
	d := Config{Policy: everything, AllowHTTP: true}.Dialer()
	for _, addr := range []string{"169.254.169.254:80", "[fd00:ec2::254]:80", "100.100.100.200:80", "[64:ff9b::a9fe:a9fe]:80"} {
		if err := d.Control("tcp", addr, nil); !errors.Is(err, outbound.ErrBlockedAddress) {
			t.Errorf("the dialer control of %s gave %v, want ErrBlockedAddress", addr, err)
		}
	}
}

// The transport of the client has no proxy: a proxy would get the connection in
// place of the server, and the dialer could not examine the address of the server.
func TestClientHasNoProxy(t *testing.T) {
	tr := NewClient(Config{}).Transport.(schemeCheck).next.(*http.Transport)
	if tr.Proxy != nil {
		t.Fatal("the transport of the client has a proxy")
	}
}
