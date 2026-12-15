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
)

func TestBlocked(t *testing.T) {
	for _, c := range []struct {
		addr string
		want bool
	}{
		{"127.0.0.1", true},
		{"127.10.0.1", true},
		{"10.1.2.3", true},
		{"172.16.0.1", true},
		{"192.168.1.1", true},
		{"169.254.169.254", true}, // the metadata service of a cloud
		{"0.0.0.0", true},
		{"100.64.0.1", true},
		{"255.255.255.255", true},
		{"224.0.0.1", true},
		{"::1", true},
		{"::", true},
		{"fe80::1", true},
		{"fe80::1%en0", true},
		{"fc00::1", true},
		{"fd12:3456::1", true},
		{"fec0::1", true},
		{"ff02::1", true},
		{"::ffff:10.0.0.1", true},    // IPv4-mapped
		{"::ffff:127.0.0.1", true},   // IPv4-mapped
		{"64:ff9b::a00:1", true},     // NAT64 of 10.0.0.1
		{"64:ff9b::a9fe:a9fe", true}, // NAT64 of 169.254.169.254
		{"2002:a00:1::1", true},      // 6to4 of 10.0.0.1
		{"8.8.8.8", false},           // public
		{"2001:4860:4860::8888", false},
		{"64:ff9b::808:808", false}, // NAT64 of 8.8.8.8
		{"::ffff:8.8.8.8", false},
	} {
		if got := Blocked(netip.MustParseAddr(c.addr), nil); got != c.want {
			t.Errorf("Blocked(%s) = %v, want %v", c.addr, got, c.want)
		}
	}
	if Blocked(netip.Addr{}, nil) != true {
		t.Error("the zero address must be blocked")
	}
	allowed, err := ParseNetworks("10.20.0.0/16, fd00:1::/64")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		addr string
		want bool
	}{
		{"10.20.3.4", false},
		{"::ffff:10.20.3.4", false},
		{"fd00:1::5", false},
		{"10.21.0.1", true},
		{"fd00:2::5", true},
		{"127.0.0.1", true},
	} {
		if got := Blocked(netip.MustParseAddr(c.addr), allowed); got != c.want {
			t.Errorf("Blocked(%s) with allowed networks = %v, want %v", c.addr, got, c.want)
		}
	}
}

func TestParseNetworks(t *testing.T) {
	got, err := ParseNetworks(" 10.1.2.3/8,fd00::/8  192.168.0.0/24 10.9.8.7 fd00::1")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.0.0.0/8", "fd00::/8", "192.168.0.0/24", "10.9.8.7/32", "fd00::1/128"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("prefix %d = %s, want %s", i, got[i], want[i])
		}
	}
	if got, err := ParseNetworks(""); err != nil || len(got) != 0 {
		t.Errorf("empty list: %v, %v", got, err)
	}
	for _, bad := range []string{"10.0.0.256", "example.com/8", "10.0.0.0/33", "example.com", "fe80::1%en0"} {
		if _, err := ParseNetworks(bad); err == nil {
			t.Errorf("ParseNetworks(%q) gave no error", bad)
		}
	}
}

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
	if !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("a call to 127.0.0.1 gave %v, want ErrBlockedAddress", err)
	}
	if err := get(NewClient(Config{RootCAs: pool, AllowedNetworks: loopback}), srv.URL); err != nil {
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
	if !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("a call to localhost gave %v, want ErrBlockedAddress", err)
	}
}

func TestClientRefusesHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	err := get(NewClient(Config{AllowedNetworks: loopback}), srv.URL)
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
	c := NewClient(Config{RootCAs: pool, AllowedNetworks: loopback})
	for _, tc := range []struct {
		target string
		want   error
	}{
		{"https://127.0.0.2:" + strings.Split(srv.Listener.Addr().String(), ":")[1] + "/", ErrBlockedAddress},
		{"https://169.254.169.254/latest/meta-data/", ErrBlockedAddress},
		{"https://[::1]/", ErrBlockedAddress},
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
	if err := get(NewClient(Config{AllowHTTP: true, AllowedNetworks: loopback}), srv.URL); err != nil {
		t.Fatalf("dev role with an allowed network: %v", err)
	}
	if err := get(NewClient(Config{AllowHTTP: true}), srv.URL); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("dev role without an allowed network: %v, want ErrBlockedAddress", err)
	}
	if err := get(NewClient(Config{AllowedNetworks: loopback}), srv.URL); !errors.Is(err, ErrNotHTTPS) {
		t.Fatalf("outside the dev role: %v, want ErrNotHTTPS", err)
	}
	// Other schemes stay refused in the dev role.
	if err := get(NewClient(Config{AllowHTTP: true, AllowedNetworks: loopback}), "ftp://127.0.0.1/"); !errors.Is(err, ErrNotHTTPS) {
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
		if c, err := (Config{}).DialContext(ctx, "tcp", addr); !errors.Is(err, ErrBlockedAddress) {
			if c != nil {
				c.Close()
			}
			t.Errorf("a dial to %s gave %v, want ErrBlockedAddress", addr, err)
		}
	}
	for _, addr := range []string{"10.0.0.1:389", "[fd00::1]:2775", "169.254.169.254:80"} {
		if _, err := (Config{}).DialContext(ctx, "tcp", addr); !errors.Is(err, ErrBlockedAddress) {
			t.Errorf("a dial to %s gave %v, want ErrBlockedAddress", addr, err)
		}
	}
	// Only TCP: a Unix socket or UDP gives an error.
	for _, network := range []string{"unix", "udp"} {
		if _, err := (Config{AllowedNetworks: loopback}).DialContext(ctx, network, ln.Addr().String()); err == nil {
			t.Errorf("the network %s is permitted", network)
		}
	}
	c, err := (Config{AllowedNetworks: loopback}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("a dial to an allowed network failed: %v", err)
	}
	c.Close()
}
