// Package upstream has the HTTP client for the calls of OathID to servers that tenant
// staff give, for example the discovery document, the token endpoint and the
// userinfo endpoint of a connection (record 0032, item 19).
//
// The client uses https only. In the dev role only, it also accepts http, for a
// local test stack (record 0032, item 70). Its dialer refuses loopback, link-local,
// private and other special addresses (IPv4 and IPv6) for each TCP connection, after
// the DNS lookup, also in the dev role. Thus a DNS rebinding and a redirect to a
// private address also fail. The variable OATHID_UPSTREAM_ALLOWED_NETWORKS of the
// operator gives the private networks that OathID can call. Cause: tenant staff must not make
// OathID call internal services (SSRF).
//
// A connector that uses TCP without HTTP (for example SMPP or LDAP) uses
// Config.DialContext. The HTTP client uses the same dialer (Config.Dialer). Thus the
// two paths apply the same address check.
package upstream

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// The errors of the client.
var (
	// ErrNotHTTPS tells that a request or a redirect does not use https (or http, if
	// the client accepts it).
	ErrNotHTTPS = errors.New("upstream: the URL does not use https")
	// ErrBlockedAddress tells that the address is loopback, link-local, private or
	// special, and not in an allowed network.
	ErrBlockedAddress = errors.New("upstream: the address is not permitted")
)

// Config is the configuration of the client.
type Config struct {
	// AllowedNetworks are the networks that the client can call, also if they are
	// private (OATHID_UPSTREAM_ALLOWED_NETWORKS).
	AllowedNetworks []netip.Prefix
	// RootCAs are the root certificates of the TLS connections. Nil: the root
	// certificates of the system.
	RootCAs *x509.CertPool
	// Timeout is the maximum time of one request, the redirects included. Zero:
	// DefaultTimeout.
	Timeout time.Duration
	// AllowHTTP makes the client also accept http URLs. Only the dev role sets it.
	// The dialer still refuses the addresses that are not in AllowedNetworks.
	AllowHTTP bool
}

// SchemeOK tells if a client of the configuration accepts the scheme of a URL.
func (c Config) SchemeOK(scheme string) bool {
	return scheme == "https" || (c.AllowHTTP && scheme == "http")
}

// DefaultTimeout is the default maximum time of one request.
const DefaultTimeout = 10 * time.Second

// maxRedirects is the maximum number of redirects of one request.
const maxRedirects = 5

// ParseNetworks reads a list of CIDR prefixes, with commas or spaces between them,
// for example "10.20.0.0/16, fd00:1::/64". An address without a prefix length is
// one host. An empty list gives no networks.
func ParseNetworks(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
		if !strings.Contains(f, "/") {
			a, err := netip.ParseAddr(f)
			if err != nil || a.Zone() != "" {
				return nil, fmt.Errorf("%q is not a CIDR prefix or an address", f)
			}
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return nil, fmt.Errorf("%q is not a CIDR prefix or an address", f)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// special are the address ranges that the client refuses, in addition to the
// loopback, private, link-local, multicast and unspecified addresses of package
// netip.
var special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),     // "This network" (RFC 791)
	netip.MustParsePrefix("100.64.0.0/10"), // Shared address space of carrier-grade NAT (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),  // IETF protocol assignments (RFC 6890)
	netip.MustParsePrefix("198.18.0.0/15"), // Benchmark tests (RFC 2544)
	netip.MustParsePrefix("240.0.0.0/4"),   // Reserved, and the limited broadcast address
	netip.MustParsePrefix("fec0::/10"),     // Site-local unicast, deprecated (RFC 3879)
	netip.MustParsePrefix("100::/64"),      // Discard only (RFC 6666)
}

// embedding are the IPv6 ranges that contain an IPv4 address. The client examines
// the IPv4 address too. The value is the byte offset of the IPv4 address.
var embedding = []struct {
	p   netip.Prefix
	off int
}{
	{netip.MustParsePrefix("64:ff9b::/96"), 12},   // NAT64 (RFC 6052)
	{netip.MustParsePrefix("64:ff9b:1::/48"), 12}, // Local NAT64 (RFC 8215)
	{netip.MustParsePrefix("::/96"), 12},          // IPv4-compatible, deprecated
	{netip.MustParsePrefix("2002::/16"), 2},       // 6to4 (RFC 3056)
}

// Blocked tells if the client refuses the address: a loopback, private, link-local,
// multicast, unspecified or special address that is not in an allowed network.
func Blocked(a netip.Addr, allowed []netip.Prefix) bool {
	if !a.IsValid() {
		return true
	}
	a = a.Unmap().WithZone("")
	for _, p := range allowed {
		if p.Contains(a) {
			return false
		}
	}
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return true
	}
	for _, p := range special {
		if p.Contains(a) {
			return true
		}
	}
	if a.Is6() {
		b := a.As16()
		for _, e := range embedding {
			if e.p.Contains(a) {
				v4 := netip.AddrFrom4([4]byte(b[e.off : e.off+4]))
				if Blocked(v4, allowed) {
					return true
				}
			}
		}
	}
	return false
}

// dialTimeout is the maximum time of the connection to an upstream server.
const dialTimeout = 5 * time.Second

// Dialer returns the dialer for the connections to upstream servers. Its Control
// function runs for each connection, after the DNS lookup, with the address of the
// connection. It refuses each address that Blocked refuses, and each address that is
// not an IP address and a port (for example a Unix socket).
func (c Config) Dialer() *net.Dialer {
	allowed := append([]netip.Prefix(nil), c.AllowedNetworks...)
	return &net.Dialer{
		Timeout: dialTimeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return fmt.Errorf("%w: %s", ErrBlockedAddress, address)
			}
			if Blocked(ap.Addr(), allowed) {
				return fmt.Errorf("%w: %s", ErrBlockedAddress, ap.Addr())
			}
			return nil
		},
	}
}

// DialContext connects to the address addr ("host:port") on the network "tcp",
// "tcp4" or "tcp6" with the dialer of the configuration (Dialer). Use it for each
// TCP connection to an upstream server without HTTP, for example SMPP or LDAP. For
// TLS, start the TLS handshake on the connection that it returns.
func (c Config) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("upstream: the network %q is not permitted", network)
	}
	return c.Dialer().DialContext(ctx, network, addr)
}

// NewClient returns the HTTP client for the calls to upstream servers. It follows
// a maximum of five redirects, and each redirect must use https (or http with
// AllowHTTP). Its connections use the dialer of the configuration (Dialer).
func NewClient(cfg Config) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = cfg.Dialer().DialContext
	// A proxy would receive the connection in place of the server. Then the dialer
	// cannot examine the address of the server.
	tr.Proxy = nil
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.RootCAs}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: schemeCheck{next: tr, cfg: cfg},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return errors.New("upstream: too many redirects")
			}
			if !cfg.SchemeOK(req.URL.Scheme) {
				return ErrNotHTTPS
			}
			return nil
		},
	}
}

// schemeCheck refuses each request that does not use https (or http with
// AllowHTTP).
type schemeCheck struct {
	next http.RoundTripper
	cfg  Config
}

func (t schemeCheck) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || !t.cfg.SchemeOK(req.URL.Scheme) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, ErrNotHTTPS
	}
	return t.next.RoundTrip(req)
}
