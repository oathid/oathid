// Package upstream has the HTTP client for the calls of OathID to servers that tenant
// staff give, for example the discovery document, the token endpoint and the
// userinfo endpoint of a connection (record 0032, item 19).
//
// The client uses https only. In the dev role only, it also accepts http, for a
// local test stack (record 0032, item 70). Its dialer applies the outbound rule of
// package outbound for each TCP connection, after the DNS lookup, also in the dev
// role. Thus a DNS rebinding and a redirect to a blocked address also fail. The
// variable OATHID_OUTBOUND_ALLOWED_NETWORKS of the operator gives the private
// networks that OathID can call. Cause: tenant staff must not make OathID call
// internal services (SSRF).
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
	"net"
	"net/http"
	"time"

	"github.com/oathid/oathid/internal/outbound"
)

// ErrNotHTTPS tells that a request or a redirect does not use https (or http, if
// the client accepts it).
var ErrNotHTTPS = errors.New("upstream: the URL does not use https")

// Config is the configuration of the client.
type Config struct {
	// Policy is the outbound rule of the connections, with the networks that the
	// operator permits (OATHID_OUTBOUND_ALLOWED_NETWORKS). Nil: the rule without
	// permitted networks.
	Policy *outbound.Policy
	// RootCAs are the root certificates of the TLS connections. Nil: the root
	// certificates of the system.
	RootCAs *x509.CertPool
	// Timeout is the maximum time of one request, the redirects included. Zero:
	// DefaultTimeout.
	Timeout time.Duration
	// AllowHTTP makes the client also accept http URLs. Only the dev role sets it.
	// The dialer applies the outbound rule as in each other role.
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

// dialTimeout is the maximum time of the connection to an upstream server.
const dialTimeout = 5 * time.Second

// Dialer returns the dialer for the connections to upstream servers: the dialer of
// the outbound rule (outbound.Policy.Dialer).
func (c Config) Dialer() *net.Dialer { return c.Policy.Dialer(dialTimeout) }

// DialContext connects to the address addr ("host:port") on the network "tcp",
// "tcp4" or "tcp6" with the dialer of the outbound rule. Use it for each TCP
// connection to an upstream server without HTTP, for example SMPP or LDAP. For
// TLS, start the TLS handshake on the connection that it returns.
func (c Config) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return c.Policy.DialContext(ctx, network, addr)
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
