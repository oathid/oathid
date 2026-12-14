package httpx

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
)

type clientIPKey struct{}

// ParseTrustedProxies parses the value of OATHID_TRUSTED_PROXIES: a comma-separated
// list of CIDR prefixes. An address without a prefix length is one host. An empty
// value gives an empty list.
func ParseTrustedProxies(v string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !strings.Contains(part, "/") {
			a, err := netip.ParseAddr(part)
			if err != nil {
				return nil, fmt.Errorf("trusted proxy %q: %w", part, err)
			}
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("trusted proxy %q: %w", part, err)
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return nil, fmt.Errorf("trusted proxy %q: the prefix is too short for an IPv4-mapped address", part)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// ClientAddress returns a middleware that finds the address of the client of each
// request. ClientIP returns it. If the peer is a trusted proxy, the middleware reads
// X-Forwarded-For from the right. It returns the first address that is not a
// trusted proxy: each trusted proxy appends the address of its peer, and a client
// can only add addresses on the left. If all addresses are trusted proxies, it
// returns the leftmost address. If the peer is not a trusted proxy, or if the list
// is empty, it ignores X-Forwarded-For and returns the peer address.
//
// ignored, if it is not nil, runs for each request with X-Forwarded-For from a
// loopback, private or link-local peer that is not a trusted proxy. Such a peer is
// possibly a proxy that is not in the list.
func ClientAddress(trusted []netip.Prefix, ignored func()) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip, ignoredHeader := clientIP(r, trusted)
			if ignoredHeader && ignored != nil {
				ignored()
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), clientIPKey{}, ip)))
		})
	}
}

// ClientIP returns the address of the client that ClientAddress found. Without
// that middleware, it returns the peer address.
func ClientIP(r *http.Request) string {
	if ip, ok := r.Context().Value(clientIPKey{}).(string); ok {
		return ip
	}
	ip, _ := clientIP(r, nil)
	return ip
}

// clientIP returns the client address. ignored is true if the request has
// X-Forwarded-For from a loopback, private or link-local peer that is not trusted.
func clientIP(r *http.Request, trusted []netip.Prefix) (ip string, ignored bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host, false
	}
	peer = peer.Unmap().WithZone("")
	if !isTrusted(peer, trusted) {
		if r.Header.Get("X-Forwarded-For") != "" && (peer.IsLoopback() || peer.IsPrivate() || peer.IsLinkLocalUnicast()) {
			warnUntrustedForwarded(r)
			return peer.String(), true
		}
		return peer.String(), false
	}
	var parts []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		parts = append(parts, strings.Split(v, ",")...)
	}
	// From the right: each trusted proxy appended the address of its peer. The first
	// address that is not trusted is the client. An entry that is not an address
	// stops the search: the entries on its left can come from the client. Then the
	// client address is the last trusted hop.
	last := peer
	for i := len(parts) - 1; i >= 0; i-- {
		a, ok := forwardedAddr(parts[i])
		if !ok {
			return last.String(), false
		}
		if !isTrusted(a, trusted) {
			return a.String(), false
		}
		last = a
	}
	return last.String(), false
}

// forwardedAddr parses one entry of X-Forwarded-For: an address, or an address with
// a port ("192.0.2.1:443", "[2001:db8::1]:443").
func forwardedAddr(v string) (netip.Addr, bool) {
	v = strings.TrimSpace(v)
	a, err := netip.ParseAddr(v)
	if err != nil {
		host, _, serr := net.SplitHostPort(v)
		if serr != nil {
			return netip.Addr{}, false
		}
		if a, err = netip.ParseAddr(host); err != nil {
			return netip.Addr{}, false
		}
	}
	return a.Unmap().WithZone(""), true
}

var untrustedForwarded sync.Once

// warnUntrustedForwarded logs one warning for each process when X-Forwarded-For comes
// from a peer that is not a trusted proxy. A deployment behind a proxy that did not
// set OATHID_TRUSTED_PROXIES gives the address of the proxy to all clients. The
// warning has no address.
func warnUntrustedForwarded(r *http.Request) {
	untrustedForwarded.Do(func() {
		slog.WarnContext(r.Context(), "OathID ignores X-Forwarded-For from a peer that is not in OATHID_TRUSTED_PROXIES. "+
			"Behind a proxy, set OATHID_TRUSTED_PROXIES, else all clients have the address of the proxy.")
	})
}

func isTrusted(a netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
