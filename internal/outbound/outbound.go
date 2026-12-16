// Package outbound has the one rule for each outbound connection of OathID to a
// destination that a tenant or a module configures. These connections use it:
//   - The hooks and the webhooks
//   - The calls of the connections: discovery documents, JWKS, token and userinfo
//     endpoints, SAML metadata
//   - The HTTP clients and the connections of the modules, for example SMS over
//     HTTP, SMPP and LDAP
//
// No client keeps its own list.
//
// The rule:
//   - The dialer examines the address of each connection, after the DNS lookup.
//     Thus a DNS name that resolves to a blocked address, a DNS rebinding and a
//     redirect to a blocked address also fail. A client that follows redirects
//     dials each address of a redirect with the same dialer.
//   - Blocked by default: loopback, private (RFC 1918 and IPv6 unique local),
//     shared (carrier-grade NAT), link-local, multicast and unspecified addresses.
//     Also blocked: the other ranges of the IANA special-purpose address registries
//     that are not globally reachable. An IPv6 address that contains an IPv4
//     address (NAT64, 6to4, IPv4-compatible, IPv4-translated) must also contain a
//     permitted IPv4 address.
//   - The operator permits networks in OATHID_OUTBOUND_ALLOWED_NETWORKS.
//   - The metadata addresses of the clouds stay blocked, also in a permitted network.
//
// A Policy does not change after New. It is safe for concurrent use. A nil
// *Policy is the policy without permitted networks.
package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// ErrBlockedAddress tells that the outbound rule refuses the address of a
// connection.
var ErrBlockedAddress = errors.New("outbound: the address is not permitted")

// Policy is the outbound rule with the networks that the operator permits.
type Policy struct {
	allowed []netip.Prefix
}

// New returns the policy with the permitted networks. It keeps a copy of the list.
func New(allowed []netip.Prefix) *Policy {
	return &Policy{allowed: append([]netip.Prefix(nil), allowed...)}
}

// Parse returns the policy of a list of CIDR prefixes (ParseNetworks).
func Parse(s string) (*Policy, error) {
	allowed, err := ParseNetworks(s)
	if err != nil {
		return nil, err
	}
	return New(allowed), nil
}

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

// metadataAddrs are the metadata and credential services of the clouds. They stay
// blocked, also if a permitted network contains them. Sources: the documentation
// of each cloud, and the cloud-init datasources of the clouds.
var metadataAddrs = []netip.Addr{
	// AWS EC2 IMDS, Google Cloud (metadata.google.internal), Microsoft Azure IMDS,
	// Oracle Cloud Infrastructure, OpenStack, DigitalOcean, IBM Cloud, Hetzner,
	// Huawei Cloud and others.
	netip.MustParseAddr("169.254.169.254"),
	netip.MustParseAddr("fd00:ec2::254"),      // AWS EC2 IMDS over IPv6
	netip.MustParseAddr("169.254.170.2"),      // AWS ECS task metadata and credentials
	netip.MustParseAddr("169.254.170.23"),     // AWS EKS Pod Identity Agent
	netip.MustParseAddr("fd00:ec2::23"),       // AWS EKS Pod Identity Agent over IPv6
	netip.MustParseAddr("fd20:ce::254"),       // Google Cloud metadata server over IPv6
	netip.MustParseAddr("168.63.129.16"),      // Microsoft Azure WireServer (platform configuration)
	netip.MustParseAddr("100.100.100.200"),    // Alibaba Cloud ECS metadata
	netip.MustParseAddr("192.0.0.192"),        // Oracle Cloud Classic metadata
	netip.MustParseAddr("fd00:c1::a9fe:a9fe"), // Oracle Cloud Infrastructure IMDS over IPv6 (cloud-init)
	netip.MustParseAddr("169.254.0.23"),       // Tencent Cloud metadata (metadata.tencentyun.com)
	netip.MustParseAddr("169.254.42.42"),      // Scaleway instance metadata
	netip.MustParseAddr("fd00:42::42"),        // Scaleway instance metadata over IPv6
}

// special are the ranges of the IANA special-purpose address registries (IPv4 and
// IPv6) that are not globally reachable. The rule also blocks the loopback,
// private, link-local, multicast and unspecified addresses of package netip.
var special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "This network" (RFC 791)
	netip.MustParsePrefix("100.64.0.0/10"),   // Shared address space of carrier-grade NAT (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments (RFC 6890)
	netip.MustParsePrefix("192.0.2.0/24"),    // Documentation, TEST-NET-1 (RFC 5737)
	netip.MustParsePrefix("192.88.99.0/24"),  // 6to4 relay anycast, deprecated (RFC 7526)
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmark tests (RFC 2544)
	netip.MustParsePrefix("198.51.100.0/24"), // Documentation, TEST-NET-2 (RFC 5737)
	netip.MustParsePrefix("203.0.113.0/24"),  // Documentation, TEST-NET-3 (RFC 5737)
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved, and the limited broadcast address
	netip.MustParsePrefix("64:ff9b:1::/48"),  // Local-use NAT64 (RFC 8215)
	netip.MustParsePrefix("100::/64"),        // Discard only (RFC 6666)
	netip.MustParsePrefix("2001::/32"),       // Teredo (RFC 4380)
	netip.MustParsePrefix("2001:2::/48"),     // Benchmark tests (RFC 5180)
	netip.MustParsePrefix("2001:10::/28"),    // ORCHID, deprecated (RFC 4843)
	netip.MustParsePrefix("2001:db8::/32"),   // Documentation (RFC 3849)
	netip.MustParsePrefix("3fff::/20"),       // Documentation (RFC 9637)
	netip.MustParsePrefix("5f00::/16"),       // Segment routing (SRv6) SIDs (RFC 9602)
	netip.MustParsePrefix("fec0::/10"),       // Site-local unicast, deprecated (RFC 3879)
}

// embedding are the IPv6 ranges that contain an IPv4 address. The rule examines the
// IPv4 address too. The value is the byte offset of the IPv4 address.
var embedding = []struct {
	p   netip.Prefix
	off int
}{
	{netip.MustParsePrefix("64:ff9b::/96"), 12},    // NAT64 (RFC 6052)
	{netip.MustParsePrefix("::ffff:0:0:0/96"), 12}, // IPv4-translated, SIIT (RFC 2765)
	{netip.MustParsePrefix("::/96"), 12},           // IPv4-compatible, deprecated
	{netip.MustParsePrefix("2002::/16"), 2},        // 6to4 (RFC 3056)
}

// localNAT64 is the local-use NAT64 prefix (RFC 8215). With a prefix length of 48,
// the IPv4 address is in the bytes 6, 7, 9 and 10 (RFC 6052, section 2.2).
var localNAT64 = netip.MustParsePrefix("64:ff9b:1::/48")

// embedded returns the IPv4 address in an IPv6 address of a range of embedding, or
// of the local-use NAT64 prefix.
func embedded(a netip.Addr) (netip.Addr, bool) {
	if !a.Is6() {
		return netip.Addr{}, false
	}
	b := a.As16()
	if localNAT64.Contains(a) {
		return netip.AddrFrom4([4]byte{b[6], b[7], b[9], b[10]}), true
	}
	for _, e := range embedding {
		if e.p.Contains(a) {
			return netip.AddrFrom4([4]byte(b[e.off : e.off+4])), true
		}
	}
	return netip.Addr{}, false
}

// metadata tells if the address is a metadata address of a cloud, also inside an
// IPv6 address of a range of embedding.
func metadata(a netip.Addr) bool {
	for _, m := range metadataAddrs {
		if a == m {
			return true
		}
	}
	if v4, ok := embedded(a); ok {
		return metadata(v4)
	}
	return false
}

// Blocked tells if the rule refuses the address. A metadata address of a cloud is
// always blocked. Else an address of a permitted network is not blocked. Else a
// loopback, private, link-local, multicast, unspecified or special address is
// blocked.
func (p *Policy) Blocked(a netip.Addr) bool {
	if !a.IsValid() {
		return true
	}
	a = a.Unmap().WithZone("")
	if metadata(a) {
		return true
	}
	if p != nil {
		for _, n := range p.allowed {
			if n.Contains(a) {
				return false
			}
		}
	}
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return true
	}
	for _, s := range special {
		if s.Contains(a) {
			return true
		}
	}
	if v4, ok := embedded(a); ok {
		return p.Blocked(v4)
	}
	return false
}

// Check examines the address of a connection ("IP:port", after the DNS lookup). It
// refuses an address that Blocked refuses, and an address that is not an IP address
// and a port (for example a Unix socket).
func (p *Policy) Check(address string) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrBlockedAddress, address)
	}
	if p.Blocked(ap.Addr()) {
		return fmt.Errorf("%w: %s", ErrBlockedAddress, ap.Addr())
	}
	return nil
}

// DialTimeout is the default maximum time of one connection.
const DialTimeout = 5 * time.Second

// Dialer returns a dialer that applies the rule. Its Control function runs for each
// connection, after the DNS lookup, with the address of the connection. A timeout
// of 0 gives DialTimeout.
func (p *Policy) Dialer(timeout time.Duration) *net.Dialer {
	if timeout <= 0 {
		timeout = DialTimeout
	}
	return &net.Dialer{
		Timeout: timeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			return p.Check(address)
		},
	}
}

// DialContext connects to addr ("host:port") on the network "tcp", "tcp4" or
// "tcp6" with the dialer of the rule. Use it for each TCP connection without HTTP,
// for example SMPP or LDAP. For TLS, start the TLS handshake on the connection that
// it returns.
func (p *Policy) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("outbound: the network %q is not permitted", network)
	}
	return p.Dialer(0).DialContext(ctx, network, addr)
}
