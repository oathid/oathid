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
//     shared (carrier-grade NAT) and multicast addresses. Also blocked: the other
//     ranges of the IANA special-purpose address registries that are not globally
//     reachable, and each IPv6 address outside the global unicast range.
//   - An IPv6 address that contains an IPv4 address (the well-known NAT64 prefix,
//     6to4, Teredo, IPv4-compatible, IPv4-translated) must also contain a permitted
//     IPv4 address, also in a permitted IPv6 network.
//   - The operator permits networks in OATHID_OUTBOUND_ALLOWED_NETWORKS.
//   - Some addresses are always blocked, also in a permitted network. These are the
//     metadata addresses of the clouds, the link-local ranges, 0.0.0.0/8 and ::.
//     Also always blocked: 64:ff9b::/32 except the well-known NAT64 prefix
//     64:ff9b::/96. Thus OathID does not support a local-use NAT64 prefix
//     (64:ff9b:1::/48).
//   - The rule does not examine the IPv4 address in an address of a
//     network-specific NAT64 prefix, of ISATAP or of 6rd. Block these addresses at
//     the network level.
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
	"unicode"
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

// ParseNetworks reads a list of CIDR prefixes, with commas or white space between
// them, for example "10.20.0.0/16, fd00:1::/64". An address without a prefix length
// is one host. An empty list gives no networks. The list keeps the first of two
// equal networks. A prefix with bits set after its
// length (for example 10.1.2.3/8) gives an error. An IPv4-mapped IPv6 prefix
// (::ffff:a.b.c.d/n) with a length of 96 or more becomes the IPv4 prefix. A shorter
// IPv4-mapped prefix has bits set after its length, thus it gives an error.
func ParseNetworks(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	seen := map[netip.Prefix]bool{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		p, err := parseNetwork(f)
		if err != nil {
			return nil, err
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

// parseNetwork reads one CIDR prefix or address of ParseNetworks.
func parseNetwork(f string) (netip.Prefix, error) {
	if !strings.Contains(f, "/") {
		a, err := netip.ParseAddr(f)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("%q is not a CIDR prefix or an address", f)
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(f)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not a CIDR prefix or an address", f)
	}
	if p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("%q has bits set after the prefix length: use %s", f, p.Masked())
	}
	if p.Addr().Is4In6() { // The check above makes sure that the length is 96 or more.
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p, nil
}

// The limits of Warnings: a shorter IPv4 or IPv6 prefix is very wide.
const (
	wideIPv4 = 8
	wideIPv6 = 16
)

// The loopback ranges for Warnings.
var (
	loopback4 = netip.MustParsePrefix("127.0.0.0/8")
	loopback6 = netip.MustParsePrefix("::1/128")
)

// Warnings returns a warning for each permitted network that is very wide (an IPv4
// prefix shorter than /8 or an IPv6 prefix shorter than /16), that contains
// loopback addresses, or that stays blocked. The server writes them to the log at
// the start.
func (p *Policy) Warnings() []string {
	if p == nil {
		return nil
	}
	var out []string
	for _, n := range p.allowed {
		if (n.Addr().Is4() && n.Bits() < wideIPv4) || (n.Addr().Is6() && n.Bits() < wideIPv6) {
			out = append(out, fmt.Sprintf("OATHID_OUTBOUND_ALLOWED_NETWORKS: %s is a very wide network: tenant staff can make OathID call each address in it", n))
		}
		if n.Overlaps(loopback4) || n.Overlaps(loopback6) {
			out = append(out, fmt.Sprintf("OATHID_OUTBOUND_ALLOWED_NETWORKS: %s contains a loopback address: tenant staff can make OathID call the services of its own host", n))
		}
		if p.staysBlocked(n) {
			out = append(out, fmt.Sprintf("OATHID_OUTBOUND_ALLOWED_NETWORKS: %s stays blocked: the outbound rule always refuses these addresses", n))
		}
	}
	return out
}

// staysBlocked tells if the rule refuses each address of the permitted network n.
// For one address, Blocked gives the result. For a network, the network must be in
// a range that is always blocked.
func (p *Policy) staysBlocked(n netip.Prefix) bool {
	if n.IsSingleIP() {
		return p.Blocked(n.Addr())
	}
	for _, b := range neverDestination {
		if b.Bits() <= n.Bits() && b.Contains(n.Addr()) {
			return true
		}
	}
	return nat64Range.Bits() <= n.Bits() && nat64Range.Contains(n.Addr()) && !n.Overlaps(wellKnownNAT64)
}

// metadataAddrs are the metadata and credential services of the clouds outside the
// link-local ranges. They stay blocked, also if a permitted network contains them.
// Sources: the documentation of each cloud, and the cloud-init datasources of the
// clouds. A metadata service on a public address that is not in this list cannot
// be blocked by this rule.
//
// These metadata addresses are in a link-local range of neverDestination. Thus they
// are not in the list:
//   - 169.254.169.254: AWS EC2 IMDS, Google Cloud, Microsoft Azure IMDS, Oracle
//     Cloud Infrastructure, OpenStack, DigitalOcean, IBM Cloud, Hetzner, Huawei
//     Cloud, Akamai and others
//   - 169.254.170.2: AWS ECS task metadata
//   - 169.254.170.23: AWS EKS Pod Identity Agent
//   - 169.254.0.23: Tencent Cloud
//   - 169.254.42.42: Scaleway
//   - fe80::a9fe:a9fe: Akamai and OpenStack over IPv6
var metadataAddrs = []netip.Addr{
	netip.MustParseAddr("fd00:ec2::254"),      // AWS EC2 IMDS over IPv6
	netip.MustParseAddr("fd00:ec2::23"),       // AWS EKS Pod Identity Agent over IPv6
	netip.MustParseAddr("fd20:ce::254"),       // Google Cloud metadata server over IPv6
	netip.MustParseAddr("168.63.129.16"),      // Microsoft Azure WireServer (platform configuration)
	netip.MustParseAddr("100.100.100.200"),    // Alibaba Cloud ECS metadata
	netip.MustParseAddr("192.0.0.192"),        // Oracle Cloud Classic metadata
	netip.MustParseAddr("fd00:c1::a9fe:a9fe"), // Oracle Cloud Infrastructure IMDS over IPv6 (cloud-init)
	netip.MustParseAddr("fd00:42::42"),        // Scaleway instance metadata over IPv6
	netip.MustParseAddr("fd00:a9fe:a9fe::1"),  // Akamai (Linode) metadata service over IPv6
}

// neverDestination are ranges that are never the address of a destination that a
// tenant configures. The rule blocks them, also if a permitted network contains
// them.
var neverDestination = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),             // "This network" (RFC 791): 0.0.0.0 is the host itself
	netip.MustParsePrefix("169.254.0.0/16"),        // IPv4 link-local
	netip.MustParsePrefix("fe80::/10"),             // IPv6 link-local
	netip.PrefixFrom(netip.IPv6Unspecified(), 128), // IPv6 unspecified (::): the host itself
}

// nat64Range is 64:ff9b::/32. The rule examines the IPv4 address in the well-known
// NAT64 prefix 64:ff9b::/96 (RFC 6052). The rest of the range is always blocked,
// with the local-use NAT64 prefix 64:ff9b:1::/48 (RFC 8215). In the rest of the
// range, the rule cannot know the position of the IPv4 address.
var (
	nat64Range     = netip.MustParsePrefix("64:ff9b::/32")
	wellKnownNAT64 = netip.MustParsePrefix("64:ff9b::/96")
)

// special are the ranges of the IANA special-purpose address registries (IPv4 and
// IPv6) that are not globally reachable. The rule also blocks the loopback, private
// and multicast addresses of package netip. These ranges are not in the list,
// because a different check blocks them:
//   - neverDestination: 0.0.0.0/8 and the link-local ranges
//   - nat64Range: the local-use NAT64 prefix 64:ff9b:1::/48 (RFC 8215)
//   - The IPv6 ranges outside 2000::/3, for example 100::/64 (discard only, RFC
//     6666), 5f00::/16 (SRv6 SIDs, RFC 9602), fec0::/10 (site-local, RFC 3879),
//     fc00::/7 (unique local) and ff00::/8 (multicast)
var special = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),   // Shared address space of carrier-grade NAT (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments (RFC 6890)
	netip.MustParsePrefix("192.0.2.0/24"),    // Documentation, TEST-NET-1 (RFC 5737)
	netip.MustParsePrefix("192.88.99.0/24"),  // 6to4 relay anycast, deprecated (RFC 7526)
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmark tests (RFC 2544)
	netip.MustParsePrefix("198.51.100.0/24"), // Documentation, TEST-NET-2 (RFC 5737)
	netip.MustParsePrefix("203.0.113.0/24"),  // Documentation, TEST-NET-3 (RFC 5737)
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved, and the limited broadcast address
	netip.MustParsePrefix("2001::/32"),       // Teredo (RFC 4380)
	netip.MustParsePrefix("2001:2::/48"),     // Benchmark tests (RFC 5180)
	netip.MustParsePrefix("2001:10::/28"),    // ORCHID, deprecated (RFC 4843)
	netip.MustParsePrefix("2001:db8::/32"),   // Documentation (RFC 3849)
	netip.MustParsePrefix("3fff::/20"),       // Documentation (RFC 9637)
}

// globalUnicast is the IPv6 global unicast range (RFC 4291). By default, the rule
// blocks an IPv6 address outside it, except in a range of embedding.
var globalUnicast = netip.MustParsePrefix("2000::/3")

// embedding are the IPv6 ranges that contain an IPv4 address at one place. The rule
// examines the IPv4 address too. The value is the byte offset of the IPv4 address.
var embedding = []struct {
	p   netip.Prefix
	off int
}{
	{wellKnownNAT64, 12},                           // NAT64 (RFC 6052)
	{netip.MustParsePrefix("::ffff:0:0:0/96"), 12}, // IPv4-translated, SIIT (RFC 2765)
	{netip.MustParsePrefix("::/96"), 12},           // IPv4-compatible, deprecated
	{netip.MustParsePrefix("2002::/16"), 2},        // 6to4 (RFC 3056)
}

// teredo is the Teredo prefix (RFC 4380). A Teredo address contains the IPv4 address
// of the Teredo server (bytes 4 to 7) and the IPv4 address of the client. The client
// address is in the bytes 12 to 15, with each bit inverted.
var teredo = netip.MustParsePrefix("2001::/32")

// embedded returns the IPv4 addresses in an IPv6 address of a range of embedding.
// For a Teredo address, it returns the server and the client.
func embedded(a netip.Addr) []netip.Addr {
	// :: and ::1 are in ::/96, but they are not IPv4-compatible addresses (RFC 4291,
	// section 2.5.5.1). neverDestination blocks ::. The loopback rule applies to ::1.
	if !a.Is6() || a == netip.IPv6Loopback() || a == netip.IPv6Unspecified() {
		return nil
	}
	b := a.As16()
	if teredo.Contains(a) {
		return []netip.Addr{
			netip.AddrFrom4([4]byte(b[4:8])),
			netip.AddrFrom4([4]byte{b[12] ^ 0xff, b[13] ^ 0xff, b[14] ^ 0xff, b[15] ^ 0xff}),
		}
	}
	for _, e := range embedding {
		if e.p.Contains(a) {
			return []netip.Addr{netip.AddrFrom4([4]byte(b[e.off : e.off+4]))}
		}
	}
	return nil
}

// inEmbedding tells if the address is in a range of embedding.
func inEmbedding(a netip.Addr) bool {
	for _, e := range embedding {
		if e.p.Contains(a) {
			return true
		}
	}
	return false
}

// alwaysBlocked tells if the rule always refuses the address. These addresses are
// the metadata addresses, the ranges of neverDestination, and nat64Range outside
// the well-known NAT64 prefix. No permitted network changes this.
func alwaysBlocked(a netip.Addr) bool {
	for _, m := range metadataAddrs {
		if a == m {
			return true
		}
	}
	for _, n := range neverDestination {
		if n.Contains(a) {
			return true
		}
	}
	return nat64Range.Contains(a) && !wellKnownNAT64.Contains(a)
}

// Blocked tells if the rule refuses the address. The checks, in this sequence:
//  1. An address of alwaysBlocked is always blocked.
//  2. An IPv6 address that contains a blocked IPv4 address is blocked. For a
//     Teredo address, the server and the client must be permitted.
//  3. An address of a permitted network is not blocked.
//  4. A loopback, private, multicast or special address is blocked.
//  5. An IPv6 address outside the global unicast range (2000::/3) is blocked,
//     except in a range of embedding.
func (p *Policy) Blocked(a netip.Addr) bool {
	if !a.IsValid() {
		return true
	}
	a = a.Unmap().WithZone("")
	if alwaysBlocked(a) {
		return true
	}
	for _, v4 := range embedded(a) {
		if p.Blocked(v4) {
			return true
		}
	}
	if p != nil {
		for _, n := range p.allowed {
			if n.Contains(a) {
				return false
			}
		}
	}
	// The link-local and unspecified addresses are in neverDestination. IsMulticast
	// contains the link-local and interface-local multicast addresses.
	if a.IsLoopback() || a.IsPrivate() || a.IsMulticast() {
		return true
	}
	for _, s := range special {
		if s.Contains(a) {
			return true
		}
	}
	if a.Is6() && !globalUnicast.Contains(a) && !inEmbedding(a) {
		return true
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
