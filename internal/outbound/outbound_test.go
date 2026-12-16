package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

func TestBlockedByDefault(t *testing.T) {
	var p *Policy // nil: no permitted networks
	for _, c := range []struct {
		addr string
		want bool
	}{
		{"127.0.0.1", true},
		{"127.10.0.1", true},
		{"10.1.2.3", true},
		{"172.16.0.1", true},
		{"192.168.1.1", true},
		{"100.64.0.1", true}, // carrier-grade NAT
		{"169.254.10.1", true},
		{"0.0.0.0", true},
		{"255.255.255.255", true},
		{"224.0.0.1", true},
		{"192.0.0.1", true},     // IETF protocol assignments
		{"0.0.0.1", true},       // "this network"
		{"2001:10::1", true},    // ORCHID
		{"4000::1", true},       // IPv6 outside the global unicast range
		{"1::1", true},          // IPv6 outside the global unicast range
		{"e000::1", true},       // IPv6 outside the global unicast range
		{"192.0.2.10", true},    // documentation
		{"198.51.100.10", true}, // documentation
		{"203.0.113.10", true},  // documentation
		{"198.18.0.1", true},    // benchmark tests
		{"192.88.99.1", true},   // 6to4 relay anycast
		{"::1", true},
		{"::", true},
		{"fe80::1", true},
		{"fe80::1%en0", true},
		{"fc00::1", true},
		{"fd12:3456::1", true},
		{"fec0::1", true},
		{"ff02::1", true},
		{"2001:db8::1", true},     // documentation
		{"3fff::1", true},         // documentation
		{"2001::1", true},         // Teredo
		{"2001:2::1", true},       // benchmark tests
		{"5f00::1", true},         // SRv6
		{"100::1", true},          // discard only
		{"::ffff:10.0.0.1", true}, // IPv4-mapped
		{"::ffff:127.0.0.1", true},
		{"64:ff9b::a00:1", true},        // NAT64 of 10.0.0.1
		{"64:ff9b:1:a00:0:1::", true},   // local NAT64 (a /48 prefix)
		{"64:ff9b:1:808:8:800::", true}, // local NAT64 of 8.8.8.8: not globally reachable
		{"::ffff:0:a00:1", true},        // IPv4-translated 10.0.0.1
		{"::ffff:0:808:808", false},     // IPv4-translated 8.8.8.8
		{"2002:a00:1::1", true},         // 6to4 of 10.0.0.1
		{"8.8.8.8", false},              // public
		{"2001:4860:4860::8888", false},
		{"64:ff9b::808:808", false}, // NAT64 of 8.8.8.8
		{"::ffff:8.8.8.8", false},
	} {
		if got := p.Blocked(netip.MustParseAddr(c.addr)); got != c.want {
			t.Errorf("Blocked(%s) = %v, want %v", c.addr, got, c.want)
		}
	}
	if !p.Blocked(netip.Addr{}) {
		t.Error("the zero address must be blocked")
	}
}

func TestPermittedNetworks(t *testing.T) {
	p, err := Parse("10.20.0.0/16, fd00:1::/64, 127.0.0.1")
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
		{"127.0.0.1", false},
		{"10.21.0.1", true},
		{"fd00:2::5", true},
		{"127.0.0.2", true},
		{"192.168.1.1", true},
	} {
		if got := p.Blocked(netip.MustParseAddr(c.addr)); got != c.want {
			t.Errorf("Blocked(%s) with permitted networks = %v, want %v", c.addr, got, c.want)
		}
	}
}

// The metadata addresses of the clouds stay blocked, also if a permitted network
// contains them. The list is the table of docs/how-to/outbound-networks.md, not the
// list of the package. This also applies inside an IPv6 address that contains an
// IPv4 address.
func TestMetadataAlwaysBlocked(t *testing.T) {
	everything, err := Parse("0.0.0.0/0, ::/0")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		"169.254.169.254", "fd00:ec2::254", "169.254.170.2", "169.254.170.23", "fd00:ec2::23",
		"fd20:ce::254", "168.63.129.16", "100.100.100.200", "192.0.0.192", "fd00:c1::a9fe:a9fe",
		"169.254.0.23", "169.254.42.42", "fd00:42::42", "fd00:a9fe:a9fe::1", "fe80::a9fe:a9fe",
	} {
		if !everything.Blocked(netip.MustParseAddr(s)) {
			t.Errorf("Blocked(%s) = false with all networks permitted", s)
		}
	}
	for _, s := range []string{"::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1",
		"::ffff:0:a9fe:a9fe"} {
		if !everything.Blocked(netip.MustParseAddr(s)) {
			t.Errorf("Blocked(%s) = false with all networks permitted", s)
		}
	}
	// The link-local ranges and 0.0.0.0/8 stay blocked too. A connection to 0.0.0.0
	// or :: goes to the host itself.
	for _, s := range []string{"169.254.169.1", "169.254.0.1", "fe80::1", "fe80::a9fe:a9fe",
		"0.0.0.0", "0.1.2.3", "::ffff:0.0.0.0", "::"} {
		if !everything.Blocked(netip.MustParseAddr(s)) {
			t.Errorf("Blocked(%s) = false with all networks permitted", s)
		}
	}
	// A different address of the same networks is permitted.
	for _, s := range []string{"100.100.100.1", "10.0.0.1", "::1", "fd00:a9fe:a9fe::2"} {
		if everything.Blocked(netip.MustParseAddr(s)) {
			t.Errorf("Blocked(%s) = true with all networks permitted", s)
		}
	}
}

func TestParseNetworks(t *testing.T) {
	got, err := ParseNetworks(" 10.0.0.0/8,fd00::/8  192.168.0.0/24 10.9.8.7 fd00::1 ::ffff:172.16.0.0/108 ::ffff:10.1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.0.0.0/8", "fd00::/8", "192.168.0.0/24", "10.9.8.7/32", "fd00::1/128", "172.16.0.0/12", "10.1.2.3/32"}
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
	// White space of each kind, for example CRLF of an environment file, and two
	// equal networks.
	got, err = ParseNetworks("10.0.0.0/8\r\n192.168.0.0/16\r\n\v::ffff:10.0.0.0/104,10.0.0.0/8\u00a0fd00::1")
	if err != nil {
		t.Fatal(err)
	}
	if want := "[10.0.0.0/8 192.168.0.0/16 fd00::1/128]"; fmt.Sprint(got) != want {
		t.Errorf("got %v, want %s", got, want)
	}
	for _, bad := range []string{"10.0.0.256", "example.com/8", "10.0.0.0/33", "example.com", "fe80::1%en0",
		"10.1.2.3/8", "fd00::1/8", "::ffff:10.0.0.0/88"} {
		if _, err := ParseNetworks(bad); err == nil {
			t.Errorf("ParseNetworks(%q) gave no error", bad)
		}
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) gave no error", bad)
		}
	}
}

// New keeps a copy of the list: a change of the list of the caller does not change
// the policy.
func TestNewCopies(t *testing.T) {
	list := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	p := New(list)
	list[0] = netip.MustParsePrefix("192.168.0.0/16")
	if p.Blocked(netip.MustParseAddr("10.1.1.1")) || !p.Blocked(netip.MustParseAddr("192.168.1.1")) {
		t.Fatal("the policy changed with the list of the caller")
	}
}

func TestCheck(t *testing.T) {
	p, _ := Parse("127.0.0.1")
	if err := p.Check("127.0.0.1:443"); err != nil {
		t.Errorf("permitted address: %v", err)
	}
	for _, addr := range []string{"127.0.0.2:443", "[::1]:443", "169.254.169.254:80", "/tmp/socket", "example.com:443", ""} {
		if err := p.Check(addr); !errors.Is(err, ErrBlockedAddress) {
			t.Errorf("Check(%q) = %v, want ErrBlockedAddress", addr, err)
		}
	}
}

// The dialer examines the address of the connection after the DNS lookup: a name
// that resolves to a blocked address fails, and the dial of a permitted address
// works.
func TestDialerChecksTheDialedAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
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
	var none *Policy
	for _, addr := range []string{"localhost:" + port, "127.0.0.1:" + port} {
		if c, err := none.DialContext(ctx, "tcp", addr); !errors.Is(err, ErrBlockedAddress) {
			if c != nil {
				c.Close()
			}
			t.Errorf("a dial to %s without a permitted network gave %v, want ErrBlockedAddress", addr, err)
		}
	}
	loopback, _ := Parse("127.0.0.1/32")
	c, err := loopback.DialContext(ctx, "tcp4", "localhost:"+port)
	if err != nil {
		t.Fatalf("a dial to localhost with 127.0.0.1/32 permitted: %v", err)
	}
	c.Close()
	if _, err := loopback.DialContext(ctx, "udp", "127.0.0.1:"+port); err == nil {
		t.Error("a dial on the network udp gave no error")
	}
}

// One policy serves many callers at the same time (go test -race).
func TestConcurrentUse(t *testing.T) {
	p, _ := Parse("10.0.0.0/8")
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if p.Blocked(netip.MustParseAddr("10.1.2.3")) || !p.Blocked(netip.MustParseAddr("169.254.169.254")) {
					t.Error("wrong result")
					return
				}
			}
		}()
	}
	wg.Wait()
}

// 64:ff9b::/32 is always blocked, except the well-known NAT64 prefix 64:ff9b::/96.
// This contains the local-use NAT64 prefix 64:ff9b:1::/48, which OathID does not
// support.
func TestNAT64Range(t *testing.T) {
	p, err := Parse("0.0.0.0/0, ::/0, 64:ff9b::/32, 64:ff9b:1::/48")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		"64:ff9b:1::808:808",          // local-use NAT64, /96 layout of 8.8.8.8
		"64:ff9b:1:808:8:808:808:808", // local-use NAT64, 8.8.8.8 at each layout
		"64:ff9b:1:ffff:ffff:ffff:ffff:ffff",
		"64:ff9b:2::808:808",
		"64:ff9b:0:0:1::808:808",
		"64:ff9b:ffff:ffff:ffff:ffff:ffff:ffff",
	} {
		if !p.Blocked(netip.MustParseAddr(s)) {
			t.Errorf("Blocked(%s) = false with all networks permitted", s)
		}
	}
	for _, s := range []string{"64:ff9b::808:808", "64:ff9b::101:101"} {
		if p.Blocked(netip.MustParseAddr(s)) {
			t.Errorf("Blocked(%s) = true with all networks permitted", s)
		}
	}
	all6, _ := Parse("::/0")
	if !all6.Blocked(netip.MustParseAddr("64:ff9b::a00:1")) {
		t.Error("Blocked(64:ff9b::a00:1) = false with ::/0 permitted")
	}
}

// 168.63.129.16 (a8.3f.81.10, a metadata address) in each IPv6 form, with all
// networks permitted. The bytes of the IPv4 address are all different, thus an
// error in the position or the sequence of the bytes gives a different address,
// which is permitted.
func TestEmbeddedByteOrder(t *testing.T) {
	everything, err := Parse("0.0.0.0/0, ::/0")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ form, addr string }{
		{"local-use NAT64, /48 layout", "64:ff9b:1:a83f:81:1008:808:808"},
		{"local-use NAT64, /56 layout", "64:ff9b:1:8a8:3f:8110:808:808"},
		{"local-use NAT64, /64 layout", "64:ff9b:1:808:a8:3f81:1008:808"},
		{"local-use NAT64, /96 layout", "64:ff9b:1:808:8:808:a83f:8110"},
		{"Teredo server", "2001:0:a83f:8110::f7f7:f7f7"},
		{"Teredo client", "2001:0:808:808::57c0:7eef"},
		{"6to4", "2002:a83f:8110::1"},
		{"NAT64", "64:ff9b::a83f:8110"},
		{"IPv4-translated", "::ffff:0:a83f:8110"},
		{"IPv4-compatible", "::a83f:8110"},
	} {
		if !everything.Blocked(netip.MustParseAddr(c.addr)) {
			t.Errorf("%s: Blocked(%s) = false with all networks permitted", c.form, c.addr)
		}
	}
	// The same forms with 8.8.8.8 are permitted.
	for _, s := range []string{"2001:0:808:808::f7f7:f7f7", "2002:808:808::1", "64:ff9b::808:808",
		"::ffff:0:808:808", "::808:808"} {
		if everything.Blocked(netip.MustParseAddr(s)) {
			t.Errorf("Blocked(%s) = true with all networks permitted", s)
		}
	}
}

// The development example of the docs: the loopback addresses. ::1 is in ::/96,
// but it is not an IPv4-compatible address.
func TestLoopbackPermitted(t *testing.T) {
	var none *Policy
	dev, err := Parse("127.0.0.1/32,::1/128")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"127.0.0.1", "::1"} {
		if !none.Blocked(netip.MustParseAddr(s)) {
			t.Errorf("Blocked(%s) = false by default", s)
		}
		if dev.Blocked(netip.MustParseAddr(s)) {
			t.Errorf("Blocked(%s) = true with the loopback addresses permitted", s)
		}
	}
	if !dev.Blocked(netip.MustParseAddr("::2")) {
		t.Error("Blocked(::2) = false with the loopback addresses permitted")
	}
}

// A Teredo address contains the IPv4 address of the server and the inverted IPv4
// address of the client. Both must be permitted, also with ::/0 permitted.
func TestTeredo(t *testing.T) {
	all6, _ := Parse("::/0")
	for _, c := range []struct {
		addr string
		want bool
	}{
		{"2001:0:a00:1::f5ff:fffe", true},    // server 10.0.0.1, client 10.0.0.1
		{"2001:0:808:808::f5ff:fffe", true},  // server 8.8.8.8, client 10.0.0.1
		{"2001:0:a00:1::f7f7:f7f7", true},    // server 10.0.0.1, client 8.8.8.8
		{"2001:0:808:808::f7f7:f7f7", false}, // server 8.8.8.8, client 8.8.8.8
	} {
		if got := all6.Blocked(netip.MustParseAddr(c.addr)); got != c.want {
			t.Errorf("with ::/0 permitted: Blocked(%s) = %v, want %v", c.addr, got, c.want)
		}
	}
	var none *Policy
	if !none.Blocked(netip.MustParseAddr("2001:0:808:808::f7f7:f7f7")) {
		t.Error("a Teredo address is not blocked by default")
	}
}

// A permitted IPv6 network does not skip the examination of an IPv4 address in an
// IPv6 address: the IPv4 address must be permitted too.
func TestEmbeddedIPv4InPermittedIPv6(t *testing.T) {
	all6, _ := Parse("::/0")
	for _, s := range []string{"64:ff9b::7f00:1", "64:ff9b::a00:1", "2002:a00:1::1", "::7f00:1", "::ffff:0:a00:1"} {
		if !all6.Blocked(netip.MustParseAddr(s)) {
			t.Errorf("with ::/0 permitted: Blocked(%s) = false", s)
		}
	}
	for _, s := range []string{"64:ff9b::808:808", "2002:808:808::1", "4000::1"} {
		if all6.Blocked(netip.MustParseAddr(s)) {
			t.Errorf("with ::/0 permitted: Blocked(%s) = true", s)
		}
	}
	both, _ := Parse("::/0, 10.0.0.0/8")
	if both.Blocked(netip.MustParseAddr("64:ff9b::a00:1")) {
		t.Error("NAT64 of a permitted IPv4 address is blocked")
	}
	ula, _ := Parse("fd00:1::/64")
	if ula.Blocked(netip.MustParseAddr("fd00:1::5")) {
		t.Error("a permitted network outside the global unicast range is blocked")
	}
}

func TestWarnings(t *testing.T) {
	for _, c := range []struct {
		list string
		want []string
	}{
		{"", nil},
		{"10.0.0.0/8, fd00:1::/64", nil},
		{"127.0.0.2/32", []string{"loopback"}},
		{"127.1.0.0/16", []string{"loopback"}},
		{"0.0.0.0/0", []string{"very wide", "loopback"}},
		{"::/0", []string{"very wide", "loopback"}},
		{"127.0.0.1", []string{"loopback"}},
		{"::1", []string{"loopback"}},
		{"128.0.0.0/2", []string{"very wide"}},
		{"2000::/15", []string{"very wide"}},
		{"2001::/16", nil},
		{"0.0.0.0/8", []string{"stays blocked"}},
		{"169.254.0.0/16", []string{"stays blocked"}},
		{"169.254.169.254", []string{"stays blocked"}},
		{"fe80::/64", []string{"stays blocked"}},
		{"fd00:ec2::254", []string{"stays blocked"}},
		{"::", []string{"stays blocked"}},
		{"64:ff9b:1::/48", []string{"stays blocked"}},
		{"64:ff9b:1::/96", []string{"stays blocked"}},
		{"64:ff9b::/96", nil},
		{"64:ff9b::/32", nil},
		{"169.0.0.0/8", nil},
		{"10.0.0.0/8, 10.0.0.0/8, ::ffff:10.0.0.0/104", nil},
		{"127.0.0.1, 127.0.0.1", []string{"loopback"}},
	} {
		p, err := Parse(c.list)
		if err != nil {
			t.Fatal(err)
		}
		got := p.Warnings()
		if len(got) != len(c.want) {
			t.Errorf("%q: warnings %q, want %d", c.list, got, len(c.want))
			continue
		}
		for i, w := range c.want {
			if !strings.Contains(got[i], w) {
				t.Errorf("%q: warning %q, want %q", c.list, got[i], w)
			}
		}
	}
}

// embedded gives the IPv4 addresses of each IPv6 form. :: and ::1 are not
// IPv4-compatible addresses.
func TestEmbedded(t *testing.T) {
	for _, c := range []struct{ addr, want string }{
		{"::", "[]"},
		{"::1", "[]"},
		{"10.0.0.1", "[]"},
		{"2606:4700::1", "[]"},
		{"::a83f:8110", "[168.63.129.16]"},
		{"::ffff:0:a83f:8110", "[168.63.129.16]"},
		{"64:ff9b::a83f:8110", "[168.63.129.16]"},
		{"2002:a83f:8110::1", "[168.63.129.16]"},
		{"2001:0:a83f:8110::57c0:7eef", "[168.63.129.16 168.63.129.16]"},
		{"64:ff9b:1::a83f:8110", "[]"}, // always blocked: no examination
	} {
		if got := fmt.Sprint(embedded(netip.MustParseAddr(c.addr))); got != c.want {
			t.Errorf("embedded(%s) = %s, want %s", c.addr, got, c.want)
		}
	}
}
