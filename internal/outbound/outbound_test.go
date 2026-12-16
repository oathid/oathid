package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"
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
// contains them. This also applies inside an IPv6 address that contains an IPv4
// address.
func TestMetadataAlwaysBlocked(t *testing.T) {
	everything, err := Parse("0.0.0.0/0, ::/0")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range metadataAddrs {
		if !everything.Blocked(a) {
			t.Errorf("Blocked(%s) = false with all networks permitted", a)
		}
	}
	for _, s := range []string{"169.254.169.254", "fd00:ec2::254", "169.254.170.2", "100.100.100.200", "192.0.0.192",
		"168.63.129.16", "fd20:ce::254", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1",
		"::ffff:0:a9fe:a9fe", "64:ff9b:1:a9fe:a9:fe00::"} {
		if !everything.Blocked(netip.MustParseAddr(s)) {
			t.Errorf("Blocked(%s) = false with all networks permitted", s)
		}
	}
	// A different address of the same networks is permitted.
	for _, s := range []string{"169.254.169.1", "100.100.100.1", "10.0.0.1", "::1"} {
		if everything.Blocked(netip.MustParseAddr(s)) {
			t.Errorf("Blocked(%s) = true with all networks permitted", s)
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
