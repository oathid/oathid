package hostname_test

import (
	"strings"
	"testing"
	"time"

	"golang.org/x/net/idna"

	"github.com/oathid/oathid/internal/hostname"
)

// TestCanonical: the canonical host is in lower case, in the IDNA ASCII form,
// without a dot at the end and without the port. CanonicalPort keeps the port.
func TestCanonical(t *testing.T) {
	cases := []struct{ in, host, hostPort string }{
		{"alpha.example.com", "alpha.example.com", "alpha.example.com"},
		{"ALPHA.Example.COM.", "alpha.example.com", "alpha.example.com"},
		{"alpha.example.com:8443", "alpha.example.com", "alpha.example.com:8443"},
		{"alpha.example.com.:8443", "alpha.example.com", "alpha.example.com:8443"},
		{"Bücher.example", "xn--bcher-kva.example", "xn--bcher-kva.example"},
		{"XN--BCHER-KVA.EXAMPLE.", "xn--bcher-kva.example", "xn--bcher-kva.example"},
		{"bücher.example:9000", "xn--bcher-kva.example", "xn--bcher-kva.example:9000"},
		{"127.0.0.1:8080", "127.0.0.1", "127.0.0.1:8080"},
		{"[::1]:8080", "::1", "[::1]:8080"},
		{"[::1]", "::1", "[::1]"},
		{"localhost:8000", "localhost", "localhost:8000"},
		{"alpha.example.com:08443", "alpha.example.com", "alpha.example.com:8443"},
		{"alpha.example.com:0", "", ""},
		{"alpha.example.com:65536", "", ""},
		{"alpha.example.com:+80", "", ""},
		{"", "", ""},
		{".", "", ""},
		{"a/b", "", ""},
		{"host:port", "", ""},
		{"xn--zz-invalid--.example", "", ""},
		{"a..example.com", "", ""},
		{"-bad-.example.com", "", ""},
		{"bad-.example.com", "", ""},
		{"oathid_app:8080", "oathid_app", "oathid_app:8080"},
		// A label with "xn--" must be punycode that IDNA accepts.
		{"xn--a.example", "", ""},
		{"XN--A.example", "", ""},
		{"xn--.example", "", ""},
		// The ASCII form of a Unicode host obeys the rules of an ASCII host name.
		{"ü..example", "", ""},
		{"ü." + strings.Repeat("a", 64) + ".example", "", ""},
		{"ü." + strings.Repeat("a", 63) + ".example", "xn--tda." + strings.Repeat("a", 63) + ".example", "xn--tda." + strings.Repeat("a", 63) + ".example"},
		{"a!b.example.com", "", ""},
		// One dot at the end is removed. Two dots give an empty label.
		{"ü.example..", "", ""},
		{"a.example..", "", ""},
		{"İ.example", "xn--i-9bb.example", "xn--i-9bb.example"},
		{"ü.example.", "xn--tda.example", "xn--tda.example"},
		// A host that is too long for the raw limit.
		{strings.Repeat("ü", 1100) + ".example", "", ""},
		// Some Unicode input has an ASCII form that the IDNA rules refuse.
		{"ℶA", "", ""},
		{"ℶa.example", "", ""},
		{"a.ℶA.example:8443", "", ""},
		// The ASCII form of this host has more bytes than the UTF-8 form. The check
		// of 253 bytes after IDNA refuses it.
		{strings.Repeat("ü.", 40) + "example", "", ""},
		// IPv6: each spelling of one address has one canonical form. A zone is not
		// permitted. An IPv4-mapped address stays an IPv6 address.
		{"[0:0:0:0:0:0:0:1]:8443", "::1", "[::1]:8443"},
		{"[0000::0001]", "::1", "[::1]"},
		{"[2001:DB8::1]", "2001:db8::1", "[2001:db8::1]"},
		{"[fe80::1%25en0]:8443", "", ""},
		{"[::ffff:127.0.0.1]", "::ffff:127.0.0.1", "[::ffff:127.0.0.1]"},
		// A host that ends in a number is an IPv4 address in the dotted decimal form,
		// or it is not permitted. A browser reads the other forms as IPv4 addresses.
		{"127.0.0.1.", "127.0.0.1", "127.0.0.1"},
		{"127.0.0.1.:8080", "127.0.0.1", "127.0.0.1:8080"},
		{"127.1", "", ""},
		{"2130706433", "", ""},
		{"0x7f.0.0.1", "", ""},
		{"0X7F000001", "", ""},
		{"0177.0.0.1", "", ""},
		{"127.0.0.01", "", ""},
		{"999.1.1.1", "", ""},
		{"alpha.example.123", "", ""},
		{"alpha.0x", "", ""},
		{"１２７.０.０.１", "127.0.0.1", "127.0.0.1"},
		{"１２７.１", "", ""},
		{"alpha.0x1g", "alpha.0x1g", "alpha.0x1g"},
		{"1.alpha.example", "1.alpha.example", "1.alpha.example"},
	}
	for _, c := range cases {
		if got := hostname.Canonical(c.in); got != c.host {
			t.Errorf("Canonical(%q) = %q, want %q", c.in, got, c.host)
		}
		if got := hostname.CanonicalPort(c.in); got != c.hostPort {
			t.Errorf("CanonicalPort(%q) = %q, want %q", c.in, got, c.hostPort)
		}
	}
	if got := hostname.URLHost("https://ALPHA.example.com.:8443/t/x"); got != "alpha.example.com" {
		t.Errorf("URLHost = %q", got)
	}
}

// TestCanonicalLongIDN: the limit of 253 bytes applies to the ASCII form of a Unicode
// host name. A valid IDN can have more than 253 UTF-8 bytes and an ASCII form of 253
// bytes or less.
func TestCanonicalLongIDN(t *testing.T) {
	label := strings.Repeat("é", 50)
	in := strings.Join([]string{label, label, label, label}, ".")
	if len(in) <= 253 {
		t.Fatalf("the test host has %d bytes, want more than 253", len(in))
	}
	want, err := idna.Lookup.ToASCII(in)
	if err != nil || len(want) > 253 {
		t.Fatalf("ASCII form: %q %v", want, err)
	}
	if got := hostname.Canonical(in); got != want {
		t.Errorf("Canonical(long IDN) = %q, want %q", got, want)
	}
	// ASCII input over 253 bytes stays refused.
	if got := hostname.Canonical(strings.Repeat("a.", 127) + "a"); got != "" {
		t.Errorf("Canonical(255 ASCII bytes) = %q, want empty", got)
	}
}

// TestCanonicalLongInputIsFast: a long host with non-ASCII bytes (for example from the
// absolute-form target of a request) is refused before the IDNA conversion.
func TestCanonicalLongInputIsFast(t *testing.T) {
	long := strings.Repeat("ü.", 32*1024) + "example" // 96 KiB, many labels
	start := time.Now()
	for range 100 {
		if got := hostname.Canonical(long); got != "" {
			t.Fatalf("Canonical(96 KiB) = %.20q, want empty", got)
		}
	}
	if d := time.Since(start); d > 50*time.Millisecond {
		t.Fatalf("100 calls with a 96 KiB host took %v, want less than 50 ms", d)
	}
}
