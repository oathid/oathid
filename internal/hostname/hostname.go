// Package hostname gives the canonical form of host names for the rules of the
// tenant hosts. Browsers do not separate cookies by port, thus the rules compare
// host names without the port.
package hostname

import (
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// MaxInput is the greatest length in bytes of the raw host input. Longer input is
// refused before the IDNA conversion, which costs CPU time for a long input. The
// rule of 253 bytes applies to the canonical ASCII form.
const MaxInput = 1024

// Canonical returns the canonical form of the host name of a domain, of a Host
// header or of the host of a URL (host or host:port). The canonical form is in lower
// case and in the IDNA ASCII form, without a dot at the end and without the port.
// Browsers do not separate cookies by port. Thus two values with the same canonical
// host share the cookies of a browser. It returns "" if the value is not a host
// name or an IP address.
func Canonical(hostport string) string {
	host, _, ok := splitHostPort(hostport)
	if !ok {
		return ""
	}
	return host
}

// CanonicalPort returns hostport with the canonical host (Canonical) and
// the port of hostport, if it has a port. It returns "" if the value is not a host
// name or an IP address.
func CanonicalPort(hostport string) string {
	host, port, ok := splitHostPort(hostport)
	if !ok {
		return ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port == "" {
		return host
	}
	return host + ":" + port
}

// DefaultPort returns the port that a browser does not send in the Host header for
// the URL scheme: "443" for https and "80" for http. For a different scheme it
// returns "".
func DefaultPort(scheme string) string {
	switch scheme {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

// URLHost returns the canonical host of the URL raw (Canonical), or "".
func URLHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return Canonical(u.Host)
}

// splitHostPort returns the canonical host and the port of hostport. The third
// result is false if the value is not a host name or an IP address.
func splitHostPort(hostport string) (host, port string, ok bool) {
	hostport = strings.TrimSpace(hostport)
	host = hostport
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || strings.Trim(p, "0123456789") != "" {
			return "", "", false
		}
		host, port = h, strconv.Itoa(n)
	} else if strings.HasPrefix(hostport, "[") && strings.HasSuffix(hostport, "]") {
		host = hostport[1 : len(hostport)-1]
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		// A zone is local to the computer.
		if ip.Zone() != "" {
			return "", "", false
		}
		return ip.String(), port, true
	}
	host = strings.TrimSuffix(host, ".")
	// The limit of 253 bytes applies to ASCII input here. For Unicode input, the
	// check of the ASCII form below applies: a valid IDN can have more UTF-8 bytes
	// than its ASCII form. MaxInput is a cheap limit of the raw input before IDNA.
	ascii := isASCII(host)
	if host == "" || len(host) > MaxInput || ascii && len(host) > 253 || strings.ContainsAny(host, "/?#@[]: \t") {
		return "", "", false
	}
	if ascii && !strings.Contains(strings.ToLower(host), "xn--") {
		host = strings.ToLower(host)
		if !validLabels(host) {
			return "", "", false
		}
	} else {
		a, err := idna.Lookup.ToASCII(host)
		if err != nil || a == "" {
			return "", "", false
		}
		// The ASCII form obeys the rules of an ASCII host name: IDNA does not
		// refuse an empty label or a long label.
		host = strings.ToLower(a)
		if len(host) > 253 || !validLabels(host) {
			return "", "", false
		}
		// Some Unicode input gives an ASCII form that the IDNA rules refuse. The
		// result must be stable: the ASCII form of the result is the same value.
		if b, err := idna.Lookup.ToASCII(host); err != nil || b != host {
			return "", "", false
		}
	}
	if endsInNumber(host) {
		// A browser parses such a host as an IPv4 address, also in a form with fewer
		// than 4 parts, in octal or in hexadecimal. Only the dotted decimal form of
		// an IPv4 address is permitted: netip.ParseAddr accepts only that form. The
		// host has no ":", thus it is not an IPv6 address.
		if _, err := netip.ParseAddr(host); err != nil {
			return "", "", false
		}
	}
	return host, port, true
}

// endsInNumber tells if the last label of the ASCII host name is a number: only
// digits, or "0x" and hexadecimal digits. The rule is from the URL Standard of
// WHATWG.
func endsInNumber(host string) bool {
	last := host[strings.LastIndexByte(host, '.')+1:]
	if last == "" {
		return false
	}
	if strings.Trim(last, "0123456789") == "" {
		return true
	}
	return strings.HasPrefix(last, "0x") && strings.Trim(last[2:], "0123456789abcdef") == ""
}

// validLabels tells if each label of the ASCII host name obeys these rules:
//   - It has 1 to 63 characters of the set a-z, 0-9, "-" and "_".
//   - It has no "-" at the start or at the end.
//
// The underscore occurs in the service names of a local stack.
func validLabels(host string) bool {
	for _, l := range strings.Split(host, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return false
		}
	}
	return true
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
