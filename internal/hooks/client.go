package hooks

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"syscall"
	"time"
)

// errBlockedAddress tells that an outbound call targets an address that OathId does
// not call.
var errBlockedAddress = errors.New("hooks: the address is not permitted for outbound calls")

// blocked tells if OathId refuses an outbound call to the address: link-local
// addresses (for example the metadata service of a cloud at 169.254.169.254), the
// unspecified address and multicast addresses. Loopback and private addresses stay
// permitted, because the extensions of a self-hosted install are on private networks.
func blocked(ip net.IP) bool {
	return ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified()
}

// OutboundClient returns the HTTP client for hooks and webhooks. It refuses blocked
// addresses after DNS resolution, and it does not follow redirects: a redirect is a
// failure of the call.
func OutboundClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil || blocked(ip) {
				return fmt.Errorf("%w: %s", errBlockedAddress, host)
			}
			return nil
		},
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = dialer.DialContext
	tr.Proxy = nil
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
