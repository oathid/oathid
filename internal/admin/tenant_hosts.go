package admin

import (
	"github.com/oathid/oathid/internal/hostname"
)

// canonicalDomain returns the canonical form of a domain (hostname.CanonicalPort),
// or nil for no domain. The second result is false if the domain is not a host
// name.
func canonicalDomain(domain *string) (out *string, ok bool) {
	if domain == nil {
		return nil, true
	}
	c := hostname.CanonicalPort(*domain)
	if c == "" {
		return nil, false
	}
	return &c, true
}

// sameDomain tells if two domains have the same canonical form.
func sameDomain(a, b *string) bool {
	ca, okA := canonicalDomain(a)
	cb, okB := canonicalDomain(b)
	if !okA || !okB {
		return a == nil && b == nil || a != nil && b != nil && *a == *b
	}
	return ca == nil && cb == nil || ca != nil && cb != nil && *ca == *cb
}
