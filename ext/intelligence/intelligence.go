// Package intelligence has the interface intelligence.Source/v1 of the catalog. An
// intelligence source gives data to the risk engine, for example an IP reputation
// list or a list of bad devices.
//
// The package module registers the modules: module.IntelligenceSourceV1 is this
// interface.
package intelligence

import (
	"context"
	"net/netip"
)

// Subject is the item of a lookup of the risk engine.
type Subject struct {
	// TenantID is the ID of the tenant of the request.
	TenantID string
	// IP is the IP address of the request. The IP address is personal data: do not
	// write it to a log.
	IP netip.Addr
}

// Finding is one entry of the source that applies to the subject.
type Finding struct {
	// List is the name of the list of the entry in the source, for example
	// "ip_reputation".
	List string
}

// Source gives data to the risk engine. The core calls the methods from more than
// one goroutine at the same time.
type Source interface {
	// Lookup returns the entries of the source that apply to the subject. If no
	// entry applies, it returns no findings and no error. Lookup must be fast: it
	// does not send a request over the network for each subject.
	Lookup(ctx context.Context, s Subject) ([]Finding, error)
}
