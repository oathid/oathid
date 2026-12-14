// Package replication has the interface replication.Replicator/v1 of the catalog. A
// replicator copies the data of an install to its other sites, for operation at
// more than one site.
//
// The package module registers the modules: module.ReplicatorV1 is this interface.
package replication

import "context"

// Replicator copies the data of an install to its other sites.
type Replicator interface {
	// Run copies the data until ctx ends. It returns nil when ctx ends, or an
	// error if it cannot continue.
	Run(ctx context.Context) error
}
