package events

import (
	"context"

	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/store"
)

// WorkerConfig is the configuration of the outbox worker.
type WorkerConfig struct {
	Store     *store.Store
	MasterKey *keys.MasterKey
	// SMTPURL is the SMTP server, for example smtp://mailpit:1025.
	SMTPURL string
	// Console writes emails to stdout instead of SMTP (dev role without SMTP).
	Console bool
}

// Worker delivers the outbox entries.
type Worker struct {
	cfg WorkerConfig
}

// NewWorker makes a worker.
func NewWorker(cfg WorkerConfig) *Worker { return &Worker{cfg: cfg} }

// Run delivers outbox entries until ctx ends.
func (w *Worker) Run(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}
