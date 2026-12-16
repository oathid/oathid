package events

import "time"

// LeaseOf returns the lease of the entries of the worker.
func LeaseOf(w *Worker) time.Duration { return w.lease() }

// The values of the worker for the tests.
const (
	ResultTimeout        = resultTimeout
	ErrorTextNotRecorded = errorTextNotRecorded
	KeptEmailWait        = keptEmailWait
	HoldLimit            = holdLimit
)
