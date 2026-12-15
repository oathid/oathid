package admin

import "time"

// SetIdempotencyTouch sets the interval of the updates of the marker of a streamed
// request. It returns a function that sets the interval back.
func SetIdempotencyTouch(d time.Duration) func() {
	old := idempotencyTouch
	idempotencyTouch = d
	return func() { idempotencyTouch = old }
}

// SetImportTouch sets the interval of the updates of a job during its upload. It
// returns a function that sets the interval back.
func SetImportTouch(d time.Duration) func() {
	old := importTouch
	importTouch = d
	return func() { importTouch = old }
}
