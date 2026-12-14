package flow

import (
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/device"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// maxDeviceID is the maximum length of a device ID in a path.
const maxDeviceID = 64

// deviceSummary is the DeviceSummary schema. The person sees only the devices of the
// own identity. Never write the device ID to a log or a metric label.
type deviceSummary struct {
	ID         string  `json:"id"`
	Current    bool    `json:"current"`
	CreatedAt  string  `json:"created_at"`
	LastUsedAt string  `json:"last_used_at"`
	UserAgent  *string `json:"user_agent"`
}

// deviceList is the DeviceList schema.
type deviceList struct {
	Data       []deviceSummary `json:"data"`
	NextCursor *string         `json:"next_cursor"`
}

// handleListDevices lists the active known devices of the identity of the current
// session, the newest first (issue #142).
func (e *Engine) handleListDevices(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t := tenant.FromContext(ctx)
	if t == nil {
		httpx.NotFound(w, r)
		return
	}
	cur, err := e.currentSession(r, t)
	if errors.Is(err, session.ErrNoSession) {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrUnauthenticated, ""))
		return
	}
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	p, err := sessionPage(r)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	q := e.d.Store.Q()
	now := time.Now().UTC()
	ds, next, err := q.ListDevices(ctx, t.ID, cur.IdentityID, now, p)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	// The device of the device cookie of the request is the current device.
	this, _, err := device.Lookup(ctx, q, r, t, now)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	out := deviceList{Data: make([]deviceSummary, 0, len(ds))}
	for _, d := range ds {
		out.Data = append(out.Data, deviceSummary{
			ID:         d.ID,
			Current:    this != nil && this.ID == d.ID,
			CreatedAt:  d.CreatedAt.UTC().Format(time.RFC3339),
			LastUsedAt: d.LastUsedAt.UTC().Format(time.RFC3339),
			UserAgent:  d.UserAgent,
		})
	}
	if next != "" {
		out.NextCursor = &next
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.WriteJSON(w, http.StatusOK, out)
}

// handleRevokeDevice revokes one active known device of the identity of the current
// session (issue #142). Then its device cookie gives the shared counters. A device of
// a different identity, an unknown device and a device that is not active give the
// same 404 response. The revocation of the current device also removes the device
// cookie.
func (e *Engine) handleRevokeDevice(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t := tenant.FromContext(ctx)
	if t == nil {
		httpx.NotFound(w, r)
		return
	}
	cur, err := e.currentSession(r, t)
	if errors.Is(err, session.ErrNoSession) {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrUnauthenticated, ""))
		return
	}
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	if err := checkCSRF(r, t); err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	did := chi.URLParam(r, "device_id")
	if !id.HasPrefix(did, id.Device) || len(did) > maxDeviceID {
		httpx.NotFound(w, r)
		return
	}
	ctx = audit.WithActor(ctx, audit.Actor{Type: audit.ActorIdentity, ID: cur.IdentityID, IP: httpx.ClientIP(r)})
	now := time.Now().UTC()
	err = e.d.Store.Tx(ctx, func(q *store.Q) error {
		// The row lock makes a second request for the same device wait, and then see
		// the revoked device (404).
		d, err := q.GetDeviceForUpdate(ctx, t.ID, did)
		if errors.Is(err, store.ErrNotFound) {
			return httpx.E(httpx.ErrNotFound, "")
		}
		if err != nil {
			return err
		}
		if d.IdentityID != cur.IdentityID || !d.Active(now) {
			return httpx.E(httpx.ErrNotFound, "")
		}
		_, err = device.Revoke(ctx, q, t, d, device.CausePerson, now)
		return err
	})
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	if device.CookieID(r, t) == did {
		device.ClearCookie(w, t)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}
