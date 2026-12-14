package flow

import (
	"errors"
	"net/http"
	"time"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// handleExport returns all data of the identity of the current session as JSON
// (issue #23). The export gives all personal data in one response. Thus it must
// have a recent authentication (record 0024). Else the response is the problem
// reauthentication_required with the maximum age of the tenant.
func (e *Engine) handleExport(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t := tenant.FromContext(ctx)
	if t == nil {
		httpx.NotFound(w, r)
		return
	}
	s, err := e.currentSession(r, t)
	if errors.Is(err, session.ErrNoSession) {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrUnauthenticated, ""))
		return
	}
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	maxAge := t.Settings.ReauthenticationMaxAge()
	if time.Since(s.AuthenticatedAt) > maxAge {
		httpx.WriteProblem(w, r, &httpx.Error{Code: httpx.ErrReauthenticationRequired, MaxAge: int(maxAge / time.Second)})
		return
	}
	ctx = audit.WithActor(ctx, audit.Actor{Type: audit.ActorIdentity, ID: s.IdentityID, IP: httpx.ClientIP(r)})
	var doc *identity.Export
	err = e.d.Store.Tx(ctx, func(q *store.Q) error {
		var err error
		if doc, err = identity.BuildExport(ctx, q, t.ID, s.IdentityID); err != nil {
			return err
		}
		return audit.Write(ctx, q, t.ID, audit.Entry{Action: "identity.exported", TargetType: "identity", TargetID: s.IdentityID})
	})
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteProblem(w, r, httpx.E(httpx.ErrUnauthenticated, ""))
		return
	}
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	w.Header().Set("Content-Disposition", identity.ExportDisposition)
	httpx.WriteJSON(w, http.StatusOK, doc)
}
