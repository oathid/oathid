package admin

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/store"
)

// exportIdentity returns all data of one identity as JSON, as GET /v1/session/export
// does for the person (issue #23). It writes the audit event identity.exported with
// the API key as the actor.
func (a *API) exportIdentity(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	iid := chi.URLParam(r, "identity_id")
	var doc *identity.Export
	err := a.d.Store.Tx(ctx, func(q *store.Q) error {
		var err error
		if doc, err = identity.BuildExport(ctx, q, tid, iid); err != nil {
			return err
		}
		return audit.Write(ctx, q, tid, audit.Entry{Action: "identity.exported", TargetType: "identity", TargetID: iid})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	w.Header().Set("Content-Disposition", identity.ExportDisposition)
	httpx.WriteJSON(w, http.StatusOK, doc)
}
