package flow

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// maxSessionCursor is the maximum length of the cursor of GET /v1/sessions.
const maxSessionCursor = 200

// sessionDevice is the device of the SessionSummary schema. The person sees only the
// sessions of the own identity, thus the IP address is permitted here. Never write
// it to a log or a metric.
type sessionDevice struct {
	UserAgent *string `json:"user_agent"`
	IPAddress *string `json:"ip_address"`
}

// sessionSummary is the SessionSummary schema.
type sessionSummary struct {
	ID              string        `json:"id"`
	Current         bool          `json:"current"`
	AuthenticatedAt string        `json:"authenticated_at"`
	CreatedAt       string        `json:"created_at"`
	ExpiresAt       string        `json:"expires_at"`
	AMR             []string      `json:"amr"`
	ACR             string        `json:"acr"`
	Device          sessionDevice `json:"device"`
}

// sessionList is the SessionList schema.
type sessionList struct {
	Data       []sessionSummary `json:"data"`
	NextCursor *string          `json:"next_cursor"`
}

// sessionPage reads the limit and the cursor of GET /v1/sessions.
func sessionPage(r *http.Request) (store.Page, error) {
	q := r.URL.Query()
	p := store.Page{Limit: 50, Cursor: q.Get("cursor")}
	if len(p.Cursor) > maxSessionCursor {
		return p, httpx.Invalid(httpx.FieldError{Pointer: "/cursor", Code: "invalid", Detail: "the query parameter cursor is not valid"})
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			return p, httpx.Invalid(httpx.FieldError{Pointer: "/limit", Code: "out_of_range",
				Detail: "the query parameter limit must be an integer from 1 to 200"})
		}
		p.Limit = n
	}
	return p, nil
}

// handleListSessions lists the active sessions of the identity of the current
// session, the newest first.
func (e *Engine) handleListSessions(w http.ResponseWriter, r *http.Request) {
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
	ss, next, err := e.d.Store.Q().ListSessions(ctx, t.ID, cur.IdentityID, true, p)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	out := sessionList{Data: make([]sessionSummary, 0, len(ss))}
	for _, s := range ss {
		amr := s.AMR
		if amr == nil {
			amr = []string{}
		}
		out.Data = append(out.Data, sessionSummary{
			ID:              s.ID,
			Current:         s.ID == cur.ID,
			AuthenticatedAt: s.AuthenticatedAt.UTC().Format(time.RFC3339),
			CreatedAt:       s.CreatedAt.UTC().Format(time.RFC3339),
			ExpiresAt:       s.ExpiresAt.UTC().Format(time.RFC3339),
			AMR:             amr,
			ACR:             s.ACR,
			Device:          sessionDevice{UserAgent: s.UserAgent, IPAddress: s.IPAddress},
		})
	}
	if next != "" {
		out.NextCursor = &next
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

// handleRevokeSession revokes one active session of the identity of the current
// session, with all its refresh tokens. A session of a different identity, an unknown
// session and a session that is not active give the same 404 response.
func (e *Engine) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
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
	sid := chi.URLParam(r, "session_id")
	if sid == "" || len(sid) > 200 {
		httpx.NotFound(w, r)
		return
	}
	ctx = audit.WithActor(ctx, audit.Actor{Type: audit.ActorIdentity, ID: cur.IdentityID, IP: httpx.ClientIP(r)})
	err = e.d.Store.Tx(ctx, func(q *store.Q) error {
		return e.revokeOwnSession(ctx, q, t, cur.IdentityID, sid, time.Now())
	})
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	if sid == cur.ID {
		session.ClearCookie(w, t)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// revokeOwnSession revokes the active session sid of the identity, with all its
// refresh tokens, as a sign-out. The session gets the audit event session.revoked and
// the event oathid.session.revoked with the cause sign_out. The actor of ctx is
// the actor of the audit event. A session of a different identity, an unknown
// session and a session that is not active give the problem not_found. Call it in a
// transaction.
func (e *Engine) revokeOwnSession(ctx context.Context, q *store.Q, t *store.Tenant, identityID, sid string, now time.Time) error {
	// The row lock makes a second request for the same session wait, and then see
	// the revoked session (404).
	s, err := q.GetSessionForUpdate(ctx, t.ID, sid)
	if errors.Is(err, store.ErrNotFound) {
		return httpx.E(httpx.ErrNotFound, "")
	}
	if err != nil {
		return err
	}
	if s.IdentityID != identityID || !s.Active(now) {
		return httpx.E(httpx.ErrNotFound, "")
	}
	return e.d.Sessions.Revoke(ctx, q, t.ID, s, session.CauseSignOut, nil)
}
