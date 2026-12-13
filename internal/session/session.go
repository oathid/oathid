// Package session keeps sessions on the server. It sets and reads the session
// cookie, and revokes sessions with all their refresh tokens.
package session

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// CookieBase is the base name of the session cookie.
const CookieBase = "oathid_session"

// The causes of a revocation.
const (
	CauseSignOut         = "sign_out"
	CauseAdmin           = "admin"
	CauseRefreshReuse    = "refresh_token_reuse"
	CauseIdentityDeleted = "identity_deleted"
)

// The ACR values.
const (
	AAL1 = "urn:oathid:aal1"
	AAL2 = "urn:oathid:aal2"
)

// Manager makes, reads and revokes sessions.
type Manager struct {
	Store *store.Store
}

// New makes a session manager.
func New(s *store.Store) *Manager { return &Manager{Store: s} }

// CreateParams are the values of a new session.
type CreateParams struct {
	IdentityID string
	AMR        []string
	ACR        string
	ClientID   string
	IP         string
	UserAgent  string
}

func ptr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// Create inserts a session, its audit event and its oathid.session.created event.
// It returns the session and the secret token of the cookie. Call it in a
// transaction.
func (m *Manager) Create(ctx context.Context, q *store.Q, t *store.Tenant, p CreateParams) (*store.Session, string, error) {
	token := id.Secret(32)
	now := time.Now().UTC()
	ua := p.UserAgent
	if len(ua) > 512 {
		ua = ua[:512]
	}
	s := &store.Session{
		TenantID:        t.ID,
		ID:              id.New(id.Session),
		IdentityID:      p.IdentityID,
		TokenHash:       id.Hash(token),
		AMR:             p.AMR,
		ACR:             p.ACR,
		AuthenticatedAt: now,
		ExpiresAt:       now.Add(t.Settings.SessionTTL()),
		IPAddress:       ptr(p.IP),
		UserAgent:       ptr(ua),
	}
	if err := q.CreateSession(ctx, s); err != nil {
		return nil, "", err
	}
	if err := audit.Write(ctx, q, t.ID, audit.Entry{
		Action: "session.created", TargetType: "session", TargetID: s.ID,
		Details: map[string]any{"identity_id": s.IdentityID, "amr": s.AMR, "acr": s.ACR},
	}); err != nil {
		return nil, "", err
	}
	var clientID *string
	if p.ClientID != "" {
		clientID = &p.ClientID
	}
	if err := events.Emit(ctx, q, t.ID, events.SessionCreated, s.IdentityID, map[string]any{
		"session_id": s.ID, "identity_id": s.IdentityID, "amr": s.AMR, "acr": s.ACR, "client_id": clientID,
	}); err != nil {
		return nil, "", err
	}
	return s, token, nil
}

// SetCookie sets the session cookie.
func SetCookie(w http.ResponseWriter, t *store.Tenant, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     tenant.CookieName(t, CookieBase),
		Value:    token,
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,
		Secure:   tenant.Secure(t),
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearCookie removes the session cookie.
func ClearCookie(w http.ResponseWriter, t *store.Tenant) {
	http.SetCookie(w, &http.Cookie{
		Name:     tenant.CookieName(t, CookieBase),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   tenant.Secure(t),
		SameSite: http.SameSiteLaxMode,
	})
}

// ErrNoSession tells that the request has no active session.
var ErrNoSession = errors.New("session: no active session")

// FromRequest returns the active session of the session cookie of the request.
func (m *Manager) FromRequest(r *http.Request, t *store.Tenant) (*store.Session, error) {
	c, err := r.Cookie(tenant.CookieName(t, CookieBase))
	if err != nil || c.Value == "" {
		return nil, ErrNoSession
	}
	s, err := m.Store.Q().GetSessionByToken(r.Context(), t.ID, id.Hash(c.Value))
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNoSession
	}
	if err != nil {
		return nil, err
	}
	if !s.Active(time.Now()) {
		return nil, ErrNoSession
	}
	return s, nil
}

// Active returns the session if it is active.
func (m *Manager) Active(ctx context.Context, t *store.Tenant, sessionID string) (*store.Session, error) {
	s, err := m.Store.Q().GetSession(ctx, t.ID, sessionID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNoSession
	}
	if err != nil {
		return nil, err
	}
	if !s.Active(time.Now()) {
		return nil, ErrNoSession
	}
	return s, nil
}

// Revoke revokes a session and all its refresh tokens, and writes the audit event
// and the oathid.session.revoked event. Call it in a transaction.
func (m *Manager) Revoke(ctx context.Context, q *store.Q, tenantID string, s *store.Session, cause string, causeCodes []string) error {
	changed, err := q.RevokeSession(ctx, tenantID, s.ID, cause, time.Now().UTC())
	if err != nil || !changed {
		return err
	}
	if err := audit.Write(ctx, q, tenantID, audit.Entry{
		Action: "session.revoked", TargetType: "session", TargetID: s.ID, CauseCodes: causeCodes,
		Details: map[string]any{"identity_id": s.IdentityID, "cause": cause},
	}); err != nil {
		return err
	}
	return events.Emit(ctx, q, tenantID, events.SessionRevoked, s.IdentityID, map[string]any{
		"session_id": s.ID, "identity_id": s.IdentityID, "cause": cause,
	})
}

// RevokeAll revokes all active sessions of an identity. Call it in a transaction.
func (m *Manager) RevokeAll(ctx context.Context, q *store.Q, tenantID, identityID, cause string) error {
	ids, err := q.RevokeIdentitySessions(ctx, tenantID, identityID, cause, time.Now().UTC())
	if err != nil {
		return err
	}
	for _, sid := range ids {
		if err := audit.Write(ctx, q, tenantID, audit.Entry{
			Action: "session.revoked", TargetType: "session", TargetID: sid,
			Details: map[string]any{"identity_id": identityID, "cause": cause},
		}); err != nil {
			return err
		}
		if err := events.Emit(ctx, q, tenantID, events.SessionRevoked, identityID, map[string]any{
			"session_id": sid, "identity_id": identityID, "cause": cause,
		}); err != nil {
			return err
		}
	}
	return nil
}
