package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

const sessionCols = `tenant_id, id, identity_id, token_hash, amr, acr, authenticated_at, expires_at, revoked_at,
	revoke_cause, ip_address, user_agent, created_at, methods`

func scanSession(row pgx.Row) (*Session, error) {
	var s Session
	if err := row.Scan(&s.TenantID, &s.ID, &s.IdentityID, &s.TokenHash, &s.AMR, &s.ACR, &s.AuthenticatedAt, &s.ExpiresAt,
		&s.RevokedAt, &s.RevokeCause, &s.IPAddress, &s.UserAgent, &s.CreatedAt, &s.Methods); err != nil {
		return nil, mapErr(err)
	}
	return &s, nil
}

// CreateSession inserts a session.
func (q *Q) CreateSession(ctx context.Context, s *Session) error {
	got, err := scanSession(q.db.QueryRow(ctx, `INSERT INTO sessions (tenant_id, id, identity_id, token_hash, amr, acr,
		authenticated_at, expires_at, ip_address, user_agent, methods) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING `+sessionCols,
		s.TenantID, s.ID, s.IdentityID, s.TokenHash, nz(s.AMR), s.ACR, s.AuthenticatedAt, s.ExpiresAt, s.IPAddress, s.UserAgent, nz(s.Methods)))
	if err != nil {
		return err
	}
	*s = *got
	return nil
}

// GetSession reads a session by ID.
func (q *Q) GetSession(ctx context.Context, tenantID, id string) (*Session, error) {
	return scanSession(q.db.QueryRow(ctx, `SELECT `+sessionCols+` FROM sessions WHERE tenant_id = $1 AND id = $2`, tenantID, id))
}

// GetSessionForNoKeyUpdate reads a session by ID and locks its row until the end of
// the transaction. A revocation of the session waits for the lock. The lock does not
// stop the insert of a row that refers to the session.
func (q *Q) GetSessionForNoKeyUpdate(ctx context.Context, tenantID, id string) (*Session, error) {
	return scanSession(q.db.QueryRow(ctx, `SELECT `+sessionCols+` FROM sessions WHERE tenant_id = $1 AND id = $2
		FOR NO KEY UPDATE`, tenantID, id))
}

// GetSessionForUpdate reads a session by ID and locks its row until the end of the
// transaction.
func (q *Q) GetSessionForUpdate(ctx context.Context, tenantID, id string) (*Session, error) {
	return scanSession(q.db.QueryRow(ctx, `SELECT `+sessionCols+` FROM sessions WHERE tenant_id = $1 AND id = $2 FOR UPDATE`,
		tenantID, id))
}

// UpdateSessionAuthentication writes a new authentication of an active session: the
// AMR values, the ACR value, the methods and the authentication time.
func (q *Q) UpdateSessionAuthentication(ctx context.Context, s *Session) error {
	return one(q.db.Exec(ctx, `UPDATE sessions SET amr = $3, acr = $4, methods = $5, authenticated_at = $6
		WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL`,
		s.TenantID, s.ID, nz(s.AMR), s.ACR, nz(s.Methods), s.AuthenticatedAt))
}

// GetSessionByToken reads a session by the hash of its cookie token.
func (q *Q) GetSessionByToken(ctx context.Context, tenantID string, tokenHash []byte) (*Session, error) {
	return scanSession(q.db.QueryRow(ctx, `SELECT `+sessionCols+` FROM sessions WHERE tenant_id = $1 AND token_hash = $2`,
		tenantID, tokenHash))
}

// ListSessions lists the sessions of an identity, the newest first.
func (q *Q) ListSessions(ctx context.Context, tenantID, identityID string, activeOnly bool, p Page) ([]*Session, string, error) {
	p = p.Norm()
	cursor := p.Cursor
	rows, err := q.db.Query(ctx, `SELECT `+sessionCols+` FROM sessions WHERE tenant_id = $1 AND identity_id = $2
		AND ($3 = '' OR id < $3) AND (NOT $4 OR (revoked_at IS NULL AND expires_at > now())) ORDER BY id DESC LIMIT $5`,
		tenantID, identityID, cursor, activeOnly, p.Limit+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var out []*Session
	for rows.Next() {
		s, err := scanSession(rows)
		if err != nil {
			return nil, "", err
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > p.Limit {
		out = out[:p.Limit]
		next = out[len(out)-1].ID
	}
	return out, next, nil
}

// RevokeSession revokes a session and all its refresh tokens. It returns false if
// the session was already revoked.
func (q *Q) RevokeSession(ctx context.Context, tenantID, id, cause string, at time.Time) (bool, error) {
	tag, err := q.db.Exec(ctx, `UPDATE sessions SET revoked_at = $3, revoke_cause = $4 WHERE tenant_id = $1 AND id = $2
		AND revoked_at IS NULL`, tenantID, id, at, cause)
	if err != nil {
		return false, err
	}
	if _, err := q.db.Exec(ctx, `UPDATE refresh_tokens SET revoked_at = $3 WHERE tenant_id = $1 AND session_id = $2
		AND revoked_at IS NULL`, tenantID, id, at); err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// RevokeIdentitySessions revokes all active sessions of an identity and returns
// their IDs.
func (q *Q) RevokeIdentitySessions(ctx context.Context, tenantID, identityID, cause string, at time.Time) ([]string, error) {
	rows, err := q.db.Query(ctx, `UPDATE sessions SET revoked_at = $3, revoke_cause = $4 WHERE tenant_id = $1
		AND identity_id = $2 AND revoked_at IS NULL RETURNING id`, tenantID, identityID, at, cause)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	if _, err := q.db.Exec(ctx, `UPDATE refresh_tokens SET revoked_at = $3 WHERE tenant_id = $1 AND identity_id = $2
		AND revoked_at IS NULL`, tenantID, identityID, at); err != nil {
		return nil, err
	}
	return ids, nil
}

// ---- Flows

const flowCols = `tenant_id, id, type, mode, state, client_id, step, return_to, csrf_token, browser_hash,
	flow_token_hash, data, result, version, expires_at, created_at, updated_at`

func scanFlow(row pgx.Row) (*Flow, error) {
	var f Flow
	var result []byte
	if err := row.Scan(&f.TenantID, &f.ID, &f.Type, &f.Mode, &f.State, &f.ClientID, &f.Step, &f.ReturnTo, &f.CSRFToken,
		&f.BrowserHash, &f.FlowTokenHash, &f.Data, &result, &f.Version, &f.ExpiresAt, &f.CreatedAt, &f.UpdatedAt); err != nil {
		return nil, mapErr(err)
	}
	if len(result) > 0 {
		f.Result = result
	}
	return &f, nil
}

// CreateFlow inserts a flow.
func (q *Q) CreateFlow(ctx context.Context, f *Flow) error {
	got, err := scanFlow(q.db.QueryRow(ctx, `INSERT INTO flows (tenant_id, id, type, mode, state, client_id, step, return_to,
		csrf_token, browser_hash, flow_token_hash, data, result, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING `+flowCols,
		f.TenantID, f.ID, f.Type, f.Mode, f.State, f.ClientID, f.Step, f.ReturnTo, f.CSRFToken, f.BrowserHash,
		f.FlowTokenHash, []byte(f.Data), nullJSON(f.Result), f.ExpiresAt))
	if err != nil {
		return err
	}
	*f = *got
	return nil
}

// GetFlow reads a flow.
func (q *Q) GetFlow(ctx context.Context, tenantID, id string) (*Flow, error) {
	return scanFlow(q.db.QueryRow(ctx, `SELECT `+flowCols+` FROM flows WHERE tenant_id = $1 AND id = $2`, tenantID, id))
}

// GetFlowForUpdate reads a flow and locks its row until the end of the transaction.
func (q *Q) GetFlowForUpdate(ctx context.Context, tenantID, id string) (*Flow, error) {
	return scanFlow(q.db.QueryRow(ctx, `SELECT `+flowCols+` FROM flows WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, tenantID, id))
}

// UpdateFlow writes the state of a flow if its version is the expected version. It
// also writes the browser binding: a sign-in link can move a flow to a different
// browser.
func (q *Q) UpdateFlow(ctx context.Context, f *Flow) error {
	got, err := scanFlow(q.db.QueryRow(ctx, `UPDATE flows SET state = $3, step = $4, data = $5, result = $6,
		csrf_token = $8, browser_hash = $9,
		version = version + 1, updated_at = now() WHERE tenant_id = $1 AND id = $2 AND version = $7 RETURNING `+flowCols,
		f.TenantID, f.ID, f.State, f.Step, []byte(f.Data), nullJSON(f.Result), f.Version, f.CSRFToken, f.BrowserHash))
	if err == ErrNotFound {
		return ErrVersion
	}
	if err != nil {
		return err
	}
	*f = *got
	return nil
}
