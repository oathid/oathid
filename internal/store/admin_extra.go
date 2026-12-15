package store

import "context"

// ListTenantsIn lists the tenants with the given IDs in the sequence of their IDs.
// The Admin API uses it for an API key that has a list of tenants.
func (q *Q) ListTenantsIn(ctx context.Context, ids []string, p Page) ([]*Tenant, string, error) {
	p = p.Norm()
	rows, err := q.db.Query(ctx, `SELECT `+tenantCols+` FROM tenants WHERE id = ANY ($1) AND id > $2 ORDER BY id LIMIT $3`,
		nz(ids), p.Cursor, p.Limit+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var out []*Tenant
	for rows.Next() {
		t, err := scanTenant(rows)
		if err != nil {
			return nil, "", err
		}
		out = append(out, t)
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

// GetAPIKey reads an API key by ID.
func (q *Q) GetAPIKey(ctx context.Context, id string) (*APIKey, error) {
	return scanAPIKey(q.db.QueryRow(ctx, `SELECT `+apiKeyCols+` FROM api_keys WHERE id = $1`, id))
}

// ClaimIdempotent inserts a marker for an idempotency key that is in progress
// (status 0). It returns true if the caller has the key. It returns false if a
// response or a marker for the key exists. A marker that is more than one minute
// old, or a response that is more than 24 hours old, is replaced.
func (q *Q) ClaimIdempotent(ctx context.Context, scope, key string, requestHash []byte) (bool, error) {
	var ok bool
	err := q.db.QueryRow(ctx, `INSERT INTO idempotency_keys (scope, key, request_hash, status, headers, body)
		VALUES ($1, $2, $3, 0, '{}', '') ON CONFLICT (scope, key) DO UPDATE SET request_hash = EXCLUDED.request_hash,
		status = 0, headers = '{}', body = '', created_at = now()
		WHERE idempotency_keys.created_at < now() - interval '24 hours'
		OR (idempotency_keys.status = 0 AND idempotency_keys.created_at < now() - interval '1 minute')
		RETURNING true`, scope, key, requestHash).Scan(&ok)
	if err := mapErr(err); err == ErrNotFound {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return ok, nil
}

// FinishIdempotent writes the response of a claimed idempotency key, and the hash of
// the request. The claim of a streamed request has no hash: the hash is known only
// after the handler read the body.
func (q *Q) FinishIdempotent(ctx context.Context, r *IdempotentResponse) error {
	headers := []byte(r.Headers)
	if len(headers) == 0 {
		headers = []byte("{}")
	}
	return one(q.db.Exec(ctx, `UPDATE idempotency_keys SET status = $3, headers = $4, body = $5, request_hash = $6
		WHERE scope = $1 AND key = $2 AND status = 0`, r.Scope, r.Key, r.Status, headers, r.Body, r.RequestHash))
}

// TouchIdempotent sets the time of the marker of a claimed idempotency key to now.
// Thus a request that takes more than one minute keeps its key (ClaimIdempotent).
func (q *Q) TouchIdempotent(ctx context.Context, scope, key string) error {
	_, err := q.db.Exec(ctx, `UPDATE idempotency_keys SET created_at = now() WHERE scope = $1 AND key = $2 AND status = 0`,
		scope, key)
	return err
}

// ReleaseIdempotent removes the marker of a claimed idempotency key that got no
// response to store.
func (q *Q) ReleaseIdempotent(ctx context.Context, scope, key string) error {
	_, err := q.db.Exec(ctx, `DELETE FROM idempotency_keys WHERE scope = $1 AND key = $2 AND status = 0`, scope, key)
	return err
}
