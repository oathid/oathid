package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// ---- Auth requests

const authRequestCols = `tenant_id, id, client_id, redirect_uri, scopes, state, nonce, response_type, response_mode,
	code_challenge, code_challenge_method, subject, session_id, auth_time, amr, acr, done, code_hash, created_at, expires_at`

func scanAuthRequest(row pgx.Row) (*AuthRequest, error) {
	var a AuthRequest
	if err := row.Scan(&a.TenantID, &a.ID, &a.ClientID, &a.RedirectURI, &a.Scopes, &a.State, &a.Nonce, &a.ResponseType,
		&a.ResponseMode, &a.CodeChallenge, &a.CodeChallengeMethod, &a.Subject, &a.SessionID, &a.AuthTime, &a.AMR, &a.ACR,
		&a.Done, &a.CodeHash, &a.CreatedAt, &a.ExpiresAt); err != nil {
		return nil, mapErr(err)
	}
	return &a, nil
}

// CreateAuthRequest inserts an auth request.
func (q *Q) CreateAuthRequest(ctx context.Context, a *AuthRequest) error {
	got, err := scanAuthRequest(q.db.QueryRow(ctx, `INSERT INTO auth_requests (tenant_id, id, client_id, redirect_uri, scopes,
		state, nonce, response_type, response_mode, code_challenge, code_challenge_method, subject, session_id, auth_time,
		amr, acr, done, code_hash, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
		RETURNING `+authRequestCols, a.TenantID, a.ID, a.ClientID, a.RedirectURI, nz(a.Scopes), a.State, a.Nonce,
		a.ResponseType, a.ResponseMode, a.CodeChallenge, a.CodeChallengeMethod, a.Subject, a.SessionID, a.AuthTime,
		nz(a.AMR), a.ACR, a.Done, a.CodeHash, a.ExpiresAt))
	if err != nil {
		return err
	}
	*a = *got
	return nil
}

// GetAuthRequest reads an auth request.
func (q *Q) GetAuthRequest(ctx context.Context, tenantID, id string) (*AuthRequest, error) {
	return scanAuthRequest(q.db.QueryRow(ctx, `SELECT `+authRequestCols+` FROM auth_requests WHERE tenant_id = $1 AND id = $2`,
		tenantID, id))
}

// GetAuthRequestByCode reads an auth request by the hash of its code. It locks the
// row until the end of the transaction. Thus two exchanges of one code occur one
// after the other.
func (q *Q) GetAuthRequestByCode(ctx context.Context, tenantID string, codeHash []byte) (*AuthRequest, error) {
	return scanAuthRequest(q.db.QueryRow(ctx, `SELECT `+authRequestCols+` FROM auth_requests WHERE tenant_id = $1 AND code_hash = $2
		FOR UPDATE`, tenantID, codeHash))
}

// SetAuthRequestCode stores the hash of the code of an auth request.
func (q *Q) SetAuthRequestCode(ctx context.Context, tenantID, id string, codeHash []byte) error {
	return one(q.db.Exec(ctx, `UPDATE auth_requests SET code_hash = $3 WHERE tenant_id = $1 AND id = $2`, tenantID, id, codeHash))
}

// CompleteAuthRequest marks an auth request as done for a subject and a session.
func (q *Q) CompleteAuthRequest(ctx context.Context, a *AuthRequest) error {
	return one(q.db.Exec(ctx, `UPDATE auth_requests SET subject = $3, session_id = $4, auth_time = $5, amr = $6, acr = $7,
		done = true WHERE tenant_id = $1 AND id = $2`, a.TenantID, a.ID, a.Subject, a.SessionID, a.AuthTime, nz(a.AMR), a.ACR))
}

// MarkAuthRequestUsed marks the auth request of a code that an exchange uses: done
// becomes false and the expiry becomes until. Thus an auth request with a code
// hash and done false is a used code. It returns false if the auth request is
// not done, for example because a different exchange used the code first.
func (q *Q) MarkAuthRequestUsed(ctx context.Context, tenantID, id string, until time.Time) (bool, error) {
	tag, err := q.db.Exec(ctx, `UPDATE auth_requests SET done = false, expires_at = $3
		WHERE tenant_id = $1 AND id = $2 AND done`, tenantID, id, until)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// DeleteClientCodes removes the codes of the client that it did not exchange (done)
// and that have one of the redirect URIs. It keeps the used codes: a used code gives
// no tokens, and it lets the token endpoint find a second exchange of a code (RFC
// 6749, section 4.1.2). It returns the count of the removed codes.
func (q *Q) DeleteClientCodes(ctx context.Context, tenantID, clientID string, redirectURIs []string) (int64, error) {
	tag, err := q.db.Exec(ctx, `DELETE FROM auth_requests WHERE tenant_id = $1 AND client_id = $2
		AND redirect_uri = ANY($3) AND done`, tenantID, clientID, redirectURIs)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// dropScopesSQL is the new value of a scopes column: the scopes that are not in the
// parameter $3, in their sequence and without duplicates.
const dropScopesSQL = `ARRAY(SELECT s FROM unnest(scopes) WITH ORDINALITY AS u(s, n) WHERE s <> ALL($3::text[])
	GROUP BY s ORDER BY min(n))`

// RemoveRefreshTokenScopes removes the scopes drop from the active refresh tokens of
// the client. An active refresh token is not used and not revoked. The used and
// revoked refresh tokens give no new tokens, thus their rows stay as the record of
// the issue. The function also changes expired refresh tokens: such a change costs
// little and has no clock difference. It returns the count of the changed refresh
// tokens.
func (q *Q) RemoveRefreshTokenScopes(ctx context.Context, tenantID, clientID string, drop []string) (int64, error) {
	tag, err := q.db.Exec(ctx, `UPDATE refresh_tokens SET scopes = `+dropScopesSQL+` WHERE tenant_id = $1
		AND client_id = $2 AND revoked_at IS NULL AND used_at IS NULL AND scopes && $3::text[]`,
		tenantID, clientID, nz(drop))
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// RemoveCodeScopes removes the scopes drop from the codes of the client: the pending
// codes, and the used codes. An exchange of a used code can be in progress: it reads
// the scopes of the code again before its issue (codeIssue). A used code that comes
// back gives no tokens, thus its scopes have no other effect. The function also
// changes expired codes. It returns the count of the changed codes.
func (q *Q) RemoveCodeScopes(ctx context.Context, tenantID, clientID string, drop []string) (int64, error) {
	tag, err := q.db.Exec(ctx, `UPDATE auth_requests SET scopes = `+dropScopesSQL+` WHERE tenant_id = $1
		AND client_id = $2 AND scopes && $3::text[]`, tenantID, clientID, nz(drop))
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// DeleteAuthRequest removes an auth request. It returns ErrNotFound if it does not
// exist, thus a code can be used one time only.
func (q *Q) DeleteAuthRequest(ctx context.Context, tenantID, id string) error {
	return one(q.db.Exec(ctx, `DELETE FROM auth_requests WHERE tenant_id = $1 AND id = $2`, tenantID, id))
}

// ---- Refresh tokens

const refreshCols = `tenant_id, id, token_hash, session_id, identity_id, client_id, scopes, audience, auth_time, amr, acr,
	created_at, expires_at, used_at, revoked_at`

func scanRefresh(row pgx.Row) (*RefreshToken, error) {
	var t RefreshToken
	if err := row.Scan(&t.TenantID, &t.ID, &t.TokenHash, &t.SessionID, &t.IdentityID, &t.ClientID, &t.Scopes, &t.Audience,
		&t.AuthTime, &t.AMR, &t.ACR, &t.CreatedAt, &t.ExpiresAt, &t.UsedAt, &t.RevokedAt); err != nil {
		return nil, mapErr(err)
	}
	return &t, nil
}

// CreateRefreshToken inserts a refresh token.
func (q *Q) CreateRefreshToken(ctx context.Context, t *RefreshToken) error {
	got, err := scanRefresh(q.db.QueryRow(ctx, `INSERT INTO refresh_tokens (tenant_id, id, token_hash, session_id, identity_id,
		client_id, scopes, audience, auth_time, amr, acr, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		RETURNING `+refreshCols, t.TenantID, t.ID, t.TokenHash, t.SessionID, t.IdentityID, t.ClientID, nz(t.Scopes),
		nz(t.Audience), t.AuthTime, nz(t.AMR), t.ACR, t.ExpiresAt))
	if err != nil {
		return err
	}
	*t = *got
	return nil
}

// GetRefreshTokenByHash reads a refresh token by its hash and locks its row until
// the end of the transaction.
func (q *Q) GetRefreshTokenByHash(ctx context.Context, tenantID string, hash []byte) (*RefreshToken, error) {
	return scanRefresh(q.db.QueryRow(ctx, `SELECT `+refreshCols+` FROM refresh_tokens WHERE tenant_id = $1 AND token_hash = $2
		FOR UPDATE`, tenantID, hash))
}

// GetRefreshTokenByHashNoLock reads a refresh token by its hash without a lock.
func (q *Q) GetRefreshTokenByHashNoLock(ctx context.Context, tenantID string, hash []byte) (*RefreshToken, error) {
	return scanRefresh(q.db.QueryRow(ctx, `SELECT `+refreshCols+` FROM refresh_tokens WHERE tenant_id = $1 AND token_hash = $2`,
		tenantID, hash))
}

// GetRefreshToken reads a refresh token by ID.
func (q *Q) GetRefreshToken(ctx context.Context, tenantID, id string) (*RefreshToken, error) {
	return scanRefresh(q.db.QueryRow(ctx, `SELECT `+refreshCols+` FROM refresh_tokens WHERE tenant_id = $1 AND id = $2`,
		tenantID, id))
}

// MarkRefreshTokenUsed marks a refresh token as used. It returns false if the token
// was already used.
func (q *Q) MarkRefreshTokenUsed(ctx context.Context, tenantID, id string, at time.Time) (bool, error) {
	tag, err := q.db.Exec(ctx, `UPDATE refresh_tokens SET used_at = $3 WHERE tenant_id = $1 AND id = $2 AND used_at IS NULL`,
		tenantID, id, at)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// RevokeRefreshToken revokes one refresh token.
func (q *Q) RevokeRefreshToken(ctx context.Context, tenantID, id string, at time.Time) error {
	_, err := q.db.Exec(ctx, `UPDATE refresh_tokens SET revoked_at = $3 WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL`,
		tenantID, id, at)
	return err
}

// RevokeSessionClientRefreshTokens revokes the refresh tokens of a session for a
// client.
func (q *Q) RevokeSessionClientRefreshTokens(ctx context.Context, tenantID, sessionID, clientID string, at time.Time) error {
	_, err := q.db.Exec(ctx, `UPDATE refresh_tokens SET revoked_at = $4 WHERE tenant_id = $1 AND session_id = $2
		AND client_id = $3 AND revoked_at IS NULL`, tenantID, sessionID, clientID, at)
	return err
}

// RevokeClientRefreshTokens revokes the refresh tokens of an identity for a client.
func (q *Q) RevokeClientRefreshTokens(ctx context.Context, tenantID, identityID, clientID string, at time.Time) error {
	_, err := q.db.Exec(ctx, `UPDATE refresh_tokens SET revoked_at = $4 WHERE tenant_id = $1 AND identity_id = $2
		AND client_id = $3 AND revoked_at IS NULL`, tenantID, identityID, clientID, at)
	return err
}

// ---- Signing keys

const keyCols = `tenant_id, kid, alg, state, private_key_enc, public_jwk, created_at, activated_at, retired_at`

func scanKey(row pgx.Row) (*SigningKey, error) {
	var k SigningKey
	if err := row.Scan(&k.TenantID, &k.KID, &k.Alg, &k.State, &k.PrivateKeyEnc, &k.PublicJWK, &k.CreatedAt, &k.ActivatedAt,
		&k.RetiredAt); err != nil {
		return nil, mapErr(err)
	}
	return &k, nil
}

// CreateSigningKey adds a signing key. clock_timestamp() gives each key of a
// transaction a different creation time, thus the order of creation is clear.
func (q *Q) CreateSigningKey(ctx context.Context, k *SigningKey) error {
	got, err := scanKey(q.db.QueryRow(ctx, `INSERT INTO signing_keys (tenant_id, kid, alg, state, private_key_enc, public_jwk,
		activated_at, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,clock_timestamp()) RETURNING `+keyCols, k.TenantID, k.KID, k.Alg,
		k.State, k.PrivateKeyEnc, []byte(k.PublicJWK), k.ActivatedAt))
	if err != nil {
		return err
	}
	*k = *got
	return nil
}

// ListSigningKeys lists the signing keys of a tenant that are not retired.
func (q *Q) ListSigningKeys(ctx context.Context, tenantID string) ([]*SigningKey, error) {
	rows, err := q.db.Query(ctx, `SELECT `+keyCols+` FROM signing_keys WHERE tenant_id = $1 AND state <> 'retired'
		ORDER BY created_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*SigningKey
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// ListTenantsWithoutKeys lists the tenants that do not have a current key and a
// next key for each of the algorithms.
func (q *Q) ListTenantsWithoutKeys(ctx context.Context, algs []string) ([]string, error) {
	rows, err := q.db.Query(ctx, `SELECT t.id FROM tenants t WHERE EXISTS (
		SELECT 1 FROM unnest($1::text[]) AS a(alg) CROSS JOIN unnest(ARRAY['current', 'next']) AS s(state)
		WHERE NOT EXISTS (SELECT 1 FROM signing_keys k WHERE k.tenant_id = t.id AND k.alg = a.alg AND k.state = s.state))
		ORDER BY t.id`, algs)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// SetSigningKeyState changes the state of a signing key.
func (q *Q) SetSigningKeyState(ctx context.Context, tenantID, kid, state string, at time.Time) error {
	return one(q.db.Exec(ctx, `UPDATE signing_keys SET state = $3,
		activated_at = CASE WHEN $3 = 'current' THEN $4 ELSE activated_at END,
		retired_at = CASE WHEN $3 = 'retired' THEN $4 ELSE retired_at END
		WHERE tenant_id = $1 AND kid = $2`, tenantID, kid, state, at))
}

// LockSigningKeys takes a transaction lock for the key rotation of a tenant.
func (q *Q) LockSigningKeys(ctx context.Context, tenantID string) error {
	_, err := q.db.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('keys:' || $1))`, tenantID)
	return err
}

// RevokeClientTokens revokes all refresh tokens of a client and removes its auth
// requests. It returns the count of the refresh tokens that it revoked. The Admin
// API calls it in these conditions:
//   - A client is deleted.
//   - A client loses the right to get the tokens of a person.
//   - A client can send its tokens with less client authentication.
func (q *Q) RevokeClientTokens(ctx context.Context, tenantID, clientID string, at time.Time) (int64, error) {
	n, err := q.RevokeRefreshTokensOfClient(ctx, tenantID, clientID, at)
	if err != nil {
		return 0, err
	}
	if _, err := q.db.Exec(ctx, `DELETE FROM auth_requests WHERE tenant_id = $1 AND client_id = $2`, tenantID, clientID); err != nil {
		return 0, err
	}
	return n, nil
}

// RevokeRefreshTokensOfClient revokes the refresh tokens of all identities for a
// client and keeps its auth requests. It returns the count of the refresh tokens
// that it revoked. RevokeClientTokens calls it. The Admin API also calls it alone
// when the client loses the scope offline_access.
func (q *Q) RevokeRefreshTokensOfClient(ctx context.Context, tenantID, clientID string, at time.Time) (int64, error) {
	tag, err := q.db.Exec(ctx, `UPDATE refresh_tokens SET revoked_at = $3 WHERE tenant_id = $1 AND client_id = $2
		AND revoked_at IS NULL`, tenantID, clientID, at)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// UseClientAssertion records the jti of a client assertion until its expiry. It
// returns false if the client used the jti before: a replay.
func (q *Q) UseClientAssertion(ctx context.Context, tenantID, clientID, jti string, expires time.Time) (bool, error) {
	tag, err := q.db.Exec(ctx, `INSERT INTO client_assertions (tenant_id, client_id, jti, expires_at) VALUES ($1,$2,$3,$4)
		ON CONFLICT (tenant_id, client_id, jti) DO NOTHING`, tenantID, clientID, jti, expires)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}
