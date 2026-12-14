package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

const identityCols = `tenant_id, id, schema_id, state, traits, locked_until, lock_cause, version, created_at, updated_at`

func scanIdentity(row pgx.Row) (*Identity, error) {
	var i Identity
	if err := row.Scan(&i.TenantID, &i.ID, &i.SchemaID, &i.State, &i.Traits, &i.LockedUntil, &i.LockCause,
		&i.Version, &i.CreatedAt, &i.UpdatedAt); err != nil {
		return nil, mapErr(err)
	}
	return &i, nil
}

// CreateIdentity inserts an identity and its identifiers. A taken identifier gives
// ErrDuplicate.
func (q *Q) CreateIdentity(ctx context.Context, i *Identity) error {
	got, err := scanIdentity(q.db.QueryRow(ctx, `INSERT INTO identities (tenant_id, id, schema_id, state, traits)
		VALUES ($1,$2,$3,$4,$5) RETURNING `+identityCols, i.TenantID, i.ID, i.SchemaID, i.State, []byte(i.Traits)))
	if err != nil {
		return err
	}
	idents := i.Identifiers
	*i = *got
	for _, id := range idents {
		id.TenantID, id.IdentityID = i.TenantID, i.ID
		if err := q.AddIdentifier(ctx, &id); err != nil {
			return err
		}
		i.Identifiers = append(i.Identifiers, id)
	}
	return nil
}

// AddIdentifier inserts an identifier.
func (q *Q) AddIdentifier(ctx context.Context, id *Identifier) error {
	err := q.db.QueryRow(ctx, `INSERT INTO identifiers (tenant_id, type, value, identity_id, verified, verified_at)
		VALUES ($1,$2,$3,$4,$5,$6) RETURNING created_at`, id.TenantID, id.Type, id.Value, id.IdentityID, id.Verified,
		id.VerifiedAt).Scan(&id.CreatedAt)
	return mapErr(err)
}

// GetIdentity reads an identity with its identifiers.
func (q *Q) GetIdentity(ctx context.Context, tenantID, id string) (*Identity, error) {
	i, err := scanIdentity(q.db.QueryRow(ctx, `SELECT `+identityCols+` FROM identities WHERE tenant_id = $1 AND id = $2`,
		tenantID, id))
	if err != nil {
		return nil, err
	}
	i.Identifiers, err = q.ListIdentifiers(ctx, tenantID, id)
	return i, err
}

// GetIdentityForUpdate reads an identity and locks its row until the end of the
// transaction.
func (q *Q) GetIdentityForUpdate(ctx context.Context, tenantID, id string) (*Identity, error) {
	i, err := scanIdentity(q.db.QueryRow(ctx, `SELECT `+identityCols+` FROM identities WHERE tenant_id = $1 AND id = $2 FOR UPDATE`,
		tenantID, id))
	if err != nil {
		return nil, err
	}
	i.Identifiers, err = q.ListIdentifiers(ctx, tenantID, id)
	return i, err
}

// FindIdentifier reads an identifier by its normalized value.
func (q *Q) FindIdentifier(ctx context.Context, tenantID, typ, value string) (*Identifier, error) {
	var id Identifier
	err := q.db.QueryRow(ctx, `SELECT tenant_id, type, value, identity_id, verified, verified_at, created_at
		FROM identifiers WHERE tenant_id = $1 AND type = $2 AND value = $3`, tenantID, typ, value).
		Scan(&id.TenantID, &id.Type, &id.Value, &id.IdentityID, &id.Verified, &id.VerifiedAt, &id.CreatedAt)
	if err != nil {
		return nil, mapErr(err)
	}
	return &id, nil
}

// ListIdentifiers lists the identifiers of an identity.
func (q *Q) ListIdentifiers(ctx context.Context, tenantID, identityID string) ([]Identifier, error) {
	rows, err := q.db.Query(ctx, `SELECT tenant_id, type, value, identity_id, verified, verified_at, created_at
		FROM identifiers WHERE tenant_id = $1 AND identity_id = $2 ORDER BY type COLLATE "C", value COLLATE "C"`, tenantID, identityID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Identifier{}
	for rows.Next() {
		var id Identifier
		if err := rows.Scan(&id.TenantID, &id.Type, &id.Value, &id.IdentityID, &id.Verified, &id.VerifiedAt, &id.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// SetIdentifierVerified marks an identifier as verified.
func (q *Q) SetIdentifierVerified(ctx context.Context, tenantID, typ, value string, at time.Time) error {
	return one(q.db.Exec(ctx, `UPDATE identifiers SET verified = true, verified_at = COALESCE(verified_at, $4)
		WHERE tenant_id = $1 AND type = $2 AND value = $3`, tenantID, typ, value, at))
}

// ReplaceIdentifiers removes the identifiers of an identity and inserts the new
// identifiers. A verified identifier that stays keeps its verified state.
func (q *Q) ReplaceIdentifiers(ctx context.Context, tenantID, identityID string, ids []Identifier) error {
	current, err := q.ListIdentifiers(ctx, tenantID, identityID)
	if err != nil {
		return err
	}
	keep := map[string]Identifier{}
	for _, c := range current {
		keep[c.Type+"\x00"+c.Value] = c
	}
	if _, err := q.db.Exec(ctx, `DELETE FROM identifiers WHERE tenant_id = $1 AND identity_id = $2`, tenantID, identityID); err != nil {
		return err
	}
	for _, id := range ids {
		id.TenantID, id.IdentityID = tenantID, identityID
		if c, ok := keep[id.Type+"\x00"+id.Value]; ok && c.Verified {
			id.Verified, id.VerifiedAt = true, c.VerifiedAt
		}
		if err := q.AddIdentifier(ctx, &id); err != nil {
			return err
		}
	}
	return nil
}

// IdentityFilter filters a list of identities.
type IdentityFilter struct {
	IdentifierType  string
	IdentifierValue string
}

// ListIdentities lists the identities of a tenant, with their identifiers.
func (q *Q) ListIdentities(ctx context.Context, tenantID string, f IdentityFilter, p Page) ([]*Identity, string, error) {
	p = p.Norm()
	var rows pgx.Rows
	var err error
	if f.IdentifierValue != "" {
		rows, err = q.db.Query(ctx, `SELECT i.tenant_id, i.id, i.schema_id, i.state, i.traits, i.locked_until, i.lock_cause,
			i.version, i.created_at, i.updated_at FROM identities i JOIN identifiers d
			ON d.tenant_id = i.tenant_id AND d.identity_id = i.id
			WHERE i.tenant_id = $1 AND d.type = $2 AND d.value = $3 AND i.id COLLATE "C" > $4 ORDER BY i.id COLLATE "C" LIMIT $5`,
			tenantID, f.IdentifierType, f.IdentifierValue, p.Cursor, p.Limit+1)
	} else {
		rows, err = q.db.Query(ctx, `SELECT `+identityCols+` FROM identities WHERE tenant_id = $1 AND id COLLATE "C" > $2
			ORDER BY id COLLATE "C" LIMIT $3`, tenantID, p.Cursor, p.Limit+1)
	}
	if err != nil {
		return nil, "", err
	}
	var out []*Identity
	for rows.Next() {
		i, err := scanIdentity(rows)
		if err != nil {
			rows.Close()
			return nil, "", err
		}
		out = append(out, i)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > p.Limit {
		out = out[:p.Limit]
		next = out[len(out)-1].ID
	}
	for _, i := range out {
		if i.Identifiers, err = q.ListIdentifiers(ctx, tenantID, i.ID); err != nil {
			return nil, "", err
		}
	}
	return out, next, nil
}

// UpdateIdentity writes the state and the traits of an identity if its version is
// the expected version. An expectedVersion of 0 skips the version check.
func (q *Q) UpdateIdentity(ctx context.Context, i *Identity, expectedVersion int) error {
	got, err := scanIdentity(q.db.QueryRow(ctx, `UPDATE identities SET schema_id = $3, state = $4, traits = $5,
		version = version + 1, updated_at = now() WHERE tenant_id = $1 AND id = $2 AND ($6 = 0 OR version = $6)
		RETURNING `+identityCols, i.TenantID, i.ID, i.SchemaID, i.State, []byte(i.Traits), expectedVersion))
	if err == ErrNotFound {
		var exists bool
		_ = q.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM identities WHERE tenant_id = $1 AND id = $2)`, i.TenantID, i.ID).Scan(&exists)
		if exists {
			return ErrVersion
		}
	}
	if err != nil {
		return err
	}
	idents := i.Identifiers
	*i = *got
	i.Identifiers = idents
	return nil
}

// LockIdentity sets a lock of the risk engine on an identity.
func (q *Q) LockIdentity(ctx context.Context, tenantID, id string, until time.Time, cause string) error {
	return one(q.db.Exec(ctx, `UPDATE identities SET locked_until = $3, lock_cause = $4, updated_at = now()
		WHERE tenant_id = $1 AND id = $2`, tenantID, id, until, cause))
}

// UnlockIdentity removes the lock of an identity.
func (q *Q) UnlockIdentity(ctx context.Context, tenantID, id string) error {
	return one(q.db.Exec(ctx, `UPDATE identities SET locked_until = NULL, lock_cause = NULL, updated_at = now()
		WHERE tenant_id = $1 AND id = $2`, tenantID, id))
}

// DeleteIdentity removes an identity, its identifiers, credentials, sessions and
// refresh tokens.
func (q *Q) DeleteIdentity(ctx context.Context, tenantID, id string) error {
	if _, err := q.db.Exec(ctx, `UPDATE refresh_tokens SET revoked_at = now() WHERE tenant_id = $1 AND identity_id = $2
		AND revoked_at IS NULL`, tenantID, id); err != nil {
		return err
	}
	return one(q.db.Exec(ctx, `DELETE FROM identities WHERE tenant_id = $1 AND id = $2`, tenantID, id))
}

// ---- Credentials

const credentialCols = `tenant_id, id, identity_id, type, name, webauthn_id, data, created_at, last_used_at`

func scanCredential(row pgx.Row) (*Credential, error) {
	var c Credential
	if err := row.Scan(&c.TenantID, &c.ID, &c.IdentityID, &c.Type, &c.Name, &c.WebAuthnID, &c.Data, &c.CreatedAt, &c.LastUsedAt); err != nil {
		return nil, mapErr(err)
	}
	return &c, nil
}

// CreateCredential inserts a credential.
func (q *Q) CreateCredential(ctx context.Context, c *Credential) error {
	got, err := scanCredential(q.db.QueryRow(ctx, `INSERT INTO credentials (tenant_id, id, identity_id, type, name, webauthn_id, data)
		VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING `+credentialCols, c.TenantID, c.ID, c.IdentityID, c.Type, c.Name,
		c.WebAuthnID, []byte(c.Data)))
	if err != nil {
		return err
	}
	*c = *got
	return nil
}

// ListCredentials lists the credentials of an identity.
func (q *Q) ListCredentials(ctx context.Context, tenantID, identityID string) ([]*Credential, error) {
	rows, err := q.db.Query(ctx, `SELECT `+credentialCols+` FROM credentials WHERE tenant_id = $1 AND identity_id = $2
		ORDER BY created_at, id COLLATE "C"`, tenantID, identityID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Credential{}
	for rows.Next() {
		c, err := scanCredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetCredentialForUpdate reads a credential of an identity and locks its row until
// the end of the transaction.
func (q *Q) GetCredentialForUpdate(ctx context.Context, tenantID, identityID, id string) (*Credential, error) {
	return scanCredential(q.db.QueryRow(ctx, `SELECT `+credentialCols+` FROM credentials WHERE tenant_id = $1
		AND identity_id = $2 AND id = $3 FOR UPDATE`, tenantID, identityID, id))
}

// GetCredentialByWebAuthnID reads a passkey by its WebAuthn credential ID.
func (q *Q) GetCredentialByWebAuthnID(ctx context.Context, tenantID string, webauthnID []byte) (*Credential, error) {
	return scanCredential(q.db.QueryRow(ctx, `SELECT `+credentialCols+` FROM credentials WHERE tenant_id = $1 AND webauthn_id = $2`,
		tenantID, webauthnID))
}

// UpdateCredentialUse writes the data of a credential after a use.
func (q *Q) UpdateCredentialUse(ctx context.Context, tenantID, id string, data []byte, at time.Time) error {
	return one(q.db.Exec(ctx, `UPDATE credentials SET data = $3, last_used_at = $4 WHERE tenant_id = $1 AND id = $2`,
		tenantID, id, data, at))
}

// DeleteCredential removes a credential of an identity.
func (q *Q) DeleteCredential(ctx context.Context, tenantID, identityID, id string) error {
	return one(q.db.Exec(ctx, `DELETE FROM credentials WHERE tenant_id = $1 AND identity_id = $2 AND id = $3`,
		tenantID, identityID, id))
}
