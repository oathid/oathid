package store

import (
	"context"
	"slices"
	"strings"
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

// AddIdentifier inserts an identifier with its source. An empty source is unknown.
func (q *Q) AddIdentifier(ctx context.Context, id *Identifier) error {
	err := q.db.QueryRow(ctx, `INSERT INTO identifiers (tenant_id, type, value, identity_id, verified, verified_at, source)
		VALUES ($1,$2,$3,$4,$5,$6,NULLIF($7, '')) RETURNING created_at`, id.TenantID, id.Type, id.Value, id.IdentityID,
		id.Verified, id.VerifiedAt, id.Source).Scan(&id.CreatedAt)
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

// FindIdentifier reads an identifier by its normalized value, with its source.
func (q *Q) FindIdentifier(ctx context.Context, tenantID, typ, value string) (*Identifier, error) {
	var id Identifier
	err := q.db.QueryRow(ctx, `SELECT tenant_id, type, value, identity_id, verified, verified_at, created_at,
		COALESCE(source, '') FROM identifiers WHERE tenant_id = $1 AND type = $2 AND value = $3`, tenantID, typ, value).
		Scan(&id.TenantID, &id.Type, &id.Value, &id.IdentityID, &id.Verified, &id.VerifiedAt, &id.CreatedAt, &id.Source)
	if err != nil {
		return nil, mapErr(err)
	}
	return &id, nil
}

// unprovedSources are the sources of an unverified identifier that can be the
// address of a different person. The sources are a hook, a connection, and a person
// in a flow without a code: the profile step (record 0032, items 12 and 28). Such an
// identifier gives no sign-in. This list is the only source of the rule:
// Identifier.Owned and the SQL conditions use it.
//
// An unverified identifier of a different source (an import, an operator, or
// unknown) can also be the address of a different person. It is owned, thus the
// sign-in finds it. But a code to it alone signs in only to an identity without a
// credential and without a verified identifier (the flow package, proof.go). The
// proof of the address in a registration flow also takes such an identifier from
// its identity (DeleteUnprovedIdentifier with owned true). Each other proof takes
// only an identifier that is not owned.
var unprovedSources = []string{IdentifierSourceHook, IdentifierSourceConnection, IdentifierSourcePerson}

// unprovedSourcesSQL is the SQL list of the unprovedSources, for example
// ('hook', 'connection', 'person'). The values are constants without quotes.
var unprovedSourcesSQL = "('" + strings.Join(unprovedSources, "', '") + "')"

// Owned tells if the identifier is an address of its identity. An owned identifier
// has the verified state, or it is unverified and not from one of the
// unprovedSources. It is the rule of ownedIdentifier. An unverified identifier of
// unknown source (an empty Source), from an operator or from an import is owned.
// Only an owned identifier signs in to its identity, or gets the codes and the
// notices of its identity.
func (i Identifier) Owned() bool {
	return i.Verified || !slices.Contains(unprovedSources, i.Source)
}

// ownedIdentifier returns the SQL condition of Identifier.Owned. An unverified
// identifier of unknown source (a row from before migration 0009) counts, as before.
// An unverified identifier from an operator or from an import also counts. alias is
// the table alias with its dot, or an empty string.
func ownedIdentifier(alias string) string {
	return "(" + alias + "verified OR " + alias + "source IS NULL OR " + alias + "source NOT IN " + unprovedSourcesSQL + ")"
}

// ListIdentityAddresses returns the values of the identifiers that are addresses of
// the identity (ownedIdentifier). An unverified identifier from a hook or a
// connection can be the address of a different person: the operations on the data
// of an address (the erasure, the unlock) skip it.
func (q *Q) ListIdentityAddresses(ctx context.Context, tenantID, identityID string) ([]string, error) {
	rows, err := q.db.Query(ctx, `SELECT value FROM identifiers WHERE tenant_id = $1 AND identity_id = $2 AND `+
		ownedIdentifier("")+` ORDER BY value COLLATE "C"`, tenantID, identityID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// FindSignInIdentifier reads the identifier that a sign-in can use: a verified
// identifier, or an unverified identifier that is not from one of the
// unprovedSources (record 0032, items 12 and 28). An unverified identifier of
// unknown source (a row from before migration 0009) can sign in, as before. Each
// other identifier gives ErrNotFound, as an unknown address.
func (q *Q) FindSignInIdentifier(ctx context.Context, tenantID, typ, value string) (*Identifier, error) {
	var id Identifier
	err := q.db.QueryRow(ctx, `SELECT tenant_id, type, value, identity_id, verified, verified_at, created_at,
		COALESCE(source, '') FROM identifiers WHERE tenant_id = $1 AND type = $2 AND value = $3
		AND `+ownedIdentifier("")+` ORDER BY verified DESC LIMIT 1`, tenantID, typ, value).
		Scan(&id.TenantID, &id.Type, &id.Value, &id.IdentityID, &id.Verified, &id.VerifiedAt, &id.CreatedAt, &id.Source)
	if err != nil {
		return nil, mapErr(err)
	}
	return &id, nil
}

// DeleteUnprovedIdentifier removes the identifier of the identity after a person
// proved the address for a different identity. It removes only an identifier that
// is not owned (Identifier.Owned). If owned is true, it removes each unverified
// identifier, of each source: the proof in a registration flow (unprovedSources).
// It returns the source of the removed identifier (an empty string for an unknown
// source), or ErrNotFound if the identity has no such identifier.
func (q *Q) DeleteUnprovedIdentifier(ctx context.Context, tenantID, identityID, typ, value string, owned bool) (string, error) {
	cond := "NOT " + ownedIdentifier("")
	if owned {
		cond = "NOT verified"
	}
	var source string
	err := q.db.QueryRow(ctx, `DELETE FROM identifiers WHERE tenant_id = $1 AND identity_id = $2 AND type = $3
		AND value = $4 AND `+cond+` RETURNING COALESCE(source, '')`,
		tenantID, identityID, typ, value).Scan(&source)
	return source, mapErr(err)
}

// ListIdentifiers lists the identifiers of an identity, with their sources.
func (q *Q) ListIdentifiers(ctx context.Context, tenantID, identityID string) ([]Identifier, error) {
	rows, err := q.db.Query(ctx, `SELECT tenant_id, type, value, identity_id, verified, verified_at, created_at,
		COALESCE(source, '') FROM identifiers WHERE tenant_id = $1 AND identity_id = $2
		ORDER BY type COLLATE "C", value COLLATE "C"`, tenantID, identityID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Identifier{}
	for rows.Next() {
		var id Identifier
		if err := rows.Scan(&id.TenantID, &id.Type, &id.Value, &id.IdentityID, &id.Verified, &id.VerifiedAt, &id.CreatedAt,
			&id.Source); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// SetIdentifierVerified marks an identifier of the identity as verified after the
// person proved it. An unverified identifier also gets the source person. It gives
// ErrNotFound if the identity does not have the identifier.
func (q *Q) SetIdentifierVerified(ctx context.Context, tenantID, identityID, typ, value string, at time.Time) error {
	return one(q.db.Exec(ctx, `UPDATE identifiers SET source = CASE WHEN verified THEN source ELSE $6 END,
		verified = true, verified_at = COALESCE(verified_at, $5)
		WHERE tenant_id = $1 AND type = $2 AND value = $3 AND identity_id = $4`, tenantID, typ, value, identityID, at,
		IdentifierSourcePerson))
}

// ReplaceIdentifiers sets the identifiers of an identity to ids. It removes each
// identifier that is not in ids, and inserts each identifier of ids that the
// identity does not have. An identifier that stays keeps its row: its verified
// state and its source do not change. A taken identifier gives ErrDuplicate.
func (q *Q) ReplaceIdentifiers(ctx context.Context, tenantID, identityID string, ids []Identifier) error {
	current, err := q.ListIdentifiers(ctx, tenantID, identityID)
	if err != nil {
		return err
	}
	keys := map[string]bool{}
	for _, id := range ids {
		k := id.Type + "\x00" + id.Value
		if keys[k] {
			// Two traits have the same identifier.
			return ErrDuplicate
		}
		keys[k] = true
	}
	stays := map[string]bool{}
	for _, c := range current {
		k := c.Type + "\x00" + c.Value
		if keys[k] {
			stays[k] = true
			continue
		}
		if _, err := q.db.Exec(ctx, `DELETE FROM identifiers WHERE tenant_id = $1 AND identity_id = $2 AND type = $3
			AND value = $4`, tenantID, identityID, c.Type, c.Value); err != nil {
			return err
		}
	}
	for _, id := range ids {
		if stays[id.Type+"\x00"+id.Value] {
			continue
		}
		id.TenantID, id.IdentityID = tenantID, identityID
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
			WHERE i.tenant_id = $1 AND d.type = $2 AND d.value = $3 AND i.id > $4 ORDER BY i.id LIMIT $5`,
			tenantID, f.IdentifierType, f.IdentifierValue, p.Cursor, p.Limit+1)
	} else {
		rows, err = q.db.Query(ctx, `SELECT `+identityCols+` FROM identities WHERE tenant_id = $1 AND id > $2
			ORDER BY id LIMIT $3`, tenantID, p.Cursor, p.Limit+1)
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

// DeleteIdentity removes an identity and each row that holds its personal data, as
// EraseIdentity does.
func (q *Q) DeleteIdentity(ctx context.Context, tenantID, id string) error {
	return q.EraseIdentity(ctx, tenantID, id, "")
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
		ORDER BY created_at, id`, tenantID, identityID)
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
