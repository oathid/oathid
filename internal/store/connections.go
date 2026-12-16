package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ---- Connections

const connectionCols = `tenant_id, id, type, preset, name, enabled, trust_email_verified, config, client_secret_enc,
	private_key_enc, version, created_at, updated_at`

func scanConnection(row pgx.Row) (*Connection, error) {
	var c Connection
	var cfg []byte
	if err := row.Scan(&c.TenantID, &c.ID, &c.Type, &c.Preset, &c.Name, &c.Enabled, &c.TrustEmailVerified, &cfg,
		&c.ClientSecretEnc, &c.PrivateKeyEnc, &c.Version, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return nil, mapErr(err)
	}
	if err := json.Unmarshal(cfg, &c.Config); err != nil {
		return nil, fmt.Errorf("store: config of connection %s: %w", c.ID, err)
	}
	return &c, nil
}

// CreateConnection inserts a connection.
func (q *Q) CreateConnection(ctx context.Context, c *Connection) error {
	cfg, err := json.Marshal(c.Config)
	if err != nil {
		return err
	}
	got, err := scanConnection(q.db.QueryRow(ctx, `INSERT INTO connections (tenant_id, id, type, preset, name, enabled,
		trust_email_verified, config, client_secret_enc, private_key_enc) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		RETURNING `+connectionCols, c.TenantID, c.ID, c.Type, c.Preset, c.Name, c.Enabled, c.TrustEmailVerified, cfg,
		c.ClientSecretEnc, c.PrivateKeyEnc))
	if err != nil {
		return err
	}
	*c = *got
	return nil
}

// GetConnection reads a connection.
func (q *Q) GetConnection(ctx context.Context, tenantID, id string) (*Connection, error) {
	return scanConnection(q.db.QueryRow(ctx, `SELECT `+connectionCols+` FROM connections WHERE tenant_id = $1 AND id = $2`,
		tenantID, id))
}

// ListConnections lists the connections of a tenant.
func (q *Q) ListConnections(ctx context.Context, tenantID string, p Page) ([]*Connection, string, error) {
	p = p.Norm()
	rows, err := q.db.Query(ctx, `SELECT `+connectionCols+` FROM connections WHERE tenant_id = $1 AND id > $2
		ORDER BY id LIMIT $3`, tenantID, p.Cursor, p.Limit+1)
	if err != nil {
		return nil, "", err
	}
	out, err := collectConnections(rows)
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > p.Limit {
		out = out[:p.Limit]
		next = out[len(out)-1].ID
	}
	return out, next, nil
}

// MaxEnabledConnections is the maximum number of enabled connections that a flow
// shows.
const MaxEnabledConnections = 50

// ListEnabledConnections lists the enabled connections of a tenant, the oldest
// first, with a maximum of MaxEnabledConnections.
func (q *Q) ListEnabledConnections(ctx context.Context, tenantID string) ([]*Connection, error) {
	rows, err := q.db.Query(ctx, `SELECT `+connectionCols+` FROM connections WHERE tenant_id = $1 AND enabled
		ORDER BY id LIMIT $2`, tenantID, MaxEnabledConnections)
	if err != nil {
		return nil, err
	}
	return collectConnections(rows)
}

// LockConnectionDomains takes the lock of the email domains of the connections of
// a tenant until the end of the transaction. A change of the domains takes it
// before ConnectionDomainOwner. Thus two transactions cannot give the same domain
// to two connections. The lock is a transaction-level advisory lock: it locks no
// row.
func (q *Q) LockConnectionDomains(ctx context.Context, tenantID string) error {
	_, err := q.db.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('oathid.connection_domains:' || $1, 0))`, tenantID)
	return err
}

// ConnectionDomainOwner returns a connection of the tenant other than exceptID that
// has one of the domains, and that domain. If no connection has one, it returns
// ErrNotFound. The connection can be disabled.
func (q *Q) ConnectionDomainOwner(ctx context.Context, tenantID, exceptID string, domains []string) (connectionID, domain string, err error) {
	if len(domains) == 0 {
		return "", "", ErrNotFound
	}
	err = q.db.QueryRow(ctx, `SELECT c.id, d.value FROM connections c,
		jsonb_array_elements_text(CASE WHEN jsonb_typeof(c.config->'domains') = 'array' THEN c.config->'domains' ELSE '[]'::jsonb END) d
		WHERE c.tenant_id = $1 AND c.id <> $2 AND d.value = ANY($3::text[]) ORDER BY d.value, c.id LIMIT 1`,
		tenantID, exceptID, domains).Scan(&connectionID, &domain)
	return connectionID, domain, mapErr(err)
}

// FindDomainConnection returns the enabled connection of the tenant with the email
// domain, or ErrNotFound. domain is in lowercase and in the IDNA ASCII form. A
// disabled connection routes no domain (record 0032, item 57).
func (q *Q) FindDomainConnection(ctx context.Context, tenantID, domain string) (*Connection, error) {
	return scanConnection(q.db.QueryRow(ctx, `SELECT `+connectionCols+` FROM connections WHERE tenant_id = $1 AND enabled
		AND config->'domains' ? $2 ORDER BY id LIMIT 1`, tenantID, domain))
}

func collectConnections(rows pgx.Rows) ([]*Connection, error) {
	defer rows.Close()
	var out []*Connection
	for rows.Next() {
		c, err := scanConnection(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// UpdateConnection writes a connection if its version is the expected version.
func (q *Q) UpdateConnection(ctx context.Context, c *Connection, expectedVersion int) error {
	cfg, err := json.Marshal(c.Config)
	if err != nil {
		return err
	}
	got, err := scanConnection(q.db.QueryRow(ctx, `UPDATE connections SET name = $3, enabled = $4,
		trust_email_verified = $5, config = $6, client_secret_enc = $7, private_key_enc = $8, version = version + 1,
		updated_at = now() WHERE tenant_id = $1 AND id = $2 AND version = $9 RETURNING `+connectionCols,
		c.TenantID, c.ID, c.Name, c.Enabled, c.TrustEmailVerified, cfg, c.ClientSecretEnc, c.PrivateKeyEnc, expectedVersion))
	if err == ErrNotFound {
		if _, err2 := q.GetConnection(ctx, c.TenantID, c.ID); err2 == nil {
			return ErrVersion
		}
	}
	if err != nil {
		return err
	}
	*c = *got
	return nil
}

// DeleteConnection removes a connection and the credentials of its accounts. It
// returns the removed credentials.
func (q *Q) DeleteConnection(ctx context.Context, tenantID, id string) ([]*Credential, error) {
	rows, err := q.db.Query(ctx, `DELETE FROM credentials WHERE tenant_id = $1 AND id IN
		(SELECT credential_id FROM connection_accounts WHERE tenant_id = $1 AND connection_id = $2)
		RETURNING `+credentialCols, tenantID, id)
	if err != nil {
		return nil, err
	}
	var removed []*Credential
	for rows.Next() {
		c, err := scanCredential(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		removed = append(removed, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := one(q.db.Exec(ctx, `DELETE FROM connections WHERE tenant_id = $1 AND id = $2`, tenantID, id)); err != nil {
		return nil, err
	}
	return removed, nil
}

// ---- Accounts at providers

// GetConnectionCredential returns the credential of the account with the subject at
// the connection, or ErrNotFound.
func (q *Q) GetConnectionCredential(ctx context.Context, tenantID, connectionID, subject string) (*Credential, error) {
	return scanCredential(q.db.QueryRow(ctx, `SELECT c.tenant_id, c.id, c.identity_id, c.type, c.name, c.webauthn_id,
		c.data, c.created_at, c.last_used_at FROM connection_accounts a JOIN credentials c
		ON c.tenant_id = a.tenant_id AND c.id = a.credential_id
		WHERE a.tenant_id = $1 AND a.connection_id = $2 AND a.subject = $3`, tenantID, connectionID, subject))
}

// CreateConnectionAccount links the account with the subject at the connection to
// the credential. If the account has a link, it returns ErrDuplicate.
func (q *Q) CreateConnectionAccount(ctx context.Context, tenantID, connectionID, subject, credentialID string) error {
	_, err := q.db.Exec(ctx, `INSERT INTO connection_accounts (tenant_id, connection_id, subject, credential_id)
		VALUES ($1, $2, $3, $4)`, tenantID, connectionID, subject, credentialID)
	return mapErr(err)
}

// ListIdentityConnections returns the connections of the accounts of the identity
// at providers, in the sequence of the connection IDs.
func (q *Q) ListIdentityConnections(ctx context.Context, tenantID, identityID string) ([]string, error) {
	rows, err := q.db.Query(ctx, `SELECT DISTINCT a.connection_id FROM connection_accounts a JOIN credentials c
		ON c.tenant_id = a.tenant_id AND c.id = a.credential_id WHERE a.tenant_id = $1 AND c.identity_id = $2
		ORDER BY a.connection_id`, tenantID, identityID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// HasConnectionAccounts tells if the connection has one or more linked accounts.
func (q *Q) HasConnectionAccounts(ctx context.Context, tenantID, connectionID string) (bool, error) {
	var has bool
	err := q.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM connection_accounts WHERE tenant_id = $1 AND connection_id = $2)`,
		tenantID, connectionID).Scan(&has)
	return has, err
}

// ---- SAML 2.0 assertions

// UseSAMLAssertion records the ID of an assertion of the connection until its
// expiry. It returns false if the connection used the ID before: a replay.
func (q *Q) UseSAMLAssertion(ctx context.Context, tenantID, connectionID, assertionID string, expires time.Time) (bool, error) {
	tag, err := q.db.Exec(ctx, `INSERT INTO saml_assertions (tenant_id, connection_id, assertion_id, expires_at)
		VALUES ($1, $2, $3, $4) ON CONFLICT (tenant_id, connection_id, assertion_id) DO NOTHING`,
		tenantID, connectionID, assertionID, expires)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}
