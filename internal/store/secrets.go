package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// TenantSecret is a secret of a tenant for its modules (issue #30). The store keeps
// only the value that the master key encrypted.
type TenantSecret struct {
	TenantID string
	Name     string
	// ValueEnc is the encrypted value. A list does not read it: it is nil.
	ValueEnc  []byte
	CreatedAt time.Time
	UpdatedAt time.Time
}

// PutTenantSecret makes the secret with the name, or replaces its value. created
// tells if the secret is new.
func (q *Q) PutTenantSecret(ctx context.Context, tenantID, name string, valueEnc []byte) (s *TenantSecret, created bool, err error) {
	s = &TenantSecret{TenantID: tenantID, Name: name}
	// xmax is 0 for a row that the statement added.
	err = q.db.QueryRow(ctx, `INSERT INTO tenant_secrets (tenant_id, name, value_enc) VALUES ($1, $2, $3)
		ON CONFLICT (tenant_id, name) DO UPDATE SET value_enc = EXCLUDED.value_enc, updated_at = now()
		RETURNING created_at, updated_at, xmax = 0`, tenantID, name, valueEnc).Scan(&s.CreatedAt, &s.UpdatedAt, &created)
	if err != nil {
		return nil, false, mapErr(err)
	}
	return s, created, nil
}

// GetTenantSecret reads a secret with its encrypted value.
func (q *Q) GetTenantSecret(ctx context.Context, tenantID, name string) (*TenantSecret, error) {
	s := TenantSecret{TenantID: tenantID, Name: name}
	err := q.db.QueryRow(ctx, `SELECT value_enc, created_at, updated_at FROM tenant_secrets WHERE tenant_id = $1 AND name = $2`,
		tenantID, name).Scan(&s.ValueEnc, &s.CreatedAt, &s.UpdatedAt)
	if err != nil {
		return nil, mapErr(err)
	}
	return &s, nil
}

// ListTenantSecrets lists the secrets of a tenant in the byte order of the names,
// without their values. The cursor is the name of the last secret of the previous
// page.
func (q *Q) ListTenantSecrets(ctx context.Context, tenantID string, p Page) ([]*TenantSecret, string, error) {
	p = p.Norm()
	rows, err := q.db.Query(ctx, `SELECT tenant_id, name, created_at, updated_at FROM tenant_secrets
		WHERE tenant_id = $1 AND name > $2 ORDER BY name LIMIT $3`, tenantID, p.Cursor, p.Limit+1)
	if err != nil {
		return nil, "", err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*TenantSecret, error) {
		var s TenantSecret
		err := row.Scan(&s.TenantID, &s.Name, &s.CreatedAt, &s.UpdatedAt)
		return &s, err
	})
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > p.Limit {
		out = out[:p.Limit]
		next = out[len(out)-1].Name
	}
	return out, next, nil
}

// DeleteTenantSecret removes a secret.
func (q *Q) DeleteTenantSecret(ctx context.Context, tenantID, name string) error {
	return one(q.db.Exec(ctx, `DELETE FROM tenant_secrets WHERE tenant_id = $1 AND name = $2`, tenantID, name))
}
