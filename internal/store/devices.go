package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// Device is a known device of an identity (issue #142): a browser that has a device
// cookie of the identity. The store keeps only the hash of the secret of the cookie.
type Device struct {
	TenantID   string
	ID         string
	IdentityID string
	SecretHash []byte
	UserAgent  *string
	CreatedAt  time.Time
	LastUsedAt time.Time
	ExpiresAt  time.Time
	RevokedAt  *time.Time
}

// Active tells if the device is not revoked and not expired at the time.
func (d *Device) Active(now time.Time) bool {
	return d.RevokedAt == nil && d.ExpiresAt.After(now)
}

const deviceCols = `tenant_id, id, identity_id, secret_hash, user_agent, created_at, last_used_at, expires_at, revoked_at`

func scanDevice(row pgx.Row) (*Device, error) {
	var d Device
	if err := row.Scan(&d.TenantID, &d.ID, &d.IdentityID, &d.SecretHash, &d.UserAgent, &d.CreatedAt, &d.LastUsedAt,
		&d.ExpiresAt, &d.RevokedAt); err != nil {
		return nil, mapErr(err)
	}
	return &d, nil
}

// CreateDevice adds a device.
func (q *Q) CreateDevice(ctx context.Context, d *Device) error {
	got, err := scanDevice(q.db.QueryRow(ctx, `INSERT INTO devices (tenant_id, id, identity_id, secret_hash, user_agent,
		created_at, last_used_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$6,$7) RETURNING `+deviceCols,
		d.TenantID, d.ID, d.IdentityID, d.SecretHash, d.UserAgent, d.CreatedAt, d.ExpiresAt))
	if err != nil {
		return err
	}
	*d = *got
	return nil
}

// GetDevice reads a device by ID.
func (q *Q) GetDevice(ctx context.Context, tenantID, id string) (*Device, error) {
	return scanDevice(q.db.QueryRow(ctx, `SELECT `+deviceCols+` FROM devices WHERE tenant_id = $1 AND id = $2`, tenantID, id))
}

// GetDeviceForUpdate reads a device by ID and locks its row until the end of the
// transaction.
func (q *Q) GetDeviceForUpdate(ctx context.Context, tenantID, id string) (*Device, error) {
	return scanDevice(q.db.QueryRow(ctx, `SELECT `+deviceCols+` FROM devices WHERE tenant_id = $1 AND id = $2 FOR UPDATE`,
		tenantID, id))
}

// RotateDevice gives an active device a new secret hash, a new end and the user
// agent, and sets its last use.
func (q *Q) RotateDevice(ctx context.Context, d *Device) error {
	got, err := scanDevice(q.db.QueryRow(ctx, `UPDATE devices SET secret_hash = $3, user_agent = $4, last_used_at = $5,
		expires_at = $6 WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL RETURNING `+deviceCols,
		d.TenantID, d.ID, d.SecretHash, d.UserAgent, d.LastUsedAt, d.ExpiresAt))
	if err != nil {
		return err
	}
	*d = *got
	return nil
}

// TouchDevice records the time when the device was used last.
func (q *Q) TouchDevice(ctx context.Context, tenantID, id string, at time.Time) error {
	_, err := q.db.Exec(ctx, `UPDATE devices SET last_used_at = $3 WHERE tenant_id = $1 AND id = $2 AND last_used_at < $3`,
		tenantID, id, at)
	return err
}

// RevokeDevice revokes a device. It returns false if the device has a revocation
// before this call.
func (q *Q) RevokeDevice(ctx context.Context, tenantID, id string, at time.Time) (bool, error) {
	tag, err := q.db.Exec(ctx, `UPDATE devices SET revoked_at = $3 WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL`,
		tenantID, id, at)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// RevokeExcessDevices keeps at most keep active devices of an identity: the device
// keepID and the other devices with the most recent last use. It revokes the other
// active devices and returns their IDs.
func (q *Q) RevokeExcessDevices(ctx context.Context, tenantID, identityID, keepID string, keep int, at time.Time) ([]string, error) {
	rows, err := q.db.Query(ctx, `UPDATE devices SET revoked_at = $4 WHERE tenant_id = $1 AND id IN (
		SELECT id FROM devices WHERE tenant_id = $1 AND identity_id = $2 AND id <> $5 AND revoked_at IS NULL
		AND expires_at > $4 ORDER BY last_used_at DESC, id COLLATE "C" DESC OFFSET $3) RETURNING id`,
		tenantID, identityID, max(keep-1, 0), at, keepID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// ListDevices lists the devices of an identity that are active at the time now, the
// newest first.
func (q *Q) ListDevices(ctx context.Context, tenantID, identityID string, now time.Time, p Page) ([]*Device, string, error) {
	p = p.Norm()
	rows, err := q.db.Query(ctx, `SELECT `+deviceCols+` FROM devices WHERE tenant_id = $1 AND identity_id = $2
		AND ($3 = '' OR id COLLATE "C" < $3) AND revoked_at IS NULL AND expires_at > $5
		ORDER BY id COLLATE "C" DESC LIMIT $4`, tenantID, identityID, p.Cursor, p.Limit+1, now)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var out []*Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, "", err
		}
		out = append(out, d)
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

// ListAllDevices lists all devices of an identity, also the revoked and the expired
// devices that the database keeps, the oldest first. The data export uses it.
func (q *Q) ListAllDevices(ctx context.Context, tenantID, identityID string) ([]*Device, error) {
	rows, err := q.db.Query(ctx, `SELECT `+deviceCols+` FROM devices WHERE tenant_id = $1 AND identity_id = $2
		ORDER BY id COLLATE "C"`, tenantID, identityID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Device{}
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ListDeviceIDs returns the IDs of all devices of an identity, also the revoked and
// the expired devices.
func (q *Q) ListDeviceIDs(ctx context.Context, tenantID, identityID string) ([]string, error) {
	rows, err := q.db.Query(ctx, `SELECT id FROM devices WHERE tenant_id = $1 AND identity_id = $2`, tenantID, identityID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
