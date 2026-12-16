package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// EraseIdentity removes an identity and each row that holds its personal data
// (issue #23). The foreign keys with ON DELETE CASCADE remove the identifiers, the
// credentials, the sessions, the consents and the known devices. EraseIdentity
// removes these rows:
//
//   - the refresh tokens, the authorization requests and the flows
//   - the risk signals of the identity, of its identifiers, of its known devices and
//     of its previous email addresses (the recipients of the notice of an email
//     change)
//   - the emails of the identity and the emails to its addresses in the outbox
//   - the pending SMS entries of the identity and to its phone numbers in the outbox.
//     The worker removes the personal data of an SMS entry after the delivery and
//     after the last failed attempt (OutboxSMSPersonal), thus only a pending SMS
//     entry has personal data.
//
// An unverified identifier from a hook or a connection is not an address of the
// identity for the flows, the risk signals and the outbox: these rows stay until
// their cleanup (1 day for the flows and the risk signals, 7 days for the outbox),
// also if the address is an address of the person.
//
// A previous address that is an identifier of a different identity at this time
// belongs to that identity: its rows stay. The outbox keeps the notices for 7 days, and the
// risk signals stay for 1 day, thus the notices find each previous address that
// has risk signals. The stored idempotent responses of the Admin API are encrypted
// and stay until their cleanup after 24 hours.
//
// EraseIdentity does not wait for a delivery of the outbox worker, because the
// worker holds no lock during a delivery (ClaimOutbox). A delivery that started
// before the erasure can finish, but its result write finds no entry and changes
// nothing. The worker does not start the delivery of an entry that the erasure
// removed (StartOutboxDelivery).
//
// The audit events stay, because they hold only IDs. EraseIdentity removes the IP
// addresses from the audit events of the identity. Only the audit events of staff
// (an API key as the actor) keep their IP addresses. The flow keepFlowID stays, and
// the caller removes its personal data. Call it in a transaction.
func (q *Q) EraseIdentity(ctx context.Context, tenantID, identityID, keepFlowID string) error {
	// The addresses of the identity. An unverified identifier from a hook or a
	// connection can be the address of a different person, who did not register
	// (record 0032, item 12). The flows, the risk signals and the emails of that
	// address stay.
	values, err := q.ListIdentityAddresses(ctx, tenantID, identityID)
	if err != nil {
		return err
	}
	// A previous address that is an address of a different identity stays. An
	// unverified identifier from a hook or a connection does not make it an address
	// of that identity.
	rows, err := q.db.Query(ctx, `SELECT DISTINCT o.payload->>'to' FROM outbox o WHERE o.tenant_id = $1 AND o.kind = 'email'
		AND o.payload->>'identity_id' = $2 AND o.payload->>'kind' = 'email_changed'
		AND NOT EXISTS (SELECT 1 FROM identifiers i WHERE i.tenant_id = o.tenant_id AND i.type = 'email'
			AND i.value = o.payload->>'to' AND i.identity_id <> $2 AND `+ownedIdentifier("i.")+`)`, tenantID, identityID)
	if err != nil {
		return err
	}
	previous, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	addresses := append(append([]string{}, values...), previous...)
	// The counters of the known devices have the device ID as the key.
	devices, err := q.ListDeviceIDs(ctx, tenantID, identityID)
	if err != nil {
		return err
	}
	stmts := []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM refresh_tokens WHERE tenant_id = $1 AND identity_id = $2`, []any{tenantID, identityID}},
		{`DELETE FROM auth_requests WHERE tenant_id = $1 AND subject = $2`, []any{tenantID, identityID}},
		{`DELETE FROM flows WHERE tenant_id = $1 AND id <> $2 AND (data->>'identity_id' = $3 OR data->>'identifier' = ANY($4))`,
			[]any{tenantID, keepFlowID, identityID, values}},
		{`DELETE FROM risk_signals WHERE tenant_id = $1
			AND (key = $2 OR key = ANY($3) OR (value <> '' AND value = ANY($3)) OR key = ANY($4))`,
			[]any{tenantID, identityID, addresses, devices}},
		{`DELETE FROM outbox WHERE tenant_id = $1 AND kind = 'email' AND (payload->>'to' = ANY($2) OR payload->>'identity_id' = $3)`,
			[]any{tenantID, addresses, identityID}},
		// The pending SMS entries: the index of the pending entries (outbox_pending_idx)
		// gives them. The worker delivers each entry in seconds, thus a tenant has few
		// pending entries.
		{`DELETE FROM outbox WHERE tenant_id = $1 AND kind = 'sms' AND delivered_at IS NULL AND failed_at IS NULL
			AND (payload->>'to' = ANY($2) OR payload->>'identity_id' = $3)`, []any{tenantID, values, identityID}},
		{`UPDATE audit_events SET ip_address = NULL WHERE tenant_id = $1 AND ip_address IS NOT NULL AND actor_type <> 'api_key'
			AND (actor_id = $2 OR target_id = $2 OR details->>'identity_id' = $2)`, []any{tenantID, identityID}},
	}
	for _, s := range stmts {
		if _, err := q.db.Exec(ctx, s.sql, s.args...); err != nil {
			return err
		}
	}
	return one(q.db.Exec(ctx, `DELETE FROM identities WHERE tenant_id = $1 AND id = $2`, tenantID, identityID))
}

// ListIdentityAuditEvents lists the audit events of an identity, the oldest first.
// These are the events with the identity as the actor or the target, and the events
// of its sessions and credentials (details.identity_id).
func (q *Q) ListIdentityAuditEvents(ctx context.Context, tenantID, identityID string) ([]*AuditEvent, error) {
	rows, err := q.db.Query(ctx, `SELECT tenant_id, id, time, action, actor_type, actor_id, target_type, target_id,
		cause_codes, details, ip_address, trace_id FROM audit_events WHERE tenant_id = $1
		AND (actor_id = $2 OR target_id = $2 OR details->>'identity_id' = $2) ORDER BY id`, tenantID, identityID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*AuditEvent{}
	for rows.Next() {
		var e AuditEvent
		if err := rows.Scan(&e.TenantID, &e.ID, &e.Time, &e.Action, &e.ActorType, &e.ActorID, &e.TargetType, &e.TargetID,
			&e.CauseCodes, &e.Details, &e.IPAddress, &e.TraceID); err != nil {
			return nil, err
		}
		out = append(out, &e)
	}
	return out, rows.Err()
}
