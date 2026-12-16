package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/oathid/oathid/internal/id"
)

// ---- Audit events

// InsertAuditEvent inserts an audit event.
func (q *Q) InsertAuditEvent(ctx context.Context, e *AuditEvent) error {
	details := []byte(e.Details)
	if len(details) == 0 {
		details = []byte("{}")
	}
	return mapErr(q.db.QueryRow(ctx, `INSERT INTO audit_events (tenant_id, id, action, actor_type, actor_id, target_type,
		target_id, cause_codes, details, ip_address, trace_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING time`,
		e.TenantID, e.ID, e.Action, e.ActorType, e.ActorID, e.TargetType, e.TargetID, nz(e.CauseCodes), details,
		e.IPAddress, e.TraceID).Scan(&e.Time))
}

// AuditFilter filters a list of audit events.
type AuditFilter struct {
	Actor  string
	Target string
	Action string
	Since  *time.Time
	Until  *time.Time
}

// allTenantKeys selects the API keys that can use each tenant: the keys with
// all_tenants and the owner keys (issue #242). A key with a list of tenants is not
// in it: each tenant of its list has a copy of its events. Thus a tenant never gets
// an event two times.
const allTenantKeys = `SELECT id FROM api_keys WHERE all_tenants OR role = 'owner'`

// auditFilter is the filter of each part of ListAuditEvents. The parameters are
// the cursor ($2), actor ($3), target ($4), action ($5), since ($6) and until ($7).
// $8 is the page size.
const auditFilter = `($2 = '' OR id < $2) AND ($3 = '' OR actor_id = $3) AND ($4 = '' OR target_id = $4)
	AND ($5 = '' OR action = $5) AND ($6::timestamptz IS NULL OR time >= $6) AND ($7::timestamptz IS NULL OR time < $7)
	ORDER BY id DESC LIMIT $8`

// keyEventActions are the actions of the key events.
var keyEventActions = []string{"api_key.created", "api_key.revoked"}

// keyEvent selects the key events: the events with an action of keyEventActions and
// a target of the type api_key.
var keyEvent = `target_type = 'api_key' AND action IN ('` + strings.Join(keyEventActions, "', '") + `')`

// auditOwnEvents are the events with the tenant ID $1. In the list of a tenant, a
// key event has no IP address and no trace ID, as an event of auditKeyEvents has.
// The key events of a tenant are the copies of the key events of a key with a list
// of tenants (writeKeyEvent in the package admin). writeKeyEvent writes a new copy
// without these values. The read changes no row: it removes the values of the
// copies from before that change. The list of the install (the tenant ID "") gives
// the values of each row. The CASE expressions do not change the plan.
var auditOwnEvents = `SELECT tenant_id, id, time, action, actor_type, actor_id, target_type, target_id, cause_codes,
	details, CASE WHEN $1::text <> '' AND ` + keyEvent + ` THEN NULL ELSE ip_address END AS ip_address,
	CASE WHEN $1::text <> '' AND ` + keyEvent + ` THEN NULL ELSE trace_id END AS trace_id
	FROM audit_events WHERE tenant_id = $1 AND ` + auditFilter

// auditKeyEvents are the key events of the install with a target of allTenantKeys,
// for the list of the tenant $1. The tenant must exist. Each event has the tenant ID
// $1, as a copy in the tenant has. Its details have only the member role, as a copy
// has: they never name a tenant. It has the actor of the install record, thus the
// staff of the tenant see which key made the key. It has no IP address and no trace
// ID: these values of an operator of the install are not data of the tenant.
var auditKeyEvents = `SELECT $1, id, time, action, actor_type, actor_id, target_type, target_id,
	cause_codes, CASE WHEN details ? 'role' THEN jsonb_build_object('role', details->'role') ELSE '{}'::jsonb END,
	NULL::text, NULL::text FROM audit_events WHERE tenant_id = '' AND ` + keyEvent + `
	AND target_id = ANY (ARRAY(` + allTenantKeys + `))
	AND EXISTS (SELECT 1 FROM tenants WHERE id = $1) AND ` + auditFilter

// keyEventsCanMatch tells if a key event of auditKeyEvents can match the filter: its
// action is in keyEventActions and its target is an API key. The list skips the key
// part for a different action or target. The skip does not change the result.
func keyEventsCanMatch(f AuditFilter) bool {
	return (f.Action == "" || slices.Contains(keyEventActions, f.Action)) &&
		(f.Target == "" || id.HasPrefix(f.Target, id.APIKey))
}

// ListAuditEvents lists the audit events of a tenant, the newest first. The cursor
// is the ID of the last event of the previous page. The tenant ID "" lists the
// events of the install.
//
// The list of a tenant also has the key events of auditKeyEvents (issue #242). The
// keys of allTenantKeys can use each tenant, also a tenant that is newer than the
// key. The filters and the cursor apply to the two parts in one query. Each part
// gives at most one page in the order of the IDs, and the merge of the two parts
// gives the page. If keyEventsCanMatch is false, the query has only the first part.
// In the list of a tenant, each key event of the two parts has no IP address and no
// trace ID.
func (q *Q) ListAuditEvents(ctx context.Context, tenantID string, f AuditFilter, p Page) ([]*AuditEvent, string, error) {
	p = p.Norm()
	cursor := p.Cursor
	query := auditOwnEvents
	if tenantID != "" && keyEventsCanMatch(f) {
		query = `SELECT * FROM ((` + auditOwnEvents + `) UNION ALL (` + auditKeyEvents + `)) AS events ORDER BY id DESC LIMIT $8`
	}
	rows, err := q.db.Query(ctx, query, tenantID, cursor, f.Actor, f.Target, f.Action, f.Since, f.Until, p.Limit+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var out []*AuditEvent
	for rows.Next() {
		var e AuditEvent
		if err := rows.Scan(&e.TenantID, &e.ID, &e.Time, &e.Action, &e.ActorType, &e.ActorID, &e.TargetType, &e.TargetID,
			&e.CauseCodes, &e.Details, &e.IPAddress, &e.TraceID); err != nil {
			return nil, "", err
		}
		out = append(out, &e)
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

// ---- Webhooks

const webhookCols = `tenant_id, id, url, event_types, enabled, description, secret_enc, version, created_at, updated_at`

func scanWebhook(row pgx.Row) (*Webhook, error) {
	var w Webhook
	if err := row.Scan(&w.TenantID, &w.ID, &w.URL, &w.EventTypes, &w.Enabled, &w.Description, &w.SecretEnc, &w.Version,
		&w.CreatedAt, &w.UpdatedAt); err != nil {
		return nil, mapErr(err)
	}
	return &w, nil
}

// CreateWebhook inserts a webhook.
func (q *Q) CreateWebhook(ctx context.Context, w *Webhook) error {
	got, err := scanWebhook(q.db.QueryRow(ctx, `INSERT INTO webhooks (tenant_id, id, url, event_types, enabled, description,
		secret_enc) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING `+webhookCols, w.TenantID, w.ID, w.URL, nz(w.EventTypes),
		w.Enabled, w.Description, w.SecretEnc))
	if err != nil {
		return err
	}
	*w = *got
	return nil
}

// GetWebhook reads a webhook.
func (q *Q) GetWebhook(ctx context.Context, tenantID, id string) (*Webhook, error) {
	return scanWebhook(q.db.QueryRow(ctx, `SELECT `+webhookCols+` FROM webhooks WHERE tenant_id = $1 AND id = $2`, tenantID, id))
}

// ListWebhooks lists the webhooks of a tenant.
func (q *Q) ListWebhooks(ctx context.Context, tenantID string, p Page) ([]*Webhook, string, error) {
	p = p.Norm()
	rows, err := q.db.Query(ctx, `SELECT `+webhookCols+` FROM webhooks WHERE tenant_id = $1 AND id > $2 ORDER BY id LIMIT $3`,
		tenantID, p.Cursor, p.Limit+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var out []*Webhook
	for rows.Next() {
		w, err := scanWebhook(rows)
		if err != nil {
			return nil, "", err
		}
		out = append(out, w)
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

// WebhooksForEvent lists the enabled webhooks of a tenant for an event type.
func (q *Q) WebhooksForEvent(ctx context.Context, tenantID, eventType string) ([]*Webhook, error) {
	rows, err := q.db.Query(ctx, `SELECT `+webhookCols+` FROM webhooks WHERE tenant_id = $1 AND enabled
		AND $2 = ANY (event_types)`, tenantID, eventType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Webhook
	for rows.Next() {
		w, err := scanWebhook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// UpdateWebhook writes a webhook if its version is the expected version.
func (q *Q) UpdateWebhook(ctx context.Context, w *Webhook, expectedVersion int) error {
	got, err := scanWebhook(q.db.QueryRow(ctx, `UPDATE webhooks SET url = $3, event_types = $4, enabled = $5, description = $6,
		version = version + 1, updated_at = now() WHERE tenant_id = $1 AND id = $2 AND version = $7 RETURNING `+webhookCols,
		w.TenantID, w.ID, w.URL, nz(w.EventTypes), w.Enabled, w.Description, expectedVersion))
	if err == ErrNotFound {
		if _, err2 := q.GetWebhook(ctx, w.TenantID, w.ID); err2 == nil {
			return ErrVersion
		}
	}
	if err != nil {
		return err
	}
	*w = *got
	return nil
}

// DeleteWebhook removes a webhook.
func (q *Q) DeleteWebhook(ctx context.Context, tenantID, id string) error {
	return one(q.db.Exec(ctx, `DELETE FROM webhooks WHERE tenant_id = $1 AND id = $2`, tenantID, id))
}

// ---- Outbox

// InsertOutbox inserts an outbox entry. An entry with DeliveredAt is finished at
// the insert: the worker never claims it (OutboxDecoy).
func (q *Q) InsertOutbox(ctx context.Context, e *OutboxEntry) error {
	return mapErr(q.db.QueryRow(ctx, `INSERT INTO outbox (tenant_id, id, kind, webhook_id, payload, delivered_at)
		VALUES ($1,$2,$3,$4,$5,$6) RETURNING next_attempt_at, created_at`,
		e.TenantID, e.ID, e.Kind, e.WebhookID, []byte(e.Payload), e.DeliveredAt).
		Scan(&e.NextAttemptAt, &e.CreatedAt))
}

// ClaimOutbox claims up to limit due entries of a tenant for delivery, and returns
// them in the order of their due time, without their payloads. The entries of the
// kinds skip stay in the outbox. The claim is one statement: it holds the locks of
// the entries only for the time of the statement. Run it on the pool (Store.Q), not
// in a transaction: then the claim commits immediately. The caller delivers the
// entries outside a transaction.
//
// The claim gives each entry a lease: it sets next_attempt_at to the time of the
// database clock (clock_timestamp) plus lease. The lease must be 1 ms or more. Until
// the lease ends, no claim gets the entry. When the lease ends, the entry is due
// again. Thus an entry stays in the outbox until the worker records the result of a
// delivery (at-least-once delivery). The due times and the leases of the outbox use
// only the clock of the database, thus the clocks of the workers have no effect.
//
// The lease end and the attempts of a returned entry identify the claim. Each
// subsequent claim of the entry sets a lease end that is after the previous lease
// end. StartOutboxDelivery, MarkOutboxDelivered, MarkOutboxRetry and ReleaseOutbox
// change the entry only while the claim is current.
func (q *Q) ClaimOutbox(ctx context.Context, tenantID string, lease time.Duration, limit int, skip ...string) ([]*OutboxEntry, error) {
	if lease < time.Millisecond {
		return nil, errors.New("store: the lease must be 1 ms or more")
	}
	rows, err := q.db.Query(ctx, `WITH due AS MATERIALIZED (SELECT tenant_id, id, next_attempt_at FROM outbox
		WHERE tenant_id = $1 AND delivered_at IS NULL AND failed_at IS NULL AND next_attempt_at <= now()
		AND kind <> ALL($4::text[]) ORDER BY next_attempt_at, id LIMIT $3 FOR UPDATE SKIP LOCKED)
		UPDATE outbox o SET next_attempt_at = clock_timestamp() + $2::bigint * interval '1 microsecond' FROM due
		WHERE o.tenant_id = due.tenant_id AND o.id = due.id
		RETURNING o.tenant_id, o.id, o.kind, o.webhook_id, o.attempts, o.next_attempt_at, o.created_at, due.next_attempt_at`,
		tenantID, lease.Microseconds(), limit, nonNil(skip))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*OutboxEntry
	due := map[*OutboxEntry]time.Time{}
	for rows.Next() {
		var e OutboxEntry
		var at time.Time
		if err := rows.Scan(&e.TenantID, &e.ID, &e.Kind, &e.WebhookID, &e.Attempts, &e.NextAttemptAt, &e.CreatedAt, &at); err != nil {
			return nil, err
		}
		out = append(out, &e)
		due[&e] = at
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// The order of RETURNING is not specified.
	slices.SortFunc(out, func(a, b *OutboxEntry) int {
		if c := due[a].Compare(due[b]); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

// outboxClaimed is the condition of a statement on the claimed entry $1, $2. The
// entry must wait for delivery, and its lease end ($3) and its attempts ($4) must be
// those of the claim.
const outboxClaimed = `tenant_id = $1 AND id = $2 AND next_attempt_at = $3 AND attempts = $4
	AND delivered_at IS NULL AND failed_at IS NULL`

// StartOutboxDelivery starts the delivery of the claimed entry e. It extends the lease
// to the time of the database clock (clock_timestamp) plus lease. If the statement
// waits for the lock of the entry, the lease starts after the wait. It returns the
// entry as it is in the
// outbox, with the new lease end. The statement never makes the lease shorter. If
// the entry is not in the outbox or the claim of e is not current, it returns
// ErrNotFound. Then the caller does not deliver the entry. Thus the worker does not
// start the delivery of an entry that an erasure removed.
func (q *Q) StartOutboxDelivery(ctx context.Context, e *OutboxEntry, lease time.Duration) (*OutboxEntry, error) {
	got := *e
	// The statement locks the entry first. Thus it reads the clock after a wait for
	// the lock.
	err := q.db.QueryRow(ctx, `WITH locked AS MATERIALIZED (SELECT tenant_id, id FROM outbox WHERE `+outboxClaimed+` FOR UPDATE)
		UPDATE outbox o SET next_attempt_at = GREATEST(o.next_attempt_at, clock_timestamp() + $5::bigint * interval '1 microsecond')
		FROM locked WHERE o.tenant_id = locked.tenant_id AND o.id = locked.id
		RETURNING o.kind, o.webhook_id, o.payload, o.next_attempt_at`,
		e.TenantID, e.ID, e.NextAttemptAt, e.Attempts, lease.Microseconds()).
		Scan(&got.Kind, &got.WebhookID, &got.Payload, &got.NextAttemptAt)
	if err != nil {
		return nil, mapErr(err)
	}
	return &got, nil
}

// ReleaseOutbox ends the claim of the entry e without a result: the entry is due
// immediately, and its attempts do not change. If the entry is not in the outbox or
// the claim of e is not current, it changes nothing and returns ErrNotFound.
func (q *Q) ReleaseOutbox(ctx context.Context, e *OutboxEntry) error {
	return one(q.db.Exec(ctx, `UPDATE outbox SET next_attempt_at = now() WHERE `+outboxClaimed,
		e.TenantID, e.ID, e.NextAttemptAt, e.Attempts))
}

// HoldOutboxEmails moves up to limit due emails of a tenant out of the due range. It
// sets next_attempt_at to the time of the database plus wait. Their attempts do not
// change. During the wait, the claims and TenantsWithPendingOutbox do not read them.
// The worker uses it for the emails that it keeps in the outbox. HoldOutboxEmails
// does not wait for locked entries, and it returns the number of entries that it
// moved.
func (q *Q) HoldOutboxEmails(ctx context.Context, tenantID string, wait time.Duration, limit int) (int64, error) {
	tag, err := q.db.Exec(ctx, `WITH due AS MATERIALIZED (SELECT tenant_id, id FROM outbox
		WHERE tenant_id = $1 AND delivered_at IS NULL AND failed_at IS NULL AND next_attempt_at <= now() AND kind = 'email'
		ORDER BY next_attempt_at, id LIMIT $3 FOR UPDATE SKIP LOCKED)
		UPDATE outbox o SET next_attempt_at = now() + $2::bigint * interval '1 microsecond' FROM due
		WHERE o.tenant_id = due.tenant_id AND o.id = due.id`, tenantID, wait.Microseconds(), limit)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// TenantsWithPendingOutbox lists the IDs of tenants that have outbox entries to
// deliver at the time of the database, in the order of the IDs.
func (q *Q) TenantsWithPendingOutbox(ctx context.Context) ([]string, error) {
	rows, err := q.db.Query(ctx, `SELECT t.id FROM tenants t WHERE EXISTS (SELECT 1 FROM outbox o WHERE o.tenant_id = t.id
		AND o.delivered_at IS NULL AND o.failed_at IS NULL AND o.next_attempt_at <= now()) ORDER BY t.id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// MarkOutboxDelivered marks the claimed entry e as delivered. It removes the members
// remove from the payload, in the same statement. If the entry is not in the outbox,
// or if the claim of e is not current, it changes nothing and returns ErrNotFound.
// Thus the result of a delivery never adds an entry that an erasure removed.
func (q *Q) MarkOutboxDelivered(ctx context.Context, e *OutboxEntry, at time.Time, remove ...string) error {
	return one(q.db.Exec(ctx, `UPDATE outbox SET delivered_at = $5, attempts = attempts + 1, payload = payload - $6::text[]
		WHERE `+outboxClaimed, e.TenantID, e.ID, e.NextAttemptAt, e.Attempts, at, nonNil(remove)))
}

// MarkOutboxRetry records a failed attempt of the claimed entry e. The next attempt
// is due after the wait backoff, from the time of the database. If failed is true,
// the entry gets no more attempts, and the statement also removes the members
// remove from the payload. If the entry is not in the outbox, or if the claim of e is
// not current, it changes nothing and returns ErrNotFound.
func (q *Q) MarkOutboxRetry(ctx context.Context, e *OutboxEntry, lastError string, backoff time.Duration, failed bool, remove ...string) error {
	return one(q.db.Exec(ctx, `UPDATE outbox SET attempts = attempts + 1, last_error = $5,
		next_attempt_at = now() + $6::bigint * interval '1 microsecond',
		failed_at = CASE WHEN $7 THEN now() ELSE NULL END, payload = CASE WHEN $7 THEN payload - $8::text[] ELSE payload END
		WHERE `+outboxClaimed, e.TenantID, e.ID, e.NextAttemptAt, e.Attempts, lastError, backoff.Microseconds(), failed, nonNil(remove)))
}

// nonNil returns v, or an empty slice for nil. A nil slice is NULL in SQL.
func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// ---- API keys

const apiKeyCols = `id, name, role, tenant_ids, all_tenants, key_hash, created_at, last_used_at, revoked_at`

func scanAPIKey(row pgx.Row) (*APIKey, error) {
	var k APIKey
	if err := row.Scan(&k.ID, &k.Name, &k.Role, &k.TenantIDs, &k.AllTenants, &k.KeyHash, &k.CreatedAt, &k.LastUsedAt, &k.RevokedAt); err != nil {
		return nil, mapErr(err)
	}
	return &k, nil
}

// CreateAPIKey adds an API key. A key with AllTenants must have no TenantIDs.
func (q *Q) CreateAPIKey(ctx context.Context, k *APIKey) error {
	if k.AllTenants && len(k.TenantIDs) > 0 {
		return errors.New("store: an API key with access to all tenants has no list of tenants")
	}
	got, err := scanAPIKey(q.db.QueryRow(ctx, `INSERT INTO api_keys (id, name, role, tenant_ids, all_tenants, key_hash)
		VALUES ($1,$2,$3,$4,$5,$6) RETURNING `+apiKeyCols, k.ID, k.Name, k.Role, nz(k.TenantIDs), k.AllTenants, k.KeyHash))
	if err != nil {
		return err
	}
	*k = *got
	return nil
}

// GetAPIKeyByHash reads an API key by the hash of the key.
func (q *Q) GetAPIKeyByHash(ctx context.Context, hash []byte) (*APIKey, error) {
	return scanAPIKey(q.db.QueryRow(ctx, `SELECT `+apiKeyCols+` FROM api_keys WHERE key_hash = $1`, hash))
}

// ListAPIKeys lists API keys.
func (q *Q) ListAPIKeys(ctx context.Context, p Page) ([]*APIKey, string, error) {
	p = p.Norm()
	rows, err := q.db.Query(ctx, `SELECT `+apiKeyCols+` FROM api_keys WHERE id > $1 ORDER BY id LIMIT $2`, p.Cursor, p.Limit+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var out []*APIKey
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, "", err
		}
		out = append(out, k)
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

// CountAPIKeys counts the API keys that are not revoked.
func (q *Q) CountAPIKeys(ctx context.Context) (int, error) {
	var n int
	err := q.db.QueryRow(ctx, `SELECT count(*) FROM api_keys WHERE revoked_at IS NULL`).Scan(&n)
	return n, err
}

// RevokeAPIKey revokes an API key.
func (q *Q) RevokeAPIKey(ctx context.Context, id string, at time.Time) error {
	return one(q.db.Exec(ctx, `UPDATE api_keys SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL`, id, at))
}

// TouchAPIKey records the last use of an API key.
func (q *Q) TouchAPIKey(ctx context.Context, id string, at time.Time) error {
	_, err := q.db.Exec(ctx, `UPDATE api_keys SET last_used_at = $2 WHERE id = $1`, id, at)
	return err
}

// ---- Idempotency keys

// GetIdempotent reads a stored response that is less than 24 hours old.
func (q *Q) GetIdempotent(ctx context.Context, scope, key string) (*IdempotentResponse, error) {
	var r IdempotentResponse
	err := q.db.QueryRow(ctx, `SELECT scope, key, request_hash, status, headers, body, created_at FROM idempotency_keys
		WHERE scope = $1 AND key = $2 AND created_at > now() - interval '24 hours'`, scope, key).
		Scan(&r.Scope, &r.Key, &r.RequestHash, &r.Status, &r.Headers, &r.Body, &r.CreatedAt)
	if err != nil {
		return nil, mapErr(err)
	}
	return &r, nil
}

// PutIdempotent stores a response for an idempotency key.
func (q *Q) PutIdempotent(ctx context.Context, r *IdempotentResponse) error {
	headers := []byte(r.Headers)
	if len(headers) == 0 {
		headers = []byte("{}")
	}
	_, err := q.db.Exec(ctx, `INSERT INTO idempotency_keys (scope, key, request_hash, status, headers, body)
		VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (scope, key) DO UPDATE SET request_hash = EXCLUDED.request_hash,
		status = EXCLUDED.status, headers = EXCLUDED.headers, body = EXCLUDED.body, created_at = now()
		WHERE idempotency_keys.created_at < now() - interval '24 hours'`,
		r.Scope, r.Key, r.RequestHash, r.Status, headers, r.Body)
	return err
}

// ---- Risk signals

// InsertRiskSignal records one signal for the velocity rules.
func (q *Q) InsertRiskSignal(ctx context.Context, tenantID, kind, key, value string, at time.Time) error {
	_, err := q.db.Exec(ctx, `INSERT INTO risk_signals (tenant_id, kind, key, value, at) VALUES ($1,$2,$3,$4,$5)`,
		tenantID, kind, key, value, at)
	return err
}

// CountRiskSignals counts the signals of a kind and a key after the time.
func (q *Q) CountRiskSignals(ctx context.Context, tenantID, kind, key string, since time.Time) (int, error) {
	var n int
	err := q.db.QueryRow(ctx, `SELECT count(*) FROM risk_signals WHERE tenant_id = $1 AND kind = $2 AND key = $3 AND at > $4`,
		tenantID, kind, key, since).Scan(&n)
	return n, err
}

// CountDistinctRiskValues counts the different values of a kind and a key after the
// time.
func (q *Q) CountDistinctRiskValues(ctx context.Context, tenantID, kind, key string, since time.Time) (int, error) {
	var n int
	err := q.db.QueryRow(ctx, `SELECT count(DISTINCT value) FROM risk_signals WHERE tenant_id = $1 AND kind = $2 AND key = $3
		AND at > $4`, tenantID, kind, key, since).Scan(&n)
	return n, err
}

// MaxRiskSignalValue returns the largest value of the signals of a kind and a key
// after the time, or false if there is none. The values compare as text.
func (q *Q) MaxRiskSignalValue(ctx context.Context, tenantID, kind, key string, since time.Time) (string, bool, error) {
	var v *string
	err := q.db.QueryRow(ctx, `SELECT max(value COLLATE "C") FROM risk_signals WHERE tenant_id = $1 AND kind = $2 AND key = $3 AND at > $4`,
		tenantID, kind, key, since).Scan(&v)
	if err != nil || v == nil {
		return "", false, err
	}
	return *v, true, nil
}

// LockKey takes a transaction-level advisory lock on the key. A second transaction
// that locks the same key waits until the first one ends.
func (q *Q) LockKey(ctx context.Context, key string) error {
	_, err := q.db.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, key)
	return err
}

// DeleteRiskSignals removes the signals of a kind and a key.
func (q *Q) DeleteRiskSignals(ctx context.Context, tenantID, kind, key string) error {
	_, err := q.db.Exec(ctx, `DELETE FROM risk_signals WHERE tenant_id = $1 AND kind = $2 AND key = $3`, tenantID, kind, key)
	return err
}

// ---- Cleanup

// ListTenantIDs lists the IDs of all tenants.
func (q *Q) ListTenantIDs(ctx context.Context) ([]string, error) {
	rows, err := q.db.Query(ctx, `SELECT id FROM tenants ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// The batches of the cleanup. Tests change these values.
var (
	// cleanupBatchSize is the maximum number of rows of one DELETE statement. Thus
	// the statement holds its locks for a short time and writes a small amount of
	// WAL.
	cleanupBatchSize = 1000
	// cleanupBatchPause is the pause between two batches.
	cleanupBatchPause = 50 * time.Millisecond
	// cleanupBatchTimeout is the deadline of one batch. Migration 0008 adds an
	// index for each condition. Without it, the search of a batch can read all rows
	// of the tenant.
	cleanupBatchTimeout = 30 * time.Second
	// cleanupMaxBatches is the maximum number of batches for one table in one run.
	// The deleted rows stay in the table until the vacuum, and each batch reads them
	// again. Thus a large backlog takes more than one run, with a vacuum between
	// the runs.
	cleanupMaxBatches = 1000
)

// cleanupStmt is one kind of rows that the cleanup removes: a table and the
// condition of the rows. The condition can use the parameters $1 and $2.
type cleanupStmt struct {
	table, where string
}

// expiredRows are the rows of a tenant that DeleteExpired removes. $1 is the tenant
// and $2 is the time of the run.
var expiredRows = []cleanupStmt{
	{"flows", `tenant_id = $1 AND expires_at < $2::timestamptz - interval '1 day'`},
	{"auth_requests", `tenant_id = $1 AND expires_at < $2::timestamptz`},
	{"risk_signals", `tenant_id = $1 AND at < $2::timestamptz - interval '1 day'`},
	{"refresh_tokens", `tenant_id = $1 AND expires_at < $2::timestamptz - interval '1 day'`},
	{"outbox", `tenant_id = $1 AND (delivered_at < $2::timestamptz - interval '7 days' OR failed_at < $2::timestamptz - interval '7 days')`},
	{"client_assertions", `tenant_id = $1 AND expires_at < $2::timestamptz`},
	{"saml_assertions", `tenant_id = $1 AND expires_at < $2::timestamptz`},
	{"devices", `tenant_id = $1 AND (expires_at < $2::timestamptz - interval '1 day' OR revoked_at < $2::timestamptz - interval '1 day')`},
}

// DeleteExpired removes the expired flows, auth requests, refresh tokens, risk
// signals and used assertion IDs of a tenant, and the devices that expired or were revoked more than one
// day ago. The worker calls it on the pool, not in a transaction. It deletes in
// batches (deleteBatches). An error of one table does not stop the other tables:
// DeleteExpired returns all errors. When the context ends, it stops and adds the
// error of the context.
func (q *Q) DeleteExpired(ctx context.Context, tenantID string, now time.Time) error {
	var errs []error
	for _, c := range expiredRows {
		if err := q.deleteBatches(ctx, c, tenantID, now); err != nil {
			if ctx.Err() != nil {
				return errors.Join(append(errs, ctx.Err())...)
			}
			errs = append(errs, fmt.Errorf("cleanup of %s: %w", c.table, err))
		}
	}
	return errors.Join(errs...)
}

// DeleteExpiredIdempotency removes stored responses that are more than 24 hours old.
// It deletes in batches (deleteBatches). Call it on the pool, not in a transaction.
func (q *Q) DeleteExpiredIdempotency(ctx context.Context, now time.Time) error {
	c := cleanupStmt{"idempotency_keys", `created_at < $1::timestamptz - interval '24 hours'`}
	if err := q.deleteBatches(ctx, c, now); err != nil {
		return fmt.Errorf("cleanup of %s: %w", c.table, err)
	}
	return nil
}

// deleteBatches removes the rows of c in batches of cleanupBatchSize rows, with a
// pause of cleanupBatchPause between two batches. It stops after a batch that finds
// fewer rows than the batch size, after cleanupMaxBatches batches, or at the end of
// the context. Each batch has the deadline cleanupBatchTimeout: then pgx cancels the
// statement. In a transaction, that cancel stops the transaction, thus q must use
// the pool. args are the parameters of the condition. The batch size is the next
// parameter.
//
// The batch selects the physical row IDs (ctid) of the rows. Thus PostgreSQL finds
// the rows of the batch with a TID scan, also in a table without a primary key
// (risk_signals). A row that a different transaction changes during the batch stays.
// PostgreSQL examines the new version of the row, and the new version has a
// different ctid. The loop examines the number of rows that the batch found, not the
// number of deleted rows. Thus such a row does not stop the loop.
func (q *Q) deleteBatches(ctx context.Context, c cleanupStmt, args ...any) error {
	size := max(cleanupBatchSize, 1)
	sql := fmt.Sprintf(`WITH batch AS (SELECT ctid FROM %[1]s WHERE %[2]s LIMIT $%[3]d),
		deleted AS (DELETE FROM %[1]s WHERE ctid = ANY(ARRAY(SELECT ctid FROM batch)) RETURNING 1)
		SELECT (SELECT count(*) FROM batch), (SELECT count(*) FROM deleted)`, c.table, c.where, len(args)+1)
	// Each batch gets a plan for its parameter values (an unnamed statement). After
	// five runs of a prepared statement, PostgreSQL can use a generic plan. The
	// generic plan does not know that few rows are expired. Thus it reads the table
	// from the start, and does not use the index of the condition.
	args = append([]any{pgx.QueryExecModeCacheDescribe}, append(args, size)...)
	for i := 0; i < cleanupMaxBatches; i++ {
		if i > 0 {
			t := time.NewTimer(cleanupBatchPause)
			select {
			case <-ctx.Done():
				t.Stop()
				return ctx.Err()
			case <-t.C:
			}
		}
		var found, deleted int64
		bctx, cancel := context.WithTimeout(ctx, cleanupBatchTimeout)
		err := q.db.QueryRow(bctx, sql, args...).Scan(&found, &deleted)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		if found < int64(size) {
			return nil
		}
	}
	return nil
}

// ListOutbox lists the outbox entries of a tenant and a kind, the newest first. Tests
// and the dev tools use it.
func (q *Q) ListOutbox(ctx context.Context, tenantID, kind string, limit int) ([]*OutboxEntry, error) {
	rows, err := q.db.Query(ctx, `SELECT tenant_id, id, kind, webhook_id, payload, attempts, next_attempt_at, delivered_at,
		failed_at, last_error, created_at FROM outbox WHERE tenant_id = $1 AND kind = $2 ORDER BY created_at DESC, id DESC
		LIMIT $3`, tenantID, kind, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*OutboxEntry
	for rows.Next() {
		var e OutboxEntry
		if err := rows.Scan(&e.TenantID, &e.ID, &e.Kind, &e.WebhookID, &e.Payload, &e.Attempts, &e.NextAttemptAt,
			&e.DeliveredAt, &e.FailedAt, &e.LastError, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &e)
	}
	return out, rows.Err()
}

// LatestRiskSignal returns the time of the newest signal of a kind and a key after
// the time, or false if there is none.
func (q *Q) LatestRiskSignal(ctx context.Context, tenantID, kind, key string, since time.Time) (time.Time, bool, error) {
	var at *time.Time
	err := q.db.QueryRow(ctx, `SELECT max(at) FROM risk_signals WHERE tenant_id = $1 AND kind = $2 AND key = $3 AND at > $4`,
		tenantID, kind, key, since).Scan(&at)
	if err != nil || at == nil {
		return time.Time{}, false, err
	}
	return *at, true, nil
}
