-- oathid:no-transaction
--
-- Indexes for the account deletion (the erasure of issue #23), the data export and
-- the cleanup of the expired rows (issue #139). Without these indexes, these
-- statements read all rows of the tenant. The test TestErasureExportCleanupPlans
-- makes sure that each statement uses its index, and that each index has a
-- statement.
--
-- The erasure of the flows has no index for the identity. It reads the flows of the
-- tenant with an index on tenant_id. An index on an expression of flows.data stops
-- the HOT updates at each step of a flow. The time of a flow step is important. The
-- erasure is rare, and the expiry and the cleanup keep the flows of a tenant few.
--
-- The first line tells the migration runner to run this file without a transaction
-- (see the package migrations). PostgreSQL cannot build an index concurrently in a
-- transaction. The runner runs one statement at a time, and records the migration
-- after all statements pass.
--
-- Locks: CREATE INDEX CONCURRENTLY does not lock the table for writes. The queries
-- and the writes of the running processes continue during the build. The build
-- waits until the transactions that started before it end, and reads the table two
-- times. Thus the build can take time on a large table. During the build, other
-- schema changes and VACUUM of the same table wait.
--
-- After a build stops (for example after an error, a cancel or the end of the
-- process), the index stays, and it is invalid. At the next run, the runner drops
-- the invalid index and builds it again.
--
-- A process of a previous release that starts during the build waits for the
-- migration lock in PostgreSQL. Then PostgreSQL can stop the build or that process
-- with a deadlock error (SQLSTATE 40P01). Apply the migrations again.
--
-- Compatibility: the migration adds indexes only. It changes no column. Thus the
-- code of the previous release runs on this schema.
--
-- Each index has tenant_id as its first column, except on idempotency_keys, which
-- has no tenant. Some indexes have a WHERE clause: the statements that use them
-- examine only these rows, thus the index can be smaller.

-- The audit events of an identity: the export (ListIdentityAuditEvents) and the
-- removal of the IP addresses by the erasure.
CREATE INDEX CONCURRENTLY IF NOT EXISTS audit_events_actor_idx ON audit_events (tenant_id, actor_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS audit_events_target_idx ON audit_events (tenant_id, target_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS audit_events_identity_idx ON audit_events (tenant_id, (details->>'identity_id'))
    WHERE (details->>'identity_id') IS NOT NULL;

-- Erasure: the refresh tokens and the authorization requests of the identity.
CREATE INDEX CONCURRENTLY IF NOT EXISTS refresh_tokens_identity_idx ON refresh_tokens (tenant_id, identity_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS auth_requests_subject_idx ON auth_requests (tenant_id, subject);

-- Erasure: the risk signals with a key or a value of the identity. Many signals
-- have an empty value. They are not in the index of the values.
CREATE INDEX CONCURRENTLY IF NOT EXISTS risk_signals_key_idx ON risk_signals (tenant_id, key);
CREATE INDEX CONCURRENTLY IF NOT EXISTS risk_signals_value_idx ON risk_signals (tenant_id, value)
    WHERE value <> '';

-- Erasure: the emails of the identity and the emails to its addresses.
CREATE INDEX CONCURRENTLY IF NOT EXISTS outbox_identity_idx ON outbox (tenant_id, (payload->>'identity_id'))
    WHERE kind = 'email';
CREATE INDEX CONCURRENTLY IF NOT EXISTS outbox_recipient_idx ON outbox (tenant_id, (payload->>'to'))
    WHERE kind = 'email';

-- Cleanup (DeleteExpired, DeleteExpiredIdempotency): the expired rows of each batch.
CREATE INDEX CONCURRENTLY IF NOT EXISTS auth_requests_expiry_idx ON auth_requests (tenant_id, expires_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS refresh_tokens_expiry_idx ON refresh_tokens (tenant_id, expires_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS risk_signals_time_idx ON risk_signals (tenant_id, at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS outbox_delivered_idx ON outbox (tenant_id, delivered_at)
    WHERE delivered_at IS NOT NULL;
CREATE INDEX CONCURRENTLY IF NOT EXISTS outbox_failed_idx ON outbox (tenant_id, failed_at)
    WHERE failed_at IS NOT NULL;
CREATE INDEX CONCURRENTLY IF NOT EXISTS devices_expiry_idx ON devices (tenant_id, expires_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS devices_revoked_idx ON devices (tenant_id, revoked_at)
    WHERE revoked_at IS NOT NULL;
CREATE INDEX CONCURRENTLY IF NOT EXISTS idempotency_keys_created_idx ON idempotency_keys (created_at);
