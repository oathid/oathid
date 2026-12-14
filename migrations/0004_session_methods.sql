-- The OathID methods of each session (email_code, passkey, security_key, totp,
-- recovery_code), in addition to the RFC 8176 values in amr. A session of an earlier
-- release has an empty list.
--
-- Compatibility: the queries of the previous release name their columns, thus they
-- work on this schema. The column has a constant default, thus the ALTER does not
-- rewrite the table. The lock timeout stops the migration if it waits too long for
-- the lock of the busy table.

SET LOCAL lock_timeout = '5s';

ALTER TABLE sessions ADD COLUMN methods text[] NOT NULL DEFAULT '{}';
