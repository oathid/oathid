-- The source of each identifier (record 0032, item 12). Expand step.
--
-- source is the origin of the identifier:
--   person      the person gave the address in a flow
--   hook        a hook added the address to the traits
--   connection  an upstream provider gave the address
--   admin       an operator set the address with the Admin API
--   import      an import gave the address
-- NULL is unknown: a row from before this migration. OathID uses such a row as
-- before.
--
-- An unverified identifier from a hook or a connection gives no sign-in, and it does
-- not stop a registration of the same address. When a person proves the address
-- with a code, OathID removes that identifier from its identity. It does this in the
-- same transaction, before it adds the identifier to the identity of the person.
-- Thus an address is never on two identities, and the primary key stays.
--
-- Migration 0011 builds identifiers_verified_key, the unique index of the verified
-- identifiers, without a lock for the writes. A subsequent release removes the
-- primary key of (tenant_id, type, value) (contract step). Then two identities can
-- have the same unverified address, and that index keeps each verified address
-- unique. The contract step cannot come in this release: the code of the previous
-- release finds an identity through one row of each address (record 0025).
--
-- Compatibility: the queries of the previous release name their columns, and its
-- INSERT gives the new column NULL. The column has no default, thus the ALTER does
-- not rewrite the table. The constraint is NOT VALID: PostgreSQL does not read the
-- rows that exist, and each new row must agree with it. The rows that exist are
-- NULL, which agrees. The lock timeout stops the migration if it waits too long for
-- the lock of the table.
--
-- During the rolling restart, a process of the previous release can write the
-- identifiers of an identity again without the source: the row then has NULL. That
-- process also gives the state verified to each identifier from a hook. Thus the
-- correction applies fully only after all processes run this release.

SET LOCAL lock_timeout = '5s';

ALTER TABLE identifiers ADD COLUMN source text;
ALTER TABLE identifiers ADD CONSTRAINT identifiers_source_check
    CHECK (source IN ('person', 'hook', 'connection', 'admin', 'import')) NOT VALID;
