-- The explicit access of an API key to all tenants (issue #237). Expand step.
--
-- all_tenants = true gives the key access to all tenants: the value ["*"] of
-- tenant_ids in the Admin API. Then tenant_ids is empty. For the roles tenant_admin,
-- support_agent and auditor, a key with all_tenants = false has only the tenants of
-- tenant_ids. An owner key has all tenants because of its role: its all_tenants
-- stays false and its tenant_ids stays empty.
--
-- Before this migration, an empty tenant_ids gave all tenants. The UPDATE gives
-- all_tenants = true to each such key of a role other than owner, also to a revoked
-- key. Thus no key loses access.
--
-- Rollback (record 0025): the previous release does not read all_tenants. It reads
-- an empty tenant_ids as all tenants. A row of a role other than owner with
-- all_tenants = false and an empty tenant_ids is thus dangerous. This release gives
-- the key no tenant. After a rollback, the previous release gives it all tenants.
-- The constraint api_keys_tenant_scope refuses such a row.
--
-- Thus each row of a role other than owner has all_tenants = true (all tenants in
-- the two releases) or at least one tenant ID (the same tenants in the two
-- releases). tenant_ids never contains "*". The delete of a tenant does not change
-- api_keys: the key keeps the ID of the deleted tenant, thus its list does not
-- become empty. Tenant IDs are never used again.
--
-- After a rollback, the constraint refuses an INSERT of the previous release for a
-- key of a role other than owner with an empty list. That is the safe result: the
-- operator gives a list of tenants, or rolls forward. The INSERT of
-- the previous release does not name all_tenants, thus a new row gets the default
-- false.

SET LOCAL lock_timeout = '5s';

ALTER TABLE api_keys ADD COLUMN all_tenants boolean NOT NULL DEFAULT false;

UPDATE api_keys SET all_tenants = true
    WHERE role <> 'owner' AND cardinality(tenant_ids) = 0;

ALTER TABLE api_keys ADD CONSTRAINT api_keys_tenant_scope
    CHECK (role = 'owner' OR all_tenants OR cardinality(tenant_ids) > 0);
