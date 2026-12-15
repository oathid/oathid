-- Tenant secrets of issue #30 (record 0032, items 39 and 61). A tenant keeps the
-- secret values of its modules here, for example the API token of an SMS gateway.
-- The module configuration (settings.module_config) holds no secret value: a member
-- with "x-oathid-secret": true in the schema of the module names a secret of this
-- table.
--
-- value_enc is the value, encrypted with the master key. The encryption binds the
-- value to the tenant ID and the name. Thus a value that moves to a different row
-- does not decrypt. No response of the Admin API gives a value.
--
-- The name has the pattern ^[a-z][a-z0-9_.-]{0,62}$. The Admin API lists the
-- secrets of a tenant in the byte order of the names, thus the name has the
-- collation "C".
--
-- The foreign key removes the secrets of a deleted tenant.
--
-- Compatibility: the previous release does not use the table tenant_secrets. Its
-- deletion of a tenant removes the secrets through the foreign key. The lock timeout
-- stops the migration if it waits too long for the lock of the table tenants.

SET LOCAL lock_timeout = '5s';

CREATE TABLE tenant_secrets (
    tenant_id   text COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name        text COLLATE "C" NOT NULL,
    value_enc   bytea NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, name)
);
