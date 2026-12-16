-- The IDs of the used SAML 2.0 assertions of issue #37 (record 0032, item 13), until
-- their expiry. A second use of an assertion ID at the same connection is a replay,
-- and OathID refuses it. The cleanup removes a row after expires_at.
--
-- An assertion ID is unique at its identity provider. The audience of an assertion
-- is the entity ID of OathID for one connection, thus the key has the connection.
-- The foreign key removes the rows of a deleted connection.
--
-- Compatibility: the previous release does not use the table. The table is new and
-- empty, thus the foreign key to connections holds its lock for a short time only.
-- The lock timeout stops the migration if it waits too long for that lock.

SET LOCAL lock_timeout = '5s';

CREATE TABLE saml_assertions (
    tenant_id      text COLLATE "C" NOT NULL,
    connection_id  text COLLATE "C" NOT NULL,
    assertion_id   text COLLATE "C" NOT NULL,
    expires_at     timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, connection_id, assertion_id),
    FOREIGN KEY (tenant_id, connection_id) REFERENCES connections (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX saml_assertions_expiry_idx ON saml_assertions (tenant_id, expires_at);
