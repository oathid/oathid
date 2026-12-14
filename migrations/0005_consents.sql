-- Consent records of issue #24 (record 0005). A client without the first-party flag
-- gets the codes and the tokens of a person only after the consent of the person.
-- OathID keeps one consent record for each person and client: the purpose, the
-- version of the policy text, the scopes and the times. A revoked consent keeps its
-- row with revoked_at, thus the data export can give it.
--
-- The foreign keys remove the consents of a deleted identity and of a deleted
-- client. Thus a new client with the ID of a deleted client does not get its
-- consents.
--
-- clients.consent_policy_version is the version of the policy text of the client. A
-- consent applies only to the version that the person accepted. After a change of
-- the version, the next authorization request asks for the consent again.
--
-- Compatibility: the previous release does not use the table consents. Its queries
-- of the clients table name their columns, and its INSERT gives the new column its
-- default. The column has a constant default, thus the ALTER does not rewrite the
-- table. The lock timeout stops the migration if it waits too long for the lock of
-- the table.

SET LOCAL lock_timeout = '5s';

CREATE TABLE consents (
    tenant_id       text COLLATE "C" NOT NULL,
    identity_id     text COLLATE "C" NOT NULL,
    client_id       text COLLATE "C" NOT NULL,
    purpose         text NOT NULL,
    policy_version  text NOT NULL,
    scopes          text[] NOT NULL DEFAULT '{}',
    granted_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    revoked_at      timestamptz,
    PRIMARY KEY (tenant_id, identity_id, client_id),
    FOREIGN KEY (tenant_id, identity_id) REFERENCES identities (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, client_id) REFERENCES clients (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX consents_client_idx ON consents (tenant_id, client_id);

ALTER TABLE clients ADD COLUMN consent_policy_version text NOT NULL DEFAULT '1';
