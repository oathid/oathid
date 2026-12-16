-- Connections of issue #35 (record 0032, items 12 and 19): the upstream providers of a
-- tenant for social sign-in, OpenID Connect and OAuth 2.0.
--
-- config holds the members of the connection that are not secret, as a JSON object.
-- Examples are client_id, issuer, the endpoints, scopes and mapping. For the preset
-- apple, it also holds the team ID and the key ID.
--
-- client_secret_enc holds the client secret. private_key_enc holds the private key
-- of the preset apple. The master key encrypts the two values, as it encrypts the
-- signing keys. No response of the API gives them.
--
-- connection_accounts links an account at a provider (the connection and the subject
-- of the provider) to the credential of the type connection of an identity. The
-- primary key makes sure that one account gives one identity. A deletion of the
-- credential, the identity or the connection removes the link through the foreign
-- keys.
--
-- Compatibility: the previous release does not use the new tables. The tables are
-- new and empty, thus the foreign key to credentials holds its lock for a short
-- time only. The lock timeout stops the migration if it waits too long for that
-- lock.

SET LOCAL lock_timeout = '5s';

CREATE TABLE connections (
    tenant_id             text COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id                    text COLLATE "C" NOT NULL,
    type                  text NOT NULL,
    preset                text,
    name                  text NOT NULL,
    enabled               boolean NOT NULL DEFAULT true,
    trust_email_verified  boolean NOT NULL DEFAULT false,
    config                jsonb NOT NULL DEFAULT '{}'::jsonb,
    client_secret_enc     bytea,
    private_key_enc       bytea,
    version               integer NOT NULL DEFAULT 1,
    created_at            timestamptz NOT NULL DEFAULT now(),
    updated_at            timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE connection_accounts (
    tenant_id      text COLLATE "C" NOT NULL,
    connection_id  text COLLATE "C" NOT NULL,
    subject        text COLLATE "C" NOT NULL,
    credential_id  text COLLATE "C" NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, connection_id, subject),
    UNIQUE (tenant_id, credential_id),
    FOREIGN KEY (tenant_id, connection_id) REFERENCES connections (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, credential_id) REFERENCES credentials (tenant_id, id) ON DELETE CASCADE
);
