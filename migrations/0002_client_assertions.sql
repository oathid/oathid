-- The IDs (jti) of used private_key_jwt client assertions, until their expiry.
-- A second use of a jti is a replay.
CREATE TABLE client_assertions (
    tenant_id   text NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    client_id   text NOT NULL,
    jti         text NOT NULL,
    expires_at  timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, client_id, jti)
);
CREATE INDEX client_assertions_expiry_idx ON client_assertions (tenant_id, expires_at);
