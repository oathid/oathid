-- Known devices of issue #142 (record 0027, item 8). After each sign-in in browser
-- mode, OathID sets a device cookie for the identity. The cookie holds the device ID
-- and a random secret. OathID keeps only the SHA-256 hash of the secret.
--
-- Some flow submits have a valid device cookie of the identity of the code address.
-- These submits use the counters of the device for the email codes. They do not use
-- the shared counters of the identifier.
--
-- expires_at is the end of the device. Each new session of the same identity in the
-- same browser gives the device a new secret and a new end. A revoked device keeps
-- its row with revoked_at until the cleanup removes it.
--
-- The foreign key removes the devices of a deleted identity.
--
-- Compatibility: the previous release does not use the table devices. Its deletion
-- of an identity removes the devices through the foreign key. The lock timeout stops
-- the migration if it waits too long for the lock of the table identities.

SET LOCAL lock_timeout = '5s';

CREATE TABLE devices (
    tenant_id     text COLLATE "C" NOT NULL,
    id            text COLLATE "C" NOT NULL,
    identity_id   text COLLATE "C" NOT NULL,
    secret_hash   bytea NOT NULL,
    user_agent    text,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_used_at  timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    revoked_at    timestamptz,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, identity_id) REFERENCES identities (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX devices_identity_idx ON devices (tenant_id, identity_id, id);
-- The cleanup (DeleteExpired): the expired devices and the revoked devices of each
-- batch.
CREATE INDEX devices_expiry_idx ON devices (tenant_id, expires_at);
CREATE INDEX devices_revoked_idx ON devices (tenant_id, revoked_at)
    WHERE revoked_at IS NOT NULL;
