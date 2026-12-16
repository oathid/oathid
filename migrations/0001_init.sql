-- The first schema of OathID.
--
-- Each tenant table has tenant_id as the first column of its primary key and of each
-- index.
--
-- Each text ID column has the collation "C". A text ID column has the type text or
-- text[], and its name is id, kid or subject, or ends with _id or _ids. The lists
-- order and compare IDs in byte order. On a database with a linguistic default
-- collation, only an index on a column with the collation "C" gives that order. The
-- test TestIDColumnsUseCollationC makes sure that each text ID column has it.

CREATE TABLE tenants (
    id          text COLLATE "C" PRIMARY KEY,
    slug        text NOT NULL UNIQUE,
    name        text NOT NULL,
    domain      text UNIQUE,
    issuer      text NOT NULL UNIQUE,
    ui_url      text NOT NULL,
    settings    jsonb NOT NULL DEFAULT '{}'::jsonb,
    version     integer NOT NULL DEFAULT 1,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE identity_schemas (
    tenant_id   text COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id          text COLLATE "C" NOT NULL,
    name        text NOT NULL,
    schema      jsonb NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE themes (
    tenant_id   text COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id          text COLLATE "C" NOT NULL,
    name        text NOT NULL,
    client_id   text COLLATE "C",
    document    jsonb NOT NULL DEFAULT '{}'::jsonb,
    version     integer NOT NULL DEFAULT 1,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);
CREATE INDEX themes_client_idx ON themes (tenant_id, client_id);

CREATE TABLE clients (
    tenant_id                   text COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id                          text COLLATE "C" NOT NULL,
    name                        text NOT NULL,
    first_party                 boolean NOT NULL DEFAULT false,
    redirect_uris               text[] NOT NULL DEFAULT '{}',
    post_logout_redirect_uris   text[] NOT NULL DEFAULT '{}',
    allowed_origins             text[] NOT NULL DEFAULT '{}',
    grant_types                 text[] NOT NULL DEFAULT '{authorization_code,refresh_token}',
    scopes                      text[] NOT NULL DEFAULT '{openid,profile,email,offline_access}',
    token_endpoint_auth_method  text NOT NULL,
    secret_hash                 text,
    jwks                        jsonb,
    id_token_alg                text NOT NULL DEFAULT 'RS256',
    theme_id                    text COLLATE "C",
    version                     integer NOT NULL DEFAULT 1,
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

-- The IDs (jti) of the client assertions of private_key_jwt that a client used,
-- until their expiry. A jti that a client sends again is a replay.
CREATE TABLE client_assertions (
    tenant_id   text COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    client_id   text COLLATE "C" NOT NULL,
    jti         text NOT NULL,
    expires_at  timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, client_id, jti)
);
CREATE INDEX client_assertions_expiry_idx ON client_assertions (tenant_id, expires_at);

CREATE TABLE flow_definitions (
    tenant_id   text COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    type        text NOT NULL,
    definition  jsonb NOT NULL,
    version     integer NOT NULL DEFAULT 1,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, type)
);

CREATE TABLE risk_policies (
    tenant_id   text COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    policy      jsonb NOT NULL,
    version     integer NOT NULL DEFAULT 1,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id)
);

CREATE TABLE identities (
    tenant_id     text COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id            text COLLATE "C" NOT NULL,
    schema_id     text COLLATE "C" NOT NULL,
    state         text NOT NULL DEFAULT 'active',
    traits        jsonb NOT NULL DEFAULT '{}'::jsonb,
    locked_until  timestamptz,
    lock_cause    text,
    version       integer NOT NULL DEFAULT 1,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

-- source is the origin of an identifier. These are the values:
--   - person: the person gave the address in a flow.
--   - hook: a hook added the address to the traits.
--   - connection: an upstream provider gave the address.
--   - admin: an operator set the address with the Admin API.
--   - import: an import gave the address.
--   - NULL: the origin is unknown.
--
-- An unverified identifier from a hook or a connection gives no sign-in, and it does
-- not stop a registration of the same address. When a person proves the address with
-- a code, OathID removes that identifier from its identity. It does this in the same
-- transaction, before it adds the identifier to the identity of the person. Thus an
-- address is never on two identities. identifiers_verified_key keeps each verified
-- address unique.
CREATE TABLE identifiers (
    tenant_id     text COLLATE "C" NOT NULL,
    type          text NOT NULL,
    value         text NOT NULL,
    identity_id   text COLLATE "C" NOT NULL,
    verified      boolean NOT NULL DEFAULT false,
    verified_at   timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    source        text CONSTRAINT identifiers_source_check
        CHECK (source IN ('person', 'hook', 'connection', 'admin', 'import')),
    PRIMARY KEY (tenant_id, type, value),
    FOREIGN KEY (tenant_id, identity_id) REFERENCES identities (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX identifiers_identity_idx ON identifiers (tenant_id, identity_id);
CREATE UNIQUE INDEX identifiers_verified_key ON identifiers (tenant_id, type, value) WHERE verified;

CREATE TABLE credentials (
    tenant_id      text COLLATE "C" NOT NULL,
    id             text COLLATE "C" NOT NULL,
    identity_id    text COLLATE "C" NOT NULL,
    type           text NOT NULL,
    name           text,
    webauthn_id    bytea,
    data           jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_used_at   timestamptz,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, identity_id) REFERENCES identities (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX credentials_identity_idx ON credentials (tenant_id, identity_id);
CREATE UNIQUE INDEX credentials_webauthn_idx ON credentials (tenant_id, webauthn_id) WHERE webauthn_id IS NOT NULL;

CREATE TABLE sessions (
    tenant_id          text COLLATE "C" NOT NULL,
    id                 text COLLATE "C" NOT NULL,
    identity_id        text COLLATE "C" NOT NULL,
    token_hash         bytea NOT NULL,
    amr                text[] NOT NULL DEFAULT '{}',
    acr                text NOT NULL,
    authenticated_at   timestamptz NOT NULL,
    expires_at         timestamptz NOT NULL,
    revoked_at         timestamptz,
    revoke_cause       text,
    ip_address         text,
    user_agent         text,
    created_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, identity_id) REFERENCES identities (tenant_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX sessions_token_idx ON sessions (tenant_id, token_hash);
CREATE INDEX sessions_identity_idx ON sessions (tenant_id, identity_id);

CREATE TABLE flows (
    tenant_id          text COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id                 text COLLATE "C" NOT NULL,
    type               text NOT NULL,
    mode               text NOT NULL,
    state              text NOT NULL,
    client_id          text COLLATE "C" NOT NULL,
    step               text,
    return_to          text,
    csrf_token         text,
    browser_hash       bytea,
    flow_token_hash    bytea,
    data               jsonb NOT NULL DEFAULT '{}'::jsonb,
    result             jsonb,
    version            integer NOT NULL DEFAULT 1,
    expires_at         timestamptz NOT NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);
-- The erasure of the flows of an identity has no index for the identity. It reads
-- the flows of the tenant with an index on tenant_id. An index on an expression of
-- flows.data stops the HOT updates at each step of a flow. The erasure is rare, and
-- the expiry and the cleanup keep the flows of a tenant few.
CREATE INDEX flows_expiry_idx ON flows (tenant_id, expires_at);

CREATE TABLE auth_requests (
    tenant_id              text COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id                     text COLLATE "C" NOT NULL,
    client_id              text COLLATE "C" NOT NULL,
    redirect_uri           text NOT NULL DEFAULT '',
    scopes                 text[] NOT NULL DEFAULT '{}',
    state                  text NOT NULL DEFAULT '',
    nonce                  text NOT NULL DEFAULT '',
    response_type          text NOT NULL DEFAULT 'code',
    response_mode          text NOT NULL DEFAULT '',
    code_challenge         text NOT NULL DEFAULT '',
    code_challenge_method  text NOT NULL DEFAULT '',
    subject                text COLLATE "C",
    session_id             text COLLATE "C",
    auth_time              timestamptz,
    amr                    text[] NOT NULL DEFAULT '{}',
    acr                    text NOT NULL DEFAULT '',
    done                   boolean NOT NULL DEFAULT false,
    code_hash              bytea,
    created_at             timestamptz NOT NULL DEFAULT now(),
    expires_at             timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX auth_requests_code_idx ON auth_requests (tenant_id, code_hash) WHERE code_hash IS NOT NULL;
-- The erasure: the authorization requests of the identity.
CREATE INDEX auth_requests_subject_idx ON auth_requests (tenant_id, subject);
-- The cleanup (DeleteExpired): the expired rows of each batch.
CREATE INDEX auth_requests_expiry_idx ON auth_requests (tenant_id, expires_at);
-- The changes of a client (issue #260) use this index:
--   - The removal of scopes (RemoveCodeScopes).
--   - The revocation of the tokens of the client (RevokeClientTokens).
--   - The removal of the codes of a redirect URI (DeleteClientCodes).
-- The first two read each row of the client, thus the index has no condition.
CREATE INDEX auth_requests_client_idx ON auth_requests (tenant_id, client_id);

CREATE TABLE refresh_tokens (
    tenant_id     text COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id            text COLLATE "C" NOT NULL,
    token_hash    bytea NOT NULL,
    session_id    text COLLATE "C",
    identity_id   text COLLATE "C" NOT NULL,
    client_id     text COLLATE "C" NOT NULL,
    scopes        text[] NOT NULL DEFAULT '{}',
    audience      text[] NOT NULL DEFAULT '{}',
    auth_time     timestamptz NOT NULL,
    amr           text[] NOT NULL DEFAULT '{}',
    acr           text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    used_at       timestamptz,
    revoked_at    timestamptz,
    PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX refresh_tokens_hash_idx ON refresh_tokens (tenant_id, token_hash);
CREATE INDEX refresh_tokens_session_idx ON refresh_tokens (tenant_id, session_id);
-- The erasure: the refresh tokens of the identity.
CREATE INDEX refresh_tokens_identity_idx ON refresh_tokens (tenant_id, identity_id);
-- The cleanup (DeleteExpired): the expired rows of each batch.
CREATE INDEX refresh_tokens_expiry_idx ON refresh_tokens (tenant_id, expires_at);
-- The changes of a client (issue #260): the removal of scopes from the active tokens
-- (RemoveRefreshTokenScopes) and the revocation of the tokens of the client
-- (RevokeRefreshTokensOfClient). The two read only the tokens that are not revoked.
CREATE INDEX refresh_tokens_client_idx ON refresh_tokens (tenant_id, client_id) WHERE revoked_at IS NULL;

CREATE TABLE signing_keys (
    tenant_id        text COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    kid              text COLLATE "C" NOT NULL,
    alg              text NOT NULL,
    state            text NOT NULL,
    private_key_enc  bytea NOT NULL,
    public_jwk       jsonb NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    activated_at     timestamptz,
    retired_at       timestamptz,
    PRIMARY KEY (tenant_id, kid)
);
CREATE INDEX signing_keys_state_idx ON signing_keys (tenant_id, state);

CREATE TABLE webhooks (
    tenant_id     text COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id            text COLLATE "C" NOT NULL,
    url           text NOT NULL,
    event_types   text[] NOT NULL,
    enabled       boolean NOT NULL DEFAULT true,
    description   text NOT NULL DEFAULT '',
    secret_enc    bytea NOT NULL,
    version       integer NOT NULL DEFAULT 1,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE outbox (
    tenant_id        text COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id               text COLLATE "C" NOT NULL,
    kind             text NOT NULL,
    webhook_id       text COLLATE "C",
    payload          jsonb NOT NULL,
    attempts         integer NOT NULL DEFAULT 0,
    next_attempt_at  timestamptz NOT NULL DEFAULT now(),
    delivered_at     timestamptz,
    failed_at        timestamptz,
    last_error       text,
    created_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);
CREATE INDEX outbox_pending_idx ON outbox (tenant_id, next_attempt_at) WHERE delivered_at IS NULL AND failed_at IS NULL;
-- The erasure: the emails of the identity and the emails to its addresses.
CREATE INDEX outbox_identity_idx ON outbox (tenant_id, (payload->>'identity_id'))
    WHERE kind = 'email';
CREATE INDEX outbox_recipient_idx ON outbox (tenant_id, (payload->>'to'))
    WHERE kind = 'email';
-- The cleanup (DeleteExpired): the delivered rows and the failed rows of each batch.
CREATE INDEX outbox_delivered_idx ON outbox (tenant_id, delivered_at)
    WHERE delivered_at IS NOT NULL;
CREATE INDEX outbox_failed_idx ON outbox (tenant_id, failed_at)
    WHERE failed_at IS NOT NULL;

CREATE TABLE audit_events (
    tenant_id     text COLLATE "C" NOT NULL,
    id            text COLLATE "C" NOT NULL,
    time          timestamptz NOT NULL DEFAULT now(),
    action        text NOT NULL,
    actor_type    text NOT NULL,
    actor_id      text COLLATE "C",
    target_type   text NOT NULL,
    target_id     text COLLATE "C",
    cause_codes   text[] NOT NULL DEFAULT '{}',
    details       jsonb NOT NULL DEFAULT '{}'::jsonb,
    ip_address    text,
    trace_id      text COLLATE "C",
    PRIMARY KEY (tenant_id, id)
);
CREATE INDEX audit_events_time_idx ON audit_events (tenant_id, time DESC, id DESC);
-- The audit events of an identity: the export (ListIdentityAuditEvents) and the
-- removal of the IP addresses by the erasure.
CREATE INDEX audit_events_actor_idx ON audit_events (tenant_id, actor_id);
CREATE INDEX audit_events_target_idx ON audit_events (tenant_id, target_id);
CREATE INDEX audit_events_identity_idx ON audit_events (tenant_id, (details->>'identity_id'))
    WHERE (details->>'identity_id') IS NOT NULL;

CREATE TABLE risk_signals (
    tenant_id   text COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    kind        text NOT NULL,
    key         text NOT NULL,
    value       text NOT NULL DEFAULT '',
    at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX risk_signals_idx ON risk_signals (tenant_id, kind, key, at);
-- The erasure: the signals with a key or a value of the identity. Many signals have
-- an empty value. They are not in the index of the values.
CREATE INDEX risk_signals_key_idx ON risk_signals (tenant_id, key);
CREATE INDEX risk_signals_value_idx ON risk_signals (tenant_id, value)
    WHERE value <> '';
-- The cleanup (DeleteExpired): the expired signals of each batch.
CREATE INDEX risk_signals_time_idx ON risk_signals (tenant_id, at);

-- Install-wide tables. They have no tenant.

-- all_tenants = true gives the key access to all tenants: the value ["*"] of
-- tenant_ids in the Admin API. Then tenant_ids is empty. For the roles tenant_admin,
-- support_agent and auditor, a key with all_tenants = false has only the tenants of
-- tenant_ids. An owner key has all tenants because of its role: its all_tenants
-- stays false and its tenant_ids stays empty. The constraint api_keys_tenant_scope
-- refuses a key of a role other than owner without tenants. tenant_ids never contains "*". The delete
-- of a tenant does not change api_keys: the key keeps the ID of the deleted tenant,
-- thus its list does not become empty. Tenant IDs are never used again.
CREATE TABLE api_keys (
    id            text COLLATE "C" PRIMARY KEY,
    name          text NOT NULL,
    role          text NOT NULL,
    tenant_ids    text[] COLLATE "C" NOT NULL DEFAULT '{}',
    key_hash      bytea NOT NULL UNIQUE,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_used_at  timestamptz,
    revoked_at    timestamptz,
    all_tenants   boolean NOT NULL DEFAULT false,
    CONSTRAINT api_keys_tenant_scope CHECK (role = 'owner' OR all_tenants OR cardinality(tenant_ids) > 0)
);

CREATE TABLE idempotency_keys (
    scope         text NOT NULL,
    key           text NOT NULL,
    request_hash  bytea NOT NULL,
    status        integer NOT NULL,
    headers       jsonb NOT NULL DEFAULT '{}'::jsonb,
    body          bytea NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (scope, key)
);
-- The cleanup (DeleteExpiredIdempotency): the expired rows of each batch.
CREATE INDEX idempotency_keys_created_idx ON idempotency_keys (created_at);
