-- OathID release 0.1 schema.
-- Each tenant table has tenant_id as the first column of its primary key and of each index.

CREATE TABLE tenants (
    id          text PRIMARY KEY,
    slug        text NOT NULL UNIQUE,
    name        text NOT NULL,
    domain      text UNIQUE,
    -- The canonical host of the domain, without the port (lower case, IDNA ASCII
    -- form, no dot at the end). The application writes it. Browsers do not
    -- separate cookies by port, thus each canonical host is the domain of one
    -- tenant only.
    domain_host text COLLATE "C" UNIQUE,
    issuer      text NOT NULL UNIQUE,
    -- The canonical host of the issuer. The application writes it.
    issuer_host text COLLATE "C" NOT NULL,
    ui_url      text NOT NULL,
    settings    jsonb NOT NULL DEFAULT '{}'::jsonb,
    version     integer NOT NULL DEFAULT 1,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    -- A tenant has a canonical host of its domain only if it has a domain.
    CONSTRAINT tenants_domain_host_check CHECK ((domain IS NULL) = (domain_host IS NULL) AND domain_host <> ''),
    CONSTRAINT tenants_issuer_host_check CHECK (issuer_host <> '')
);
CREATE INDEX tenants_issuer_host_idx ON tenants (issuer_host);

CREATE TABLE identity_schemas (
    tenant_id   text NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id          text NOT NULL,
    name        text NOT NULL,
    schema      jsonb NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE themes (
    tenant_id   text NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id          text NOT NULL,
    name        text NOT NULL,
    client_id   text,
    document    jsonb NOT NULL DEFAULT '{}'::jsonb,
    version     integer NOT NULL DEFAULT 1,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);
CREATE INDEX themes_client_idx ON themes (tenant_id, client_id);

CREATE TABLE clients (
    tenant_id                   text NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id                          text NOT NULL,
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
    theme_id                    text,
    version                     integer NOT NULL DEFAULT 1,
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE flow_definitions (
    tenant_id   text NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    type        text NOT NULL,
    definition  jsonb NOT NULL,
    version     integer NOT NULL DEFAULT 1,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, type)
);

CREATE TABLE risk_policies (
    tenant_id   text NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    policy      jsonb NOT NULL,
    version     integer NOT NULL DEFAULT 1,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id)
);

CREATE TABLE identities (
    tenant_id     text NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id            text NOT NULL,
    schema_id     text NOT NULL,
    state         text NOT NULL DEFAULT 'active',
    traits        jsonb NOT NULL DEFAULT '{}'::jsonb,
    locked_until  timestamptz,
    lock_cause    text,
    version       integer NOT NULL DEFAULT 1,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE identifiers (
    tenant_id     text NOT NULL,
    type          text NOT NULL,
    value         text NOT NULL,
    identity_id   text NOT NULL,
    verified      boolean NOT NULL DEFAULT false,
    verified_at   timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, type, value),
    FOREIGN KEY (tenant_id, identity_id) REFERENCES identities (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX identifiers_identity_idx ON identifiers (tenant_id, identity_id);

CREATE TABLE credentials (
    tenant_id      text NOT NULL,
    id             text NOT NULL,
    identity_id    text NOT NULL,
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
    tenant_id          text NOT NULL,
    id                 text NOT NULL,
    identity_id        text NOT NULL,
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
    tenant_id          text NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id                 text NOT NULL,
    type               text NOT NULL,
    mode               text NOT NULL,
    state              text NOT NULL,
    client_id          text NOT NULL,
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
CREATE INDEX flows_expiry_idx ON flows (tenant_id, expires_at);

CREATE TABLE auth_requests (
    tenant_id              text NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id                     text NOT NULL,
    client_id              text NOT NULL,
    redirect_uri           text NOT NULL DEFAULT '',
    scopes                 text[] NOT NULL DEFAULT '{}',
    state                  text NOT NULL DEFAULT '',
    nonce                  text NOT NULL DEFAULT '',
    response_type          text NOT NULL DEFAULT 'code',
    response_mode          text NOT NULL DEFAULT '',
    code_challenge         text NOT NULL DEFAULT '',
    code_challenge_method  text NOT NULL DEFAULT '',
    subject                text,
    session_id             text,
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

CREATE TABLE refresh_tokens (
    tenant_id     text NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id            text NOT NULL,
    token_hash    bytea NOT NULL,
    session_id    text,
    identity_id   text NOT NULL,
    client_id     text NOT NULL,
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

CREATE TABLE signing_keys (
    tenant_id        text NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    kid              text NOT NULL,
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
    tenant_id     text NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id            text NOT NULL,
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
    tenant_id        text NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id               text NOT NULL,
    kind             text NOT NULL,
    webhook_id       text,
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

CREATE TABLE audit_events (
    tenant_id     text NOT NULL,
    id            text NOT NULL,
    time          timestamptz NOT NULL DEFAULT now(),
    action        text NOT NULL,
    actor_type    text NOT NULL,
    actor_id      text,
    target_type   text NOT NULL,
    target_id     text,
    cause_codes   text[] NOT NULL DEFAULT '{}',
    details       jsonb NOT NULL DEFAULT '{}'::jsonb,
    ip_address    text,
    trace_id      text,
    PRIMARY KEY (tenant_id, id)
);
CREATE INDEX audit_events_time_idx ON audit_events (tenant_id, time DESC, id DESC);

CREATE TABLE risk_signals (
    tenant_id   text NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    kind        text NOT NULL,
    key         text NOT NULL,
    value       text NOT NULL DEFAULT '',
    at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX risk_signals_idx ON risk_signals (tenant_id, kind, key, at);

-- Install-wide tables. They have no tenant.
CREATE TABLE api_keys (
    id            text PRIMARY KEY,
    name          text NOT NULL,
    role          text NOT NULL,
    tenant_ids    text[] NOT NULL DEFAULT '{}',
    key_hash      bytea NOT NULL UNIQUE,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_used_at  timestamptz,
    revoked_at    timestamptz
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

-- The canary of the master key: 32 random bytes, sealed with the master key. The
-- first start on a new database stores it. At each start, OathID opens it. A canary
-- that does not open tells that the master key of the process is not the master key
-- of the database. The canary is not the key of a tenant. The table has one row at
-- most.
CREATE TABLE master_key_canary (
    id          boolean PRIMARY KEY DEFAULT true CHECK (id),
    sealed      bytea NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);
