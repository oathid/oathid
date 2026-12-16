package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

const tenantCols = `id, slug, name, domain, issuer, ui_url, settings, version, created_at, updated_at`

func scanTenant(row pgx.Row) (*Tenant, error) {
	var t Tenant
	var settings []byte
	if err := row.Scan(&t.ID, &t.Slug, &t.Name, &t.Domain, &t.Issuer, &t.UIURL, &settings, &t.Version, &t.CreatedAt, &t.UpdatedAt); err != nil {
		return nil, mapErr(err)
	}
	if len(settings) > 0 {
		if err := json.Unmarshal(settings, &t.Settings); err != nil {
			return nil, err
		}
	}
	return &t, nil
}

// CreateTenant inserts a tenant.
func (q *Q) CreateTenant(ctx context.Context, t *Tenant) error {
	settings, err := json.Marshal(t.Settings)
	if err != nil {
		return err
	}
	return q.writeTenant(ctx, t, nil, func(q *Q, h hostsOfTenant) error {
		row := q.db.QueryRow(ctx, `INSERT INTO tenants (id, slug, name, domain, domain_host, issuer, issuer_host, ui_url, settings)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING `+tenantCols,
			t.ID, t.Slug, t.Name, h.domain, h.domainHost, t.Issuer, h.issuerHost, t.UIURL, settings)
		got, err := scanTenant(row)
		if err != nil {
			return err
		}
		*t = *got
		return nil
	})
}

// GetTenant reads a tenant by ID.
func (q *Q) GetTenant(ctx context.Context, id string) (*Tenant, error) {
	return scanTenant(q.db.QueryRow(ctx, `SELECT `+tenantCols+` FROM tenants WHERE id = $1`, id))
}

// GetTenantModules reads settings.modules of a tenant: the module of each slot of
// the interface catalog. A slot without a value uses its built-in module.
func (q *Q) GetTenantModules(ctx context.Context, id string) (map[string]string, error) {
	var raw []byte
	if err := q.db.QueryRow(ctx, `SELECT settings->'modules' FROM tenants WHERE id = $1`, id).Scan(&raw); err != nil {
		return nil, mapErr(err)
	}
	var mods map[string]string
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &mods); err != nil {
			return nil, err
		}
	}
	return mods, nil
}

// ListSelectedModules returns each module ID that a tenant selects for the slot, one
// time each. The value "" stands for the tenants that select no module: they use the
// built-in module of the slot. It reads each tenant. The key manager calls it at the
// start, and after that at most one time in 5 minutes. After a failed start of a
// driver that no tenant selects, or after a read that gave an error, it calls it at
// most one time in a minute.
func (q *Q) ListSelectedModules(ctx context.Context, slot string) ([]string, error) {
	rows, err := q.db.Query(ctx, `SELECT DISTINCT coalesce(settings->'modules'->>$1, '') FROM tenants ORDER BY 1`, slot)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// GetMasterKeyCanary returns the sealed canary of the master key. It returns
// ErrNotFound if the database has no canary.
func (q *Q) GetMasterKeyCanary(ctx context.Context) ([]byte, error) {
	var sealed []byte
	err := q.db.QueryRow(ctx, `SELECT sealed FROM master_key_canary WHERE id`).Scan(&sealed)
	return sealed, mapErr(err)
}

// InsertMasterKeyCanary stores the sealed canary of the master key only on a new
// database: no canary, no tenant and no idempotent response. The data of each
// tenant and the idempotent responses have values that the master key seals. The
// canary of a concurrent start stays.
func (q *Q) InsertMasterKeyCanary(ctx context.Context, sealed []byte) error {
	_, err := q.db.Exec(ctx, `INSERT INTO master_key_canary (sealed)
		SELECT $1 WHERE NOT EXISTS (SELECT 1 FROM tenants) AND NOT EXISTS (SELECT 1 FROM idempotency_keys)
		ON CONFLICT (id) DO NOTHING`, sealed)
	return err
}

// ModuleSettings are the members modules and module_config of the settings of a
// tenant.
type ModuleSettings struct {
	// Modules is the module of each slot. A slot without a value uses its built-in
	// module.
	Modules map[string]string
	// Config is the configuration of the module of each slot.
	Config map[string]json.RawMessage
}

// GetTenantModuleSettings reads settings.modules and settings.module_config of a
// tenant.
func (q *Q) GetTenantModuleSettings(ctx context.Context, id string) (ModuleSettings, error) {
	var mods, cfg []byte
	if err := q.db.QueryRow(ctx, `SELECT settings->'modules', settings->'module_config' FROM tenants WHERE id = $1`, id).Scan(&mods, &cfg); err != nil {
		return ModuleSettings{}, mapErr(err)
	}
	var out ModuleSettings
	if len(mods) > 0 {
		if err := json.Unmarshal(mods, &out.Modules); err != nil {
			return ModuleSettings{}, err
		}
	}
	if len(cfg) > 0 {
		if err := json.Unmarshal(cfg, &out.Config); err != nil {
			return ModuleSettings{}, err
		}
	}
	return out, nil
}

// GetTenantBySlug reads a tenant by slug.
func (q *Q) GetTenantBySlug(ctx context.Context, slug string) (*Tenant, error) {
	return scanTenant(q.db.QueryRow(ctx, `SELECT `+tenantCols+` FROM tenants WHERE slug = $1`, slug))
}

// HostOwner returns the tenant with a domain that has the canonical host host
// (hostname.Canonical) as the host of its domain or of its issuer. The ports are
// not part of the comparison. The host rules give each host to at most one such
// tenant (checkTenantHosts). It returns ErrNotFound if no tenant with a domain has
// the host.
func (q *Q) HostOwner(ctx context.Context, host string) (*Tenant, error) {
	rows, err := q.db.Query(ctx, `SELECT `+tenantCols+` FROM tenants
		WHERE domain_host IS NOT NULL AND (domain_host = $1 OR issuer_host = $1) ORDER BY id LIMIT 2`, host)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Tenant
	for rows.Next() {
		t, err := scanTenant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	switch len(out) {
	case 0:
		return nil, ErrNotFound
	case 1:
		return out[0], nil
	}
	return nil, fmt.Errorf("store: the tenants %s and %s with a domain have the host %s", out[0].ID, out[1].ID, host)
}

// ListTenants lists tenants in the sequence of their IDs.
func (q *Q) ListTenants(ctx context.Context, p Page) ([]*Tenant, string, error) {
	p = p.Norm()
	rows, err := q.db.Query(ctx, `SELECT `+tenantCols+` FROM tenants WHERE id > $1 ORDER BY id LIMIT $2`, p.Cursor, p.Limit+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var out []*Tenant
	for rows.Next() {
		t, err := scanTenant(rows)
		if err != nil {
			return nil, "", err
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > p.Limit {
		out = out[:p.Limit]
		next = out[len(out)-1].ID
	}
	return out, next, nil
}

// UpdateTenant writes the changed fields of a tenant if its version is the expected
// version. It increments the version.
func (q *Q) UpdateTenant(ctx context.Context, t *Tenant, expectedVersion int) error {
	settings, err := json.Marshal(t.Settings)
	if err != nil {
		return err
	}
	return q.writeTenant(ctx, t, &expectedVersion, func(q *Q, h hostsOfTenant) error {
		row := q.db.QueryRow(ctx, `UPDATE tenants SET name = $2, domain = $3, domain_host = $8, issuer = $4,
			issuer_host = $9, ui_url = $5, settings = $6, version = version + 1, updated_at = now()
			WHERE id = $1 AND version = $7 RETURNING `+tenantCols,
			t.ID, t.Name, h.domain, t.Issuer, t.UIURL, settings, expectedVersion, h.domainHost, h.issuerHost)
		got, err := scanTenant(row)
		if err == ErrNotFound {
			if _, err2 := q.GetTenant(ctx, t.ID); err2 == nil {
				return ErrVersion
			}
		}
		if err != nil {
			return err
		}
		*t = *got
		return nil
	})
}

// DeleteTenant removes a tenant and all its data.
func (q *Q) DeleteTenant(ctx context.Context, id string) error {
	for _, table := range []string{"audit_events", "sessions", "credentials", "identifiers", "identities"} {
		if _, err := q.db.Exec(ctx, `DELETE FROM `+table+` WHERE tenant_id = $1`, id); err != nil {
			return err
		}
	}
	return one(q.db.Exec(ctx, `DELETE FROM tenants WHERE id = $1`, id))
}

// ---- Clients

const clientCols = `tenant_id, id, name, first_party, redirect_uris, post_logout_redirect_uris, allowed_origins,
	grant_types, scopes, token_endpoint_auth_method, secret_hash, jwks, id_token_alg, theme_id, version, created_at, updated_at,
	consent_policy_version, ios_app_ids, android_apps`

func scanClient(row pgx.Row) (*Client, error) {
	var c Client
	var jwks, android []byte
	if err := row.Scan(&c.TenantID, &c.ID, &c.Name, &c.FirstParty, &c.RedirectURIs, &c.PostLogoutRedirectURIs,
		&c.AllowedOrigins, &c.GrantTypes, &c.Scopes, &c.TokenEndpointAuthMethod, &c.SecretHash, &jwks,
		&c.IDTokenAlg, &c.ThemeID, &c.Version, &c.CreatedAt, &c.UpdatedAt, &c.ConsentPolicyVersion,
		&c.IOSAppIDs, &android); err != nil {
		return nil, mapErr(err)
	}
	if err := json.Unmarshal(android, &c.AndroidApps); err != nil {
		return nil, fmt.Errorf("store: android_apps of client %s: %w", c.ID, err)
	}
	c.IOSAppIDs, c.AndroidApps = nz(c.IOSAppIDs), androidApps(c.AndroidApps)
	if len(jwks) > 0 && string(jwks) != "null" {
		c.JWKS = jwks
	}
	return &c, nil
}

func nullJSON(v json.RawMessage) any {
	if len(v) == 0 || string(v) == "null" {
		return nil
	}
	return []byte(v)
}

// policyVersionOr returns v, or the default consent policy version if v is empty.
func policyVersionOr(v string) string {
	if v == "" {
		return DefaultConsentPolicyVersion
	}
	return v
}

// androidApps returns the apps, or an empty list for nil.
func androidApps(v []AndroidApp) []AndroidApp {
	if v == nil {
		return []AndroidApp{}
	}
	return v
}

// androidJSON returns the JSON array of the Android apps.
func androidJSON(v []AndroidApp) ([]byte, error) { return json.Marshal(androidApps(v)) }

func nz(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// CreateClient inserts a client.
func (q *Q) CreateClient(ctx context.Context, c *Client) error {
	if c.IDTokenAlg == "" {
		c.IDTokenAlg = "RS256"
	}
	android, err := androidJSON(c.AndroidApps)
	if err != nil {
		return err
	}
	row := q.db.QueryRow(ctx, `INSERT INTO clients (tenant_id, id, name, first_party, redirect_uris, post_logout_redirect_uris,
		allowed_origins, grant_types, scopes, token_endpoint_auth_method, secret_hash, jwks, id_token_alg, theme_id,
		consent_policy_version, ios_app_ids, android_apps) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
		RETURNING `+clientCols,
		c.TenantID, c.ID, c.Name, c.FirstParty, nz(c.RedirectURIs), nz(c.PostLogoutRedirectURIs), nz(c.AllowedOrigins),
		nz(c.GrantTypes), nz(c.Scopes), c.TokenEndpointAuthMethod, c.SecretHash, nullJSON(c.JWKS), c.IDTokenAlg, c.ThemeID,
		policyVersionOr(c.ConsentPolicyVersion), nz(c.IOSAppIDs), android)
	got, err := scanClient(row)
	if err != nil {
		return err
	}
	*c = *got
	return nil
}

// GetClient reads a client of a tenant.
func (q *Q) GetClient(ctx context.Context, tenantID, id string) (*Client, error) {
	return scanClient(q.db.QueryRow(ctx, `SELECT `+clientCols+` FROM clients WHERE tenant_id = $1 AND id = $2`, tenantID, id))
}

// clientTokensLockKey is the key of the advisory lock of the tokens of a client. It
// is a 64-bit hash of a namespace, the tenant ID and the client ID. A tenant ID does not
// contain ":", thus the text of a key is unique. A collision of two hashes is
// possible but rare. Its only cost: the issues of tokens of the two clients wait
// for a change of the other client.
const clientTokensLockKey = `hashtextextended('oathid.client_tokens:' || $1 || ':' || $2, 0)`

// LockClientTokensShared takes the shared advisory lock of the tokens of a client
// until the end of the transaction. An issue of tokens takes it. A change of the
// client waits for it (LockClientTokens). The lock queue of PostgreSQL is fair: a new
// shared request waits behind a waiting change.
//
// The lock order: the session row, then this lock, then the refresh token rows. A
// flow can hold the session row when it takes this lock, for example the step_up
// flow before the issue of a native code. Thus a transaction that holds this lock
// must not lock a session row after it.
func (q *Q) LockClientTokensShared(ctx context.Context, tenantID, clientID string) error {
	_, err := q.db.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(`+clientTokensLockKey+`)`, tenantID, clientID)
	return err
}

// LockClientTokens takes the exclusive advisory lock of the tokens of a client until
// the end of the transaction. Each change of a client, and each revocation of the
// tokens of a client, takes it before its writes. Thus it waits for the issues of
// tokens that started before it, and an issue after it sees the change. The lock
// order of LockClientTokensShared applies.
func (q *Q) LockClientTokens(ctx context.Context, tenantID, clientID string) error {
	_, err := q.db.Exec(ctx, `SELECT pg_advisory_xact_lock(`+clientTokensLockKey+`)`, tenantID, clientID)
	return err
}

// ListClients lists the clients of a tenant.
func (q *Q) ListClients(ctx context.Context, tenantID string, p Page) ([]*Client, string, error) {
	p = p.Norm()
	rows, err := q.db.Query(ctx, `SELECT `+clientCols+` FROM clients WHERE tenant_id = $1 AND id > $2 ORDER BY id LIMIT $3`,
		tenantID, p.Cursor, p.Limit+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var out []*Client
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, "", err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > p.Limit {
		out = out[:p.Limit]
		next = out[len(out)-1].ID
	}
	return out, next, nil
}

// UpdateClient writes a client if its version is the expected version. An
// expectedVersion of 0 skips the version check.
func (q *Q) UpdateClient(ctx context.Context, c *Client, expectedVersion int) error {
	android, err := androidJSON(c.AndroidApps)
	if err != nil {
		return err
	}
	row := q.db.QueryRow(ctx, `UPDATE clients SET name=$3, first_party=$4, redirect_uris=$5, post_logout_redirect_uris=$6,
		allowed_origins=$7, grant_types=$8, scopes=$9, token_endpoint_auth_method=$10, secret_hash=$11, jwks=$12,
		id_token_alg=$13, theme_id=$14, consent_policy_version=$16, ios_app_ids=$17, android_apps=$18,
		version = version + 1, updated_at = now()
		WHERE tenant_id = $1 AND id = $2 AND ($15 = 0 OR version = $15) RETURNING `+clientCols,
		c.TenantID, c.ID, c.Name, c.FirstParty, nz(c.RedirectURIs), nz(c.PostLogoutRedirectURIs), nz(c.AllowedOrigins),
		nz(c.GrantTypes), nz(c.Scopes), c.TokenEndpointAuthMethod, c.SecretHash, nullJSON(c.JWKS), c.IDTokenAlg, c.ThemeID,
		expectedVersion, policyVersionOr(c.ConsentPolicyVersion), nz(c.IOSAppIDs), android)
	got, err := scanClient(row)
	if err == ErrNotFound {
		if _, err2 := q.GetClient(ctx, c.TenantID, c.ID); err2 == nil {
			return ErrVersion
		}
	}
	if err != nil {
		return err
	}
	*c = *got
	return nil
}

// ListNativeApps returns the first-party clients of a tenant that have a native
// app, in the order of their IDs.
func (q *Q) ListNativeApps(ctx context.Context, tenantID string) ([]*Client, error) {
	rows, err := q.db.Query(ctx, `SELECT `+clientCols+` FROM clients WHERE tenant_id = $1 AND first_party
		AND (cardinality(ios_app_ids) > 0 OR jsonb_array_length(android_apps) > 0) ORDER BY id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Client
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteClient removes a client.
func (q *Q) DeleteClient(ctx context.Context, tenantID, id string) error {
	return one(q.db.Exec(ctx, `DELETE FROM clients WHERE tenant_id = $1 AND id = $2`, tenantID, id))
}

// ---- Identity schemas

func scanSchema(row pgx.Row) (*IdentitySchema, error) {
	var s IdentitySchema
	if err := row.Scan(&s.TenantID, &s.ID, &s.Name, &s.Schema, &s.CreatedAt); err != nil {
		return nil, mapErr(err)
	}
	return &s, nil
}

// CreateSchema inserts an identity schema.
func (q *Q) CreateSchema(ctx context.Context, s *IdentitySchema) error {
	got, err := scanSchema(q.db.QueryRow(ctx, `INSERT INTO identity_schemas (tenant_id, id, name, schema) VALUES ($1,$2,$3,$4)
		RETURNING tenant_id, id, name, schema, created_at`, s.TenantID, s.ID, s.Name, []byte(s.Schema)))
	if err != nil {
		return err
	}
	*s = *got
	return nil
}

// GetSchema reads an identity schema.
func (q *Q) GetSchema(ctx context.Context, tenantID, id string) (*IdentitySchema, error) {
	return scanSchema(q.db.QueryRow(ctx, `SELECT tenant_id, id, name, schema, created_at FROM identity_schemas
		WHERE tenant_id = $1 AND id = $2`, tenantID, id))
}

// ListSchemas lists the identity schemas of a tenant.
func (q *Q) ListSchemas(ctx context.Context, tenantID string, p Page) ([]*IdentitySchema, string, error) {
	p = p.Norm()
	rows, err := q.db.Query(ctx, `SELECT tenant_id, id, name, schema, created_at FROM identity_schemas
		WHERE tenant_id = $1 AND id > $2 ORDER BY id LIMIT $3`, tenantID, p.Cursor, p.Limit+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var out []*IdentitySchema
	for rows.Next() {
		s, err := scanSchema(rows)
		if err != nil {
			return nil, "", err
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > p.Limit {
		out = out[:p.Limit]
		next = out[len(out)-1].ID
	}
	return out, next, nil
}

// ---- Flow definitions

// GetFlowDefinition reads a flow definition. If the tenant has none, it returns the
// default definition with version 0.
func (q *Q) GetFlowDefinition(ctx context.Context, tenantID, flowType string) (*FlowDefinition, error) {
	var d FlowDefinition
	var doc []byte
	err := q.db.QueryRow(ctx, `SELECT tenant_id, type, definition, version, updated_at FROM flow_definitions
		WHERE tenant_id = $1 AND type = $2`, tenantID, flowType).Scan(&d.TenantID, &d.Type, &doc, &d.Version, &d.UpdatedAt)
	if err != nil {
		if mapErr(err) == ErrNotFound {
			return &FlowDefinition{TenantID: tenantID, Type: flowType, Definition: DefaultFlowDefinition(flowType)}, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(doc, &d.Definition); err != nil {
		return nil, err
	}
	return &d, nil
}

// FlowMethodUsed tells if a stored flow definition of the tenant has the method. A
// flow type without a stored definition has the default methods.
func (q *Q) FlowMethodUsed(ctx context.Context, tenantID, method string) (bool, error) {
	var used bool
	err := q.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM flow_definitions
		WHERE tenant_id = $1 AND definition->'methods' @> jsonb_build_array($2::text))`, tenantID, method).Scan(&used)
	return used, err
}

// PutFlowDefinition writes a flow definition if its version is the expected version.
func (q *Q) PutFlowDefinition(ctx context.Context, d *FlowDefinition, expectedVersion int) error {
	doc, err := json.Marshal(d.Definition)
	if err != nil {
		return err
	}
	var tag string
	if expectedVersion == 0 {
		tag = `INSERT INTO flow_definitions (tenant_id, type, definition) VALUES ($1, $2, $3)
			ON CONFLICT (tenant_id, type) DO NOTHING RETURNING version, updated_at`
		err = q.db.QueryRow(ctx, tag, d.TenantID, d.Type, doc).Scan(&d.Version, &d.UpdatedAt)
	} else {
		tag = `UPDATE flow_definitions SET definition = $3, version = version + 1, updated_at = now()
			WHERE tenant_id = $1 AND type = $2 AND version = $4 RETURNING version, updated_at`
		err = q.db.QueryRow(ctx, tag, d.TenantID, d.Type, doc, expectedVersion).Scan(&d.Version, &d.UpdatedAt)
	}
	if mapErr(err) == ErrNotFound {
		return ErrVersion
	}
	return err
}

// ---- Themes

const themeCols = `tenant_id, id, name, client_id, document, version, created_at, updated_at`

func scanTheme(row pgx.Row) (*Theme, error) {
	var t Theme
	if err := row.Scan(&t.TenantID, &t.ID, &t.Name, &t.ClientID, &t.Document, &t.Version, &t.CreatedAt, &t.UpdatedAt); err != nil {
		return nil, mapErr(err)
	}
	return &t, nil
}

// CreateTheme inserts a theme.
func (q *Q) CreateTheme(ctx context.Context, t *Theme) error {
	got, err := scanTheme(q.db.QueryRow(ctx, `INSERT INTO themes (tenant_id, id, name, client_id, document)
		VALUES ($1,$2,$3,$4,$5) RETURNING `+themeCols, t.TenantID, t.ID, t.Name, t.ClientID, []byte(t.Document)))
	if err != nil {
		return err
	}
	*t = *got
	return nil
}

// GetTheme reads a theme.
func (q *Q) GetTheme(ctx context.Context, tenantID, id string) (*Theme, error) {
	return scanTheme(q.db.QueryRow(ctx, `SELECT `+themeCols+` FROM themes WHERE tenant_id = $1 AND id = $2`, tenantID, id))
}

// ThemeForClient returns the theme of the client, else the default theme of the
// tenant (client_id is null). It returns ErrNotFound if there is neither.
func (q *Q) ThemeForClient(ctx context.Context, tenantID, clientID string) (*Theme, error) {
	return scanTheme(q.db.QueryRow(ctx, `SELECT `+themeCols+` FROM themes WHERE tenant_id = $1
		AND (client_id = $2 OR client_id IS NULL) ORDER BY client_id NULLS LAST, created_at LIMIT 1`, tenantID, clientID))
}

// ListThemes lists the themes of a tenant.
func (q *Q) ListThemes(ctx context.Context, tenantID string, p Page) ([]*Theme, string, error) {
	p = p.Norm()
	rows, err := q.db.Query(ctx, `SELECT `+themeCols+` FROM themes WHERE tenant_id = $1 AND id > $2 ORDER BY id LIMIT $3`,
		tenantID, p.Cursor, p.Limit+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var out []*Theme
	for rows.Next() {
		t, err := scanTheme(rows)
		if err != nil {
			return nil, "", err
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > p.Limit {
		out = out[:p.Limit]
		next = out[len(out)-1].ID
	}
	return out, next, nil
}

// UpdateTheme writes a theme if its version is the expected version.
func (q *Q) UpdateTheme(ctx context.Context, t *Theme, expectedVersion int) error {
	got, err := scanTheme(q.db.QueryRow(ctx, `UPDATE themes SET name = $3, client_id = $4, document = $5,
		version = version + 1, updated_at = now() WHERE tenant_id = $1 AND id = $2 AND version = $6 RETURNING `+themeCols,
		t.TenantID, t.ID, t.Name, t.ClientID, []byte(t.Document), expectedVersion))
	if err == ErrNotFound {
		if _, err2 := q.GetTheme(ctx, t.TenantID, t.ID); err2 == nil {
			return ErrVersion
		}
	}
	if err != nil {
		return err
	}
	*t = *got
	return nil
}

// DeleteTheme removes a theme.
func (q *Q) DeleteTheme(ctx context.Context, tenantID, id string) error {
	return one(q.db.Exec(ctx, `DELETE FROM themes WHERE tenant_id = $1 AND id = $2`, tenantID, id))
}

// ---- Risk policies

// GetRiskPolicy reads the risk policy of a tenant. If the tenant has none, it returns
// the default policy with version 0.
func (q *Q) GetRiskPolicy(ctx context.Context, tenantID string) (*RiskPolicy, error) {
	var p RiskPolicy
	var doc []byte
	err := q.db.QueryRow(ctx, `SELECT tenant_id, policy, version, updated_at FROM risk_policies WHERE tenant_id = $1`,
		tenantID).Scan(&p.TenantID, &doc, &p.Version, &p.UpdatedAt)
	if err != nil {
		if mapErr(err) == ErrNotFound {
			return &RiskPolicy{TenantID: tenantID, Policy: DefaultRiskPolicy(), UpdatedAt: time.Time{}}, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(doc, &p.Policy); err != nil {
		return nil, err
	}
	return &p, nil
}

// PutRiskPolicy writes the risk policy if its version is the expected version.
func (q *Q) PutRiskPolicy(ctx context.Context, p *RiskPolicy, expectedVersion int) error {
	doc, err := json.Marshal(p.Policy)
	if err != nil {
		return err
	}
	if expectedVersion == 0 {
		err = q.db.QueryRow(ctx, `INSERT INTO risk_policies (tenant_id, policy) VALUES ($1, $2)
			ON CONFLICT (tenant_id) DO NOTHING RETURNING version, updated_at`, p.TenantID, doc).Scan(&p.Version, &p.UpdatedAt)
	} else {
		err = q.db.QueryRow(ctx, `UPDATE risk_policies SET policy = $2, version = version + 1, updated_at = now()
			WHERE tenant_id = $1 AND version = $3 RETURNING version, updated_at`, p.TenantID, doc, expectedVersion).
			Scan(&p.Version, &p.UpdatedAt)
	}
	if mapErr(err) == ErrNotFound {
		return ErrVersion
	}
	return err
}
