package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

// installTenant is the tenant ID of the audit events of install-wide resources,
// for example API keys. These events have no tenant.
const installTenant = ""

// maxTenantIDParam is the maximum length of the query parameter tenant_id.
const maxTenantIDParam = 200

// ---- Audit events

type refOut struct {
	Type string  `json:"type"`
	ID   *string `json:"id"`
}

type auditOut struct {
	ID         string          `json:"id"`
	Time       time.Time       `json:"time"`
	Action     string          `json:"action"`
	Actor      refOut          `json:"actor"`
	Target     refOut          `json:"target"`
	CauseCodes []string        `json:"cause_codes"`
	Details    json.RawMessage `json:"details"`
	IPAddress  *string         `json:"ip_address"`
	TraceID    *string         `json:"trace_id"`
}

func auditView(e *store.AuditEvent) auditOut {
	details := e.Details
	if len(details) == 0 {
		details = json.RawMessage("{}")
	}
	return auditOut{
		ID: e.ID, Time: utc(e.Time), Action: e.Action, Actor: refOut{Type: e.ActorType, ID: e.ActorID},
		Target: refOut{Type: e.TargetType, ID: e.TargetID}, CauseCodes: nz(e.CauseCodes), Details: details,
		IPAddress: e.IPAddress, TraceID: e.TraceID,
	}
}

func timeParam(r *http.Request, name string, e *fieldErrs) *time.Time {
	v := r.URL.Query().Get(name)
	if v == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		e.add("/"+name, "invalid_date_time", "the query parameter "+name+" must be an RFC 3339 time")
		return nil
	}
	return &t
}

// listAuditEvents lists the audit events of the tenant of the path.
func (a *API) listAuditEvents(w http.ResponseWriter, r *http.Request) {
	a.writeAuditEvents(w, r, tenantFrom(r.Context()).ID)
}

// listInstallAuditEvents lists the audit events without a tenant, for example the
// events of API keys. The query parameter tenant_id selects the events of one tenant
// in their place. For a deleted tenant, only the event tenant.deleted stays. Only the
// owner role can use this endpoint.
func (a *API) listInstallAuditEvents(w http.ResponseWriter, r *http.Request) {
	tid := r.URL.Query().Get("tenant_id")
	if len(tid) > maxTenantIDParam {
		fail(w, r, httpx.Invalid(httpx.FieldError{Pointer: "/tenant_id", Code: "too_long",
			Detail: "the query parameter tenant_id is too long"}))
		return
	}
	a.writeAuditEvents(w, r, tid)
}

// writeAuditEvents writes a page of the audit events of one tenant ID, with the
// filters of the query. The tenant ID installTenant selects the events without a
// tenant.
func (a *API) writeAuditEvents(w http.ResponseWriter, r *http.Request, tenantID string) {
	p, err := page(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	q := r.URL.Query()
	var e fieldErrs
	f := store.AuditFilter{Actor: q.Get("actor"), Target: q.Get("target"), Action: q.Get("action")}
	f.Since = timeParam(r, "since", &e)
	f.Until = timeParam(r, "until", &e)
	if err := e.err(); err != nil {
		fail(w, r, err)
		return
	}
	es, next, err := a.d.Store.Q().ListAuditEvents(r.Context(), tenantID, f, p)
	if err != nil {
		fail(w, r, err)
		return
	}
	out := make([]auditOut, 0, len(es))
	for _, ev := range es {
		out = append(out, auditView(ev))
	}
	httpx.WriteJSON(w, http.StatusOK, listOf(out, next))
}

// ---- API keys

type apiKeyOut struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Role       string     `json:"role"`
	TenantIDs  []string   `json:"tenant_ids"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
	Key        string     `json:"key,omitempty"`
}

// allTenants is the value of tenant_ids that gives an API key access to all
// tenants: ["*"] (issue #237). The store keeps it as APIKey.AllTenants, never as a
// tenant ID.
const allTenants = "*"

// tenantIDsView gives the tenant_ids of an API key: ["*"] for a key with access to
// all tenants, else the list of the key. The list of an owner key is empty.
func tenantIDsView(k *store.APIKey) []string {
	if k.AllTenants {
		return []string{allTenants}
	}
	return nz(k.TenantIDs)
}

func apiKeyView(k *store.APIKey) apiKeyOut {
	return apiKeyOut{ID: k.ID, Name: k.Name, Role: k.Role, TenantIDs: tenantIDsView(k), CreatedAt: utc(k.CreatedAt),
		LastUsedAt: utcPtr(k.LastUsedAt), RevokedAt: utcPtr(k.RevokedAt)}
}

// principalAPIKey is the type of a principal that is an API key.
const principalAPIKey = "api_key"

// principalOut is the credential of the request. It has no secret and no hash of
// the key.
type principalOut struct {
	Type      string   `json:"type"`
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Role      string   `json:"role"`
	TenantIDs []string `json:"tenant_ids"`
}

// getPrincipal gives the API key of the request: its ID, name, role and tenants.
// All roles can use it. It is a read, thus it writes no audit event.
func (a *API) getPrincipal(w http.ResponseWriter, r *http.Request) {
	k := apiKeyFrom(r.Context())
	httpx.WriteJSON(w, http.StatusOK, principalOut{Type: principalAPIKey, ID: k.ID, Name: k.Name, Role: k.Role,
		TenantIDs: tenantIDsView(k)})
}

func (a *API) listAPIKeys(w http.ResponseWriter, r *http.Request) {
	p, err := page(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	ks, next, err := a.d.Store.Q().ListAPIKeys(r.Context(), p)
	if err != nil {
		fail(w, r, err)
		return
	}
	out := make([]apiKeyOut, 0, len(ks))
	for _, k := range ks {
		out = append(out, apiKeyView(k))
	}
	httpx.WriteJSON(w, http.StatusOK, listOf(out, next))
}

func (a *API) createAPIKey(w http.ResponseWriter, r *http.Request) {
	raw, err := readObject(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	var body struct {
		Name      string   `json:"name"`
		Role      string   `json:"role"`
		TenantIDs []string `json:"tenant_ids"`
	}
	if err := decodeInto(raw, &body); err != nil {
		fail(w, r, err)
		return
	}
	var e fieldErrs
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		e.add("/name", "required", "")
	} else if len(body.Name) > 200 {
		e.add("/name", "too_long", "")
	}
	switch {
	case body.Role == "":
		e.add("/role", "required", "")
	case !validRoles[body.Role]:
		e.add("/role", "invalid_enum", "the value must be owner, tenant_admin, support_agent or auditor")
	case body.Role == RoleOwner && len(body.TenantIDs) > 0:
		e.add("/tenant_ids", "not_permitted", "an owner key has access to all tenants: the list must be empty")
	case body.Role != RoleOwner && len(body.TenantIDs) == 0:
		// A key without tenants can do nothing (issue #237).
		e.add("/tenant_ids", "required", `give at least one tenant, or ["*"] for all tenants`)
	}
	// This check does not need a valid role. The check of an owner key above
	// refuses each list.
	if body.Role != RoleOwner && len(body.TenantIDs) > 1 && slices.Contains(body.TenantIDs, allTenants) {
		e.add("/tenant_ids", "not_permitted", `"*" gives all tenants: it must be the only item`)
	}
	if len(body.TenantIDs) > 1000 {
		e.add("/tenant_ids", "too_long", "")
	}
	if err := e.err(); err != nil {
		fail(w, r, err)
		return
	}
	ctx := r.Context()
	key := "oak_" + id.Secret(32)
	k := &store.APIKey{ID: id.New(id.APIKey), Name: body.Name, Role: body.Role, KeyHash: id.Hash(key)}
	if slices.Equal(body.TenantIDs, []string{allTenants}) {
		k.AllTenants, body.TenantIDs = true, nil
	}
	err = a.d.Store.Tx(ctx, func(q *store.Q) error {
		var e fieldErrs
		seen := map[string]bool{}
		for i, tid := range body.TenantIDs {
			if seen[tid] {
				continue
			}
			seen[tid] = true
			if _, err := q.GetTenant(ctx, tid); errors.Is(err, store.ErrNotFound) {
				e.add("/tenant_ids/"+itoa(i), "not_found", "the tenant does not exist")
			} else if err != nil {
				return err
			}
			k.TenantIDs = append(k.TenantIDs, tid)
		}
		if err := e.err(); err != nil {
			return err
		}
		if err := q.CreateAPIKey(ctx, k); err != nil {
			return err
		}
		return writeKeyEvent(ctx, q, k, "api_key.created", k.TenantIDs)
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	out := apiKeyView(k)
	out.Key = key
	httpx.WriteJSON(w, http.StatusCreated, out)
}

func (a *API) revokeAPIKey(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	kid := chi.URLParam(r, "key_id")
	if kid == apiKeyFrom(ctx).ID {
		fail(w, r, httpx.E(httpx.ErrConflict, "an API key cannot revoke itself"))
		return
	}
	err := a.d.Store.Tx(ctx, func(q *store.Q) error {
		k, err := q.GetAPIKey(ctx, kid)
		if err != nil {
			return err
		}
		if k.RevokedAt != nil {
			return nil
		}
		if err := q.RevokeAPIKey(ctx, kid, time.Now().UTC()); err != nil {
			return err
		}
		// A deleted tenant stays in the tenants of the key, but it gets no event after
		// its deletion.
		var tenants []string
		for _, tid := range k.TenantIDs {
			if _, err := q.GetTenant(ctx, tid); errors.Is(err, store.ErrNotFound) {
				continue
			} else if err != nil {
				return err
			}
			tenants = append(tenants, tid)
		}
		return writeKeyEvent(ctx, q, k, "api_key.revoked", tenants)
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// writeKeyEvent writes the audit events of an action on the API key k. The event
// without a tenant goes to the record of the install. Each tenant in tenants gets a
// copy of the event, thus the staff of the tenant can find the keys that can use
// the tenant. tenants must contain only tenants of the key that exist. A copy does
// not show the other tenants of the key. A copy has no IP address and no trace ID:
// these values of an operator of the install are not data of the tenant. The record
// of the install keeps them.
func writeKeyEvent(ctx context.Context, q *store.Q, k *store.APIKey, action string, tenants []string) error {
	e := audit.Entry{Action: action, TargetType: "api_key", TargetID: k.ID,
		Details: map[string]any{"role": k.Role, "tenant_ids": tenantIDsView(k)}}
	if err := audit.Write(ctx, q, installTenant, e); err != nil {
		return err
	}
	e.Details = map[string]any{"role": k.Role}
	e.OmitIPAndTrace = true
	seen := map[string]bool{installTenant: true}
	for _, tid := range tenants {
		if seen[tid] {
			continue
		}
		seen[tid] = true
		if err := audit.Write(ctx, q, tid, e); err != nil {
			return err
		}
	}
	return nil
}
