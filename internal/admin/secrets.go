package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/connectors"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/modaccess"
	"github.com/oathid/oathid/internal/modconfig"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/module"
)

// ---- Tenant secrets (record 0032, items 39 and 61)

// maxSecretValue is the maximum length of the value of a tenant secret, in bytes.
const maxSecretValue = 8 << 10

type secretOut struct {
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func secretView(s *store.TenantSecret) secretOut {
	return secretOut{Name: s.Name, CreatedAt: utc(s.CreatedAt), UpdatedAt: utc(s.UpdatedAt)}
}

func (a *API) listSecrets(w http.ResponseWriter, r *http.Request) {
	p, err := page(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	ss, next, err := a.d.Store.Q().ListTenantSecrets(r.Context(), tenantFrom(r.Context()).ID, p)
	if err != nil {
		fail(w, r, err)
		return
	}
	out := make([]secretOut, 0, len(ss))
	for _, s := range ss {
		out = append(out, secretView(s))
	}
	httpx.WriteJSON(w, http.StatusOK, listOf(out, next))
}

// putSecret makes the secret with the name, or replaces its value. No response and
// no audit event has the value.
func (a *API) putSecret(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	if !modconfig.ValidSecretName(name) {
		fail(w, r, httpx.Invalid(httpx.FieldError{Pointer: "/name", Code: "invalid",
			Detail: "the name must match ^[a-z][a-z0-9_.-]{0,62}$"}))
		return
	}
	raw, err := readObject(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	var d struct {
		Value *string `json:"value"`
	}
	if err := decodeInto(raw, &d); err != nil {
		fail(w, r, err)
		return
	}
	var e fieldErrs
	switch {
	case d.Value == nil:
		e.add("/value", "required", "give the value of the secret")
	case len(*d.Value) > maxSecretValue:
		e.add("/value", "too_long", "the maximum is 8 KiB (8192 bytes)")
	}
	if err := e.err(); err != nil {
		fail(w, r, err)
		return
	}
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	enc := modaccess.SealSecret(a.d.Keys.MasterKey(), tid, name, *d.Value)
	var s *store.TenantSecret
	err = a.d.Store.Tx(ctx, func(q *store.Q) error {
		var created bool
		var err error
		if s, created, err = q.PutTenantSecret(ctx, tid, name, enc); err != nil {
			return err
		}
		action := "secret.updated"
		if created {
			action = "secret.created"
		}
		return audit.Write(ctx, q, tid, audit.Entry{Action: action, TargetType: "secret", TargetID: name})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, secretView(s))
}

// deleteSecret removes a secret. A secret that a module configuration of the tenant
// names gets conflict.
func (a *API) deleteSecret(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	if !modconfig.ValidSecretName(name) {
		fail(w, r, httpx.E(httpx.ErrNotFound, "the secret does not exist"))
		return
	}
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	err := a.d.Store.Tx(ctx, func(q *store.Q) error {
		if _, err := q.GetTenantSecret(ctx, tid, name); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return httpx.E(httpx.ErrNotFound, "the secret does not exist")
			}
			return err
		}
		t, err := q.GetTenant(ctx, tid)
		if err != nil {
			return err
		}
		var slots []string
		for _, ref := range modconfig.SecretRefs(t.Settings.Modules, t.Settings.ModuleConfig) {
			if ref.Name == name {
				slots = append(slots, ref.Slot)
			}
		}
		if len(slots) > 0 {
			return httpx.E(httpx.ErrConflict, "the module configuration of the slot "+strings.Join(slots, ", ")+
				" names the secret: remove the name from settings.module_config first")
		}
		if err := q.DeleteTenantSecret(ctx, tid, name); err != nil {
			return err
		}
		return audit.Write(ctx, q, tid, audit.Entry{Action: "secret.deleted", TargetType: "secret", TargetID: name})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- Module catalog (record 0032, item 63)

type moduleOut struct {
	ID           string          `json:"id"`
	Slot         *string         `json:"slot"`
	Name         string          `json:"name"`
	Interface    string          `json:"interface"`
	BuiltIn      bool            `json:"built_in"`
	Permitted    bool            `json:"permitted"`
	ConfigSchema json.RawMessage `json:"config_schema"`
}

// listModules gives the modules of the binary. The list is the same for all
// tenants, and it has no configuration value and no secret.
func (a *API) listModules(w http.ResponseWriter, r *http.Request) {
	entries := module.List()
	out := make([]moduleOut, 0, len(entries))
	for _, e := range entries {
		info, _ := module.LookupInterface(e.Interface)
		name := e.Name
		if name == "" {
			name = e.ID
		}
		out = append(out, moduleOut{
			ID:           e.ID,
			Slot:         strPtr(info.Slot),
			Name:         name,
			Interface:    e.Interface,
			BuiltIn:      info.Slot != "" && module.Builtin(info.Slot) == e.ID,
			Permitted:    !connectors.DevOnly(e.ID) || a.d.Dev,
			ConfigSchema: e.ConfigSchema,
		})
	}
	httpx.WriteJSON(w, http.StatusOK, listOf(out, ""))
}
