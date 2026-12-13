package admin

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

// ---- Signing keys

type signingKeyOut struct {
	KID         string          `json:"kid"`
	Alg         string          `json:"alg"`
	State       string          `json:"state"`
	CreatedAt   time.Time       `json:"created_at"`
	ActivatedAt *time.Time      `json:"activated_at"`
	PublicJWK   json.RawMessage `json:"public_jwk"`
}

func keysView(ks []*store.SigningKey) listBody {
	out := make([]signingKeyOut, 0, len(ks))
	for _, k := range ks {
		out = append(out, signingKeyOut{KID: k.KID, Alg: k.Alg, State: k.State, CreatedAt: utc(k.CreatedAt),
			ActivatedAt: utcPtr(k.ActivatedAt), PublicJWK: k.PublicJWK})
	}
	return listOf(out, "")
}

func (a *API) listKeys(w http.ResponseWriter, r *http.Request) {
	ks, err := a.d.Store.Q().ListSigningKeys(r.Context(), tenantFrom(r.Context()).ID)
	if err != nil {
		fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, keysView(ks))
}

func (a *API) rotateKeys(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	var ks []*store.SigningKey
	err := a.d.Store.Tx(ctx, func(q *store.Q) error {
		if err := a.d.Keys.Rotate(ctx, q, tid); err != nil {
			return err
		}
		var err error
		if ks, err = q.ListSigningKeys(ctx, tid); err != nil {
			return err
		}
		kids := make([]string, 0, len(ks))
		for _, k := range ks {
			if k.State == store.KeyCurrent {
				kids = append(kids, k.KID)
			}
		}
		return audit.Write(ctx, q, tid, audit.Entry{Action: "keys.rotated", TargetType: "tenant", TargetID: tid,
			Details: map[string]any{"current_kid": strings.Join(kids, ",")}})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	// The cache can hold the keys of a read before the commit.
	a.d.Keys.Invalidate(tid)
	httpx.WriteJSON(w, http.StatusOK, keysView(ks))
}

// ---- Webhooks

var eventTypes = func() map[string]bool {
	m := map[string]bool{}
	for _, t := range events.Types {
		m[t] = true
	}
	return m
}()

// webhookDoc is the write form of a webhook.
type webhookDoc struct {
	URL         string   `json:"url"`
	EventTypes  []string `json:"event_types"`
	Enabled     bool     `json:"enabled"`
	Description string   `json:"description"`
}

func (d *webhookDoc) validate() error {
	var e fieldErrs
	switch {
	case d.URL == "":
		e.add("/url", "required", "")
	case !absURL(d.URL, true) || len(d.URL) > 2048:
		e.add("/url", "invalid_url", "the URL must be an absolute http or https URL")
	}
	if len(d.EventTypes) == 0 {
		e.add("/event_types", "min_items", "select at least one event type")
	}
	seen := map[string]bool{}
	for i, t := range d.EventTypes {
		switch {
		case !eventTypes[t]:
			e.add("/event_types/"+itoa(i), "invalid_enum", "the event type is not known")
		case seen[t]:
			e.add("/event_types/"+itoa(i), "duplicate", "")
		}
		seen[t] = true
	}
	if len(d.Description) > 1000 {
		e.add("/description", "too_long", "")
	}
	return e.err()
}

type webhookOut struct {
	ID          string    `json:"id"`
	URL         string    `json:"url"`
	EventTypes  []string  `json:"event_types"`
	Enabled     bool      `json:"enabled"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	Secret      string    `json:"secret,omitempty"`
}

func webhookView(h *store.Webhook) webhookOut {
	return webhookOut{ID: h.ID, URL: h.URL, EventTypes: nz(h.EventTypes), Enabled: h.Enabled, Description: h.Description,
		CreatedAt: utc(h.CreatedAt), UpdatedAt: utc(h.UpdatedAt)}
}

func (a *API) listWebhooks(w http.ResponseWriter, r *http.Request) {
	p, err := page(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	hs, next, err := a.d.Store.Q().ListWebhooks(r.Context(), tenantFrom(r.Context()).ID, p)
	if err != nil {
		fail(w, r, err)
		return
	}
	out := make([]webhookOut, 0, len(hs))
	for _, h := range hs {
		out = append(out, webhookView(h))
	}
	httpx.WriteJSON(w, http.StatusOK, listOf(out, next))
}

func (a *API) createWebhook(w http.ResponseWriter, r *http.Request) {
	raw, err := readObject(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	d := webhookDoc{Enabled: true}
	if err := decodeInto(raw, &d); err != nil {
		fail(w, r, err)
		return
	}
	if err := d.validate(); err != nil {
		fail(w, r, err)
		return
	}
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	secret := hooks.NewSecret()
	h := &store.Webhook{TenantID: tid, ID: id.New(id.Webhook), URL: d.URL, EventTypes: d.EventTypes, Enabled: d.Enabled,
		Description: d.Description}
	h.SecretEnc = a.d.Keys.MasterKey().Seal([]byte(secret), tid+":"+h.ID)
	err = a.d.Store.Tx(ctx, func(q *store.Q) error {
		if err := q.CreateWebhook(ctx, h); err != nil {
			return err
		}
		return audit.Write(ctx, q, tid, audit.Entry{Action: "webhook.created", TargetType: "webhook", TargetID: h.ID})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	out := webhookView(h)
	out.Secret = secret
	writeTagged(w, http.StatusCreated, h.Version, out)
}

func (a *API) getWebhook(w http.ResponseWriter, r *http.Request) {
	h, err := a.d.Store.Q().GetWebhook(r.Context(), tenantFrom(r.Context()).ID, chi.URLParam(r, "webhook_id"))
	if err != nil {
		fail(w, r, err)
		return
	}
	writeTagged(w, http.StatusOK, h.Version, webhookView(h))
}

func (a *API) updateWebhook(w http.ResponseWriter, r *http.Request) {
	match, err := ifMatch(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	patch, err := readObject(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	var h *store.Webhook
	err = a.d.Store.Tx(ctx, func(q *store.Q) error {
		cur, err := q.GetWebhook(ctx, tid, chi.URLParam(r, "webhook_id"))
		if err != nil {
			return err
		}
		if err := checkMatch(match, cur.Version); err != nil {
			return err
		}
		target := webhookDoc{URL: cur.URL, EventTypes: nz(cur.EventTypes), Enabled: cur.Enabled, Description: cur.Description}
		merged, err := mergePatch(target, patch)
		if err != nil {
			return err
		}
		var d webhookDoc
		if err := decodeInto(merged, &d); err != nil {
			return err
		}
		if err := d.validate(); err != nil {
			return err
		}
		h = cur
		h.URL, h.EventTypes, h.Enabled, h.Description = d.URL, d.EventTypes, d.Enabled, d.Description
		if err := q.UpdateWebhook(ctx, h, cur.Version); err != nil {
			return err
		}
		return audit.Write(ctx, q, tid, audit.Entry{Action: "webhook.updated", TargetType: "webhook", TargetID: h.ID})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	writeTagged(w, http.StatusOK, h.Version, webhookView(h))
}

func (a *API) deleteWebhook(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	wid := chi.URLParam(r, "webhook_id")
	err := a.d.Store.Tx(ctx, func(q *store.Q) error {
		if err := q.DeleteWebhook(ctx, tid, wid); err != nil {
			return err
		}
		return audit.Write(ctx, q, tid, audit.Entry{Action: "webhook.deleted", TargetType: "webhook", TargetID: wid})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) testWebhook(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	wid := chi.URLParam(r, "webhook_id")
	var eventID string
	err := a.d.Store.Tx(ctx, func(q *store.Q) error {
		if _, err := q.GetWebhook(ctx, tid, wid); err != nil {
			return err
		}
		ev, err := events.EmitTo(ctx, q, tid, wid, events.WebhookTest, wid, map[string]any{"webhook_id": wid})
		if err != nil {
			return err
		}
		eventID = ev.ID
		return audit.Write(ctx, q, tid, audit.Entry{Action: "webhook.tested", TargetType: "webhook", TargetID: wid,
			Details: map[string]any{"event_id": ev.ID}})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, map[string]string{"event_id": eventID})
}
