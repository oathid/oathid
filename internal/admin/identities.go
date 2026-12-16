package admin

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

type identifierOut struct {
	Type       string     `json:"type"`
	Value      string     `json:"value"`
	Verified   bool       `json:"verified"`
	VerifiedAt *time.Time `json:"verified_at"`
}

type lockOut struct {
	Cause string    `json:"cause"`
	Until time.Time `json:"until"`
}

type identityOut struct {
	ID          string          `json:"id"`
	SchemaID    string          `json:"schema_id"`
	State       string          `json:"state"`
	Traits      json.RawMessage `json:"traits"`
	Identifiers []identifierOut `json:"identifiers"`
	Lock        *lockOut        `json:"lock"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

func identityView(i *store.Identity) identityOut {
	o := identityOut{
		ID: i.ID, SchemaID: i.SchemaID, State: i.State, Traits: i.Traits, Identifiers: []identifierOut{},
		CreatedAt: utc(i.CreatedAt), UpdatedAt: utc(i.UpdatedAt),
	}
	if len(o.Traits) == 0 {
		o.Traits = json.RawMessage("{}")
	}
	for _, d := range i.Identifiers {
		o.Identifiers = append(o.Identifiers, identifierOut{Type: d.Type, Value: d.Value, Verified: d.Verified, VerifiedAt: utcPtr(d.VerifiedAt)})
	}
	if i.Locked(time.Now()) {
		cause := ""
		if i.LockCause != nil {
			cause = *i.LockCause
		}
		o.Lock = &lockOut{Cause: cause, Until: i.LockedUntil.UTC()}
	}
	return o
}

func isObject(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) > 0 && t[0] == '{'
}

func validState(s string) bool { return s == "active" || s == "disabled" }

func (a *API) listIdentities(w http.ResponseWriter, r *http.Request) {
	p, err := page(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	var f store.IdentityFilter
	if v := r.URL.Query().Get("identifier"); v != "" {
		// A value without "@" is a phone number. The query form decodes an unencoded
		// "+" as a space, thus a leading space is the "+" of the number.
		typ, normalize := identity.TypeEmail, identity.NormalizeEmail
		if !strings.Contains(v, "@") {
			typ, normalize = identity.TypePhone, identity.NormalizePhone
			if strings.HasPrefix(v, " ") {
				v = "+" + strings.TrimLeft(v, " ")
			}
		}
		norm, err := normalize(v)
		if err != nil {
			// No identity can have an identifier that is not valid.
			httpx.WriteJSON(w, http.StatusOK, listOf([]identityOut{}, ""))
			return
		}
		f = store.IdentityFilter{IdentifierType: typ, IdentifierValue: norm}
	}
	is, next, err := a.d.Store.Q().ListIdentities(r.Context(), tenantFrom(r.Context()).ID, f, p)
	if err != nil {
		fail(w, r, err)
		return
	}
	out := make([]identityOut, 0, len(is))
	for _, i := range is {
		out = append(out, identityView(i))
	}
	httpx.WriteJSON(w, http.StatusOK, listOf(out, next))
}

func (a *API) createIdentity(w http.ResponseWriter, r *http.Request) {
	raw, err := readObject(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	var body struct {
		SchemaID string          `json:"schema_id"`
		State    string          `json:"state"`
		Traits   json.RawMessage `json:"traits"`
		Verified bool            `json:"verified"`
	}
	if err := decodeInto(raw, &body); err != nil {
		fail(w, r, err)
		return
	}
	var e fieldErrs
	if isNull(body.Traits) {
		e.add("/traits", "required", "")
	} else if !isObject(body.Traits) {
		e.add("/traits", "invalid_type", "the traits must be a JSON object")
	}
	if body.State != "" && !validState(body.State) {
		e.add("/state", "invalid_enum", "the value must be active or disabled")
	}
	if err := e.err(); err != nil {
		fail(w, r, err)
		return
	}
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	var ident *store.Identity
	err = a.d.Store.Tx(ctx, func(q *store.Q) error {
		// With "verified": true, the operator declares each identifier from the traits
		// as verified.
		var verified []identity.IdentifierRef
		var err error
		if body.Verified {
			if verified, err = identity.TraitIdentifiers(ctx, q, tid, body.SchemaID, body.Traits); err != nil {
				return err
			}
		}
		ident, err = identity.Create(ctx, q, tid, identity.CreateParams{
			SchemaID: body.SchemaID, State: body.State, Traits: body.Traits, Verified: verified,
			Source: store.IdentifierSourceAdmin,
		})
		return err
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	writeTagged(w, http.StatusCreated, ident.Version, identityView(ident))
}

func (a *API) getIdentity(w http.ResponseWriter, r *http.Request) {
	i, err := a.d.Store.Q().GetIdentity(r.Context(), tenantFrom(r.Context()).ID, chi.URLParam(r, "identity_id"))
	if err != nil {
		fail(w, r, err)
		return
	}
	writeTagged(w, http.StatusOK, i.Version, identityView(i))
}

func (a *API) updateIdentity(w http.ResponseWriter, r *http.Request) {
	match, err := ifMatch(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	raw, err := readObject(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	var patch map[string]json.RawMessage
	if err := json.Unmarshal(raw, &patch); err != nil {
		fail(w, r, httpx.E(httpx.ErrInvalidRequest, "the body is not valid JSON"))
		return
	}
	var e fieldErrs
	var state string
	if v, ok := patch["state"]; ok {
		if err := json.Unmarshal(v, &state); err != nil || !validState(state) {
			e.add("/state", "invalid_enum", "the value must be active or disabled")
		}
	}
	traits, hasTraits := patch["traits"]
	if hasTraits && !isObject(traits) {
		e.add("/traits", "invalid_type", "the traits must be a JSON object")
	}
	if err := e.err(); err != nil {
		fail(w, r, err)
		return
	}
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	var ident *store.Identity
	err = a.d.Store.Tx(ctx, func(q *store.Q) error {
		cur, err := q.GetIdentityForUpdate(ctx, tid, chi.URLParam(r, "identity_id"))
		if err != nil {
			return err
		}
		if err := checkMatch(match, cur.Version); err != nil {
			return err
		}
		before := cur.State
		if state != "" {
			cur.State = state
		}
		if hasTraits {
			cur.Traits = traits
		}
		if err := identity.Update(ctx, q, cur, cur.Version, store.IdentifierSourceAdmin); err != nil {
			return err
		}
		if before != "disabled" && cur.State == "disabled" {
			if err := a.d.Sessions.RevokeAll(ctx, q, tid, cur.ID, session.CauseAdmin); err != nil {
				return err
			}
		}
		ident = cur
		return nil
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	writeTagged(w, http.StatusOK, ident.Version, identityView(ident))
}

func (a *API) deleteIdentity(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	err := a.d.Store.Tx(ctx, func(q *store.Q) error {
		return identity.Delete(ctx, q, tid, chi.URLParam(r, "identity_id"))
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- Credentials

type credentialOut struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	// ConnectionID is the connection of a credential of the type connection. A read
	// does not give the subject of the provider.
	ConnectionID string     `json:"connection_id,omitempty"`
	Name         *string    `json:"name"`
	AAGUID       *string    `json:"aaguid"`
	Transports   []string   `json:"transports"`
	BackedUp     bool       `json:"backed_up"`
	CreatedAt    time.Time  `json:"created_at"`
	LastUsedAt   *time.Time `json:"last_used_at"`
}

// webauthnData holds the fields of a stored go-webauthn credential that the
// response shows. The decode is lenient: if a field is not there, its value is the
// zero value.
type webauthnData struct {
	Transport []string `json:"transport"`
	Flags     struct {
		BackupState bool `json:"backupState"`
	} `json:"flags"`
	Authenticator struct {
		AAGUID []byte `json:"AAGUID"`
	} `json:"authenticator"`
}

func formatUUID(b []byte) *string {
	if len(b) != 16 {
		return nil
	}
	h := hex.EncodeToString(b)
	s := h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
	return &s
}

func credentialView(c *store.Credential) credentialOut {
	o := credentialOut{ID: c.ID, Type: c.Type, Name: c.Name, Transports: []string{}, CreatedAt: utc(c.CreatedAt),
		LastUsedAt: utcPtr(c.LastUsedAt)}
	if c.Type == store.CredentialConnection {
		var cd store.ConnectionData
		if json.Unmarshal(c.Data, &cd) == nil {
			o.ConnectionID = cd.ConnectionID
		}
		return o
	}
	var d webauthnData
	if len(c.Data) > 0 && json.Unmarshal(c.Data, &d) == nil {
		if d.Transport != nil {
			o.Transports = d.Transport
		}
		o.BackedUp = d.Flags.BackupState
		o.AAGUID = formatUUID(d.Authenticator.AAGUID)
	}
	return o
}

func (a *API) listCredentials(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	iid := chi.URLParam(r, "identity_id")
	if _, err := a.d.Store.Q().GetIdentity(ctx, tid, iid); err != nil {
		fail(w, r, err)
		return
	}
	cs, err := a.d.Store.Q().ListCredentials(ctx, tid, iid)
	if err != nil {
		fail(w, r, err)
		return
	}
	out := make([]credentialOut, 0, len(cs))
	for _, c := range cs {
		out = append(out, credentialView(c))
	}
	httpx.WriteJSON(w, http.StatusOK, listOf(out, ""))
}

func (a *API) deleteCredential(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	iid := chi.URLParam(r, "identity_id")
	cid := chi.URLParam(r, "credential_id")
	err := a.d.Store.Tx(ctx, func(q *store.Q) error {
		if _, err := q.GetIdentityForUpdate(ctx, tid, iid); err != nil {
			return err
		}
		cs, err := q.ListCredentials(ctx, tid, iid)
		if err != nil {
			return err
		}
		var cred *store.Credential
		secondFactors := 0
		for _, c := range cs {
			if c.ID == cid {
				cred = c
			} else if c.Type == store.CredentialTOTP || c.Type == store.CredentialSecurityKey {
				secondFactors++
			}
		}
		if cred == nil {
			return store.ErrNotFound
		}
		remove := []*store.Credential{cred}
		// Without a second factor, MFA is off: the recovery codes go too.
		if secondFactors == 0 && (cred.Type == store.CredentialTOTP || cred.Type == store.CredentialSecurityKey) {
			for _, c := range cs {
				if c.Type == store.CredentialRecoveryCodes {
					remove = append(remove, c)
				}
			}
		}
		actor := audit.ActorFrom(ctx)
		for _, c := range remove {
			if err := q.DeleteCredential(ctx, tid, iid, c.ID); err != nil {
				return err
			}
			if err := audit.Write(ctx, q, tid, audit.Entry{Action: "credential.removed", TargetType: "credential", TargetID: c.ID,
				Details: map[string]any{"identity_id": iid, "credential_type": c.Type}}); err != nil {
				return err
			}
			if err := events.Emit(ctx, q, tid, events.CredentialRemoved, iid, map[string]any{
				"identity_id": iid, "credential_id": c.ID, "credential_type": c.Type,
				"actor": map[string]any{"type": actor.Type, "id": strPtr(actor.ID)},
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- Sessions

type sessionOut struct {
	ID              string     `json:"id"`
	IdentityID      string     `json:"identity_id"`
	AMR             []string   `json:"amr"`
	ACR             string     `json:"acr"`
	AuthenticatedAt time.Time  `json:"authenticated_at"`
	ExpiresAt       time.Time  `json:"expires_at"`
	RevokedAt       *time.Time `json:"revoked_at"`
	RevokeCause     *string    `json:"revoke_cause"`
	IPAddress       *string    `json:"ip_address"`
	UserAgent       *string    `json:"user_agent"`
	CreatedAt       time.Time  `json:"created_at"`
}

func sessionView(s *store.Session) sessionOut {
	return sessionOut{
		ID: s.ID, IdentityID: s.IdentityID, AMR: nz(s.AMR), ACR: s.ACR, AuthenticatedAt: utc(s.AuthenticatedAt),
		ExpiresAt: utc(s.ExpiresAt), RevokedAt: utcPtr(s.RevokedAt), RevokeCause: s.RevokeCause, IPAddress: s.IPAddress,
		UserAgent: s.UserAgent, CreatedAt: utc(s.CreatedAt),
	}
}

func (a *API) listSessions(w http.ResponseWriter, r *http.Request) {
	p, err := page(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	active := true
	switch r.URL.Query().Get("active") {
	case "", "true":
	case "false":
		active = false
	default:
		fail(w, r, httpx.Invalid(httpx.FieldError{Pointer: "/active", Code: "invalid_type", Detail: "the query parameter active must be true or false"}))
		return
	}
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	iid := chi.URLParam(r, "identity_id")
	if _, err := a.d.Store.Q().GetIdentity(ctx, tid, iid); err != nil {
		fail(w, r, err)
		return
	}
	ss, next, err := a.d.Store.Q().ListSessions(ctx, tid, iid, active, p)
	if err != nil {
		fail(w, r, err)
		return
	}
	out := make([]sessionOut, 0, len(ss))
	for _, s := range ss {
		out = append(out, sessionView(s))
	}
	httpx.WriteJSON(w, http.StatusOK, listOf(out, next))
}

func (a *API) revokeSessions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	iid := chi.URLParam(r, "identity_id")
	err := a.d.Store.Tx(ctx, func(q *store.Q) error {
		if _, err := q.GetIdentity(ctx, tid, iid); err != nil {
			return err
		}
		return a.d.Sessions.RevokeAll(ctx, q, tid, iid, session.CauseAdmin)
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- Unlock

func (a *API) unlockIdentity(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	iid := chi.URLParam(r, "identity_id")
	var ident *store.Identity
	err := a.d.Store.Tx(ctx, func(q *store.Q) error {
		if _, err := q.GetIdentityForUpdate(ctx, tid, iid); err != nil {
			return err
		}
		if err := a.d.Risk.Unlock(ctx, q, tid, iid); err != nil {
			return err
		}
		if err := audit.Write(ctx, q, tid, audit.Entry{Action: "identity.unlocked", TargetType: "identity", TargetID: iid}); err != nil {
			return err
		}
		var err error
		ident, err = q.GetIdentity(ctx, tid, iid)
		return err
	})
	if errors.Is(err, store.ErrNotFound) {
		fail(w, r, httpx.E(httpx.ErrNotFound, "the identity does not exist"))
		return
	}
	if err != nil {
		fail(w, r, err)
		return
	}
	writeTagged(w, http.StatusOK, ident.Version, identityView(ident))
}

// resetMFA removes the second factors of an identity: the authenticator apps (TOTP),
// the security keys and the recovery codes. The passkeys stay, because they are
// first factors. It writes the audit event identity.mfa_reset and the event
// oathid.credential.removed for each credential.
func (a *API) resetMFA(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	iid := chi.URLParam(r, "identity_id")
	err := a.d.Store.Tx(ctx, func(q *store.Q) error {
		if _, err := q.GetIdentityForUpdate(ctx, tid, iid); err != nil {
			return err
		}
		cs, err := q.ListCredentials(ctx, tid, iid)
		if err != nil {
			return err
		}
		actor := audit.ActorFrom(ctx)
		removed := []string{}
		for _, c := range cs {
			switch c.Type {
			case store.CredentialTOTP, store.CredentialSecurityKey, store.CredentialRecoveryCodes:
			default:
				continue
			}
			if err := q.DeleteCredential(ctx, tid, iid, c.ID); err != nil {
				return err
			}
			removed = append(removed, c.ID)
			if err := events.Emit(ctx, q, tid, events.CredentialRemoved, iid, map[string]any{
				"identity_id": iid, "credential_id": c.ID, "credential_type": c.Type,
				"actor": map[string]any{"type": actor.Type, "id": strPtr(actor.ID)},
			}); err != nil {
				return err
			}
		}
		return audit.Write(ctx, q, tid, audit.Entry{Action: "identity.mfa_reset", TargetType: "identity", TargetID: iid,
			Details: map[string]any{"credential_ids": removed}})
	})
	if errors.Is(err, store.ErrNotFound) {
		fail(w, r, httpx.E(httpx.ErrNotFound, "the identity does not exist"))
		return
	}
	if err != nil {
		fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
