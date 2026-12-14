package identity

import (
	"context"
	"encoding/json"
	"time"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/store"
)

// The IdentityExport document of the data export (issue #23). It holds all data of
// one identity, without secrets. It has no token hashes, no TOTP secret, no hashes
// of recovery codes and no key material of passkeys.

// ExportDisposition is the Content-Disposition header of an export response: a JSON
// file attachment.
const ExportDisposition = `attachment; filename="oathid-export.json"`

// Export is the IdentityExport schema.
type Export struct {
	ExportedAt  time.Time           `json:"exported_at"`
	Identity    ExportIdentity      `json:"identity"`
	Identifiers []ExportIdentifier  `json:"identifiers"`
	Credentials []ExportCredential  `json:"credentials"`
	Sessions    []ExportSession     `json:"sessions"`
	Devices     []ExportKnownDevice `json:"devices"`
	Consents    []ExportConsent     `json:"consents"`
	AuditEvents []ExportAuditEvent  `json:"audit_events"`
}

// ExportIdentity is the identity and its traits.
type ExportIdentity struct {
	ID        string          `json:"id"`
	SchemaID  string          `json:"schema_id"`
	State     string          `json:"state"`
	Traits    json.RawMessage `json:"traits"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// ExportIdentifier is one identifier.
type ExportIdentifier struct {
	Type       string     `json:"type"`
	Value      string     `json:"value"`
	Verified   bool       `json:"verified"`
	VerifiedAt *time.Time `json:"verified_at"`
	CreatedAt  time.Time  `json:"created_at"`
}

// ExportCredential is one credential without its secret and without key material.
type ExportCredential struct {
	ID         string     `json:"id"`
	Type       string     `json:"type"`
	Name       *string    `json:"name"`
	Transports []string   `json:"transports"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

// ExportDevice is the device of a session.
type ExportDevice struct {
	UserAgent *string `json:"user_agent"`
	IPAddress *string `json:"ip_address"`
}

// ExportSession is one session without its token hash.
type ExportSession struct {
	ID              string       `json:"id"`
	CreatedAt       time.Time    `json:"created_at"`
	AuthenticatedAt time.Time    `json:"authenticated_at"`
	ExpiresAt       time.Time    `json:"expires_at"`
	RevokedAt       *time.Time   `json:"revoked_at"`
	RevokeCause     *string      `json:"revoke_cause"`
	AMR             []string     `json:"amr"`
	ACR             string       `json:"acr"`
	Methods         []string     `json:"methods"`
	Device          ExportDevice `json:"device"`
}

// ExportKnownDevice is one known device (a browser with a device cookie of the
// identity), without the hash of its secret.
type ExportKnownDevice struct {
	ID         string     `json:"id"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt time.Time  `json:"last_used_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
	UserAgent  *string    `json:"user_agent"`
}

// ExportConsent is one consent record.
type ExportConsent struct {
	ClientID      string     `json:"client_id"`
	ClientName    string     `json:"client_name"`
	Purpose       string     `json:"purpose"`
	PolicyVersion string     `json:"policy_version"`
	Scopes        []string   `json:"scopes"`
	GrantedAt     time.Time  `json:"granted_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	RevokedAt     *time.Time `json:"revoked_at"`
}

// ExportRef is the actor or the target of an audit event.
type ExportRef struct {
	Type string  `json:"type"`
	ID   *string `json:"id"`
}

// ExportAuditEvent is one audit event of the identity. ip_address is set only if the
// identity is the actor. The export does not give the addresses of other persons.
type ExportAuditEvent struct {
	ID         string          `json:"id"`
	Time       time.Time       `json:"time"`
	Action     string          `json:"action"`
	Actor      ExportRef       `json:"actor"`
	Target     ExportRef       `json:"target"`
	CauseCodes []string        `json:"cause_codes"`
	Details    json.RawMessage `json:"details"`
	IPAddress  *string         `json:"ip_address"`
}

// transportsOf returns the transports of a stored WebAuthn credential, or an empty
// list.
func transportsOf(c *store.Credential) []string {
	var d struct {
		Transport []string `json:"transport"`
	}
	if c.WebAuthnID == nil || json.Unmarshal(c.Data, &d) != nil || d.Transport == nil {
		return []string{}
	}
	return d.Transport
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// BuildExport reads all data of the identity and returns the export document.
func BuildExport(ctx context.Context, q *store.Q, tenantID, identityID string) (*Export, error) {
	ident, err := q.GetIdentity(ctx, tenantID, identityID)
	if err != nil {
		return nil, err
	}
	traits := ident.Traits
	if len(traits) == 0 {
		traits = json.RawMessage(`{}`)
	}
	x := &Export{
		ExportedAt: time.Now().UTC().Truncate(time.Second),
		Identity: ExportIdentity{
			ID: ident.ID, SchemaID: ident.SchemaID, State: ident.State, Traits: traits,
			CreatedAt: ident.CreatedAt.UTC(), UpdatedAt: ident.UpdatedAt.UTC(),
		},
		Identifiers: []ExportIdentifier{}, Credentials: []ExportCredential{}, Sessions: []ExportSession{},
		Devices: []ExportKnownDevice{}, Consents: []ExportConsent{}, AuditEvents: []ExportAuditEvent{},
	}
	for _, i := range ident.Identifiers {
		x.Identifiers = append(x.Identifiers, ExportIdentifier{
			Type: i.Type, Value: i.Value, Verified: i.Verified, VerifiedAt: utcPtr(i.VerifiedAt), CreatedAt: i.CreatedAt.UTC(),
		})
	}
	creds, err := q.ListCredentials(ctx, tenantID, identityID)
	if err != nil {
		return nil, err
	}
	for _, c := range creds {
		x.Credentials = append(x.Credentials, ExportCredential{
			ID: c.ID, Type: c.Type, Name: c.Name, Transports: transportsOf(c), CreatedAt: c.CreatedAt.UTC(),
			LastUsedAt: utcPtr(c.LastUsedAt),
		})
	}
	page := store.Page{Limit: 200}
	for {
		ss, next, err := q.ListSessions(ctx, tenantID, identityID, false, page)
		if err != nil {
			return nil, err
		}
		for _, s := range ss {
			x.Sessions = append(x.Sessions, ExportSession{
				ID: s.ID, CreatedAt: s.CreatedAt.UTC(), AuthenticatedAt: s.AuthenticatedAt.UTC(), ExpiresAt: s.ExpiresAt.UTC(),
				RevokedAt: utcPtr(s.RevokedAt), RevokeCause: s.RevokeCause, AMR: nonNil(s.AMR), ACR: s.ACR,
				Methods: nonNil(s.Methods), Device: ExportDevice{UserAgent: s.UserAgent, IPAddress: s.IPAddress},
			})
		}
		if next == "" {
			break
		}
		page.Cursor = next
	}
	devices, err := q.ListAllDevices(ctx, tenantID, identityID)
	if err != nil {
		return nil, err
	}
	for _, d := range devices {
		x.Devices = append(x.Devices, ExportKnownDevice{
			ID: d.ID, CreatedAt: d.CreatedAt.UTC(), LastUsedAt: d.LastUsedAt.UTC(), ExpiresAt: d.ExpiresAt.UTC(),
			RevokedAt: utcPtr(d.RevokedAt), UserAgent: d.UserAgent,
		})
	}
	consents, err := q.ListConsents(ctx, tenantID, identityID)
	if err != nil {
		return nil, err
	}
	for _, c := range consents {
		x.Consents = append(x.Consents, ExportConsent{
			ClientID: c.ClientID, ClientName: c.ClientName, Purpose: c.Purpose, PolicyVersion: c.PolicyVersion,
			Scopes: nonNil(c.Scopes), GrantedAt: c.GrantedAt.UTC(), UpdatedAt: c.UpdatedAt.UTC(), RevokedAt: utcPtr(c.RevokedAt),
		})
	}
	evs, err := q.ListIdentityAuditEvents(ctx, tenantID, identityID)
	if err != nil {
		return nil, err
	}
	for _, e := range evs {
		details := e.Details
		if len(details) == 0 {
			details = json.RawMessage(`{}`)
		}
		ev := ExportAuditEvent{
			ID: e.ID, Time: e.Time.UTC(), Action: e.Action, Actor: ExportRef{Type: e.ActorType, ID: e.ActorID},
			Target: ExportRef{Type: e.TargetType, ID: e.TargetID}, CauseCodes: nonNil(e.CauseCodes), Details: details,
		}
		if e.ActorType == audit.ActorIdentity && e.ActorID != nil && *e.ActorID == identityID {
			ev.IPAddress = e.IPAddress
		}
		x.AuditEvents = append(x.AuditEvents, ev)
	}
	return x, nil
}

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := t.UTC()
	return &v
}
