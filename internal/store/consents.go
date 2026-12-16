package store

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// ConsentPurposeClientAccess is the purpose of a consent for a client without the
// first-party flag. With this purpose, the client gets the codes and the tokens of
// the person for the scopes of the consent.
const ConsentPurposeClientAccess = "oauth_client_access"

// Consent is the consent of a person for a client (record 0005). There is one
// consent for each identity and client. A revoked consent keeps its row.
type Consent struct {
	TenantID      string
	IdentityID    string
	ClientID      string
	Purpose       string
	PolicyVersion string
	Scopes        []string
	// GrantedAt is the start of the current grant: the first consent, or the
	// first consent after a revocation. A new scope does not change it. The
	// database clock gives it, as it gives the creation time of each code and
	// refresh token. Thus the token endpoint can compare these times.
	GrantedAt time.Time
	UpdatedAt time.Time
	RevokedAt *time.Time
	// ClientName is the name of the client. Only ListConsents sets it.
	ClientName string
}

// Active tells if the consent is not revoked.
func (c *Consent) Active() bool { return c.RevokedAt == nil }

// Allows tells if the consent is active, has the purpose of client access and
// contains each scope. A token request uses it. After a new version of the policy
// text, the tokens of the consent stay valid until the person accepts the new
// version. Then a token is valid only if the new consent contains its scopes. A
// refresh can ask for fewer scopes.
func (c *Consent) Allows(scopes []string) bool {
	if !c.Active() || c.Purpose != ConsentPurposeClientAccess {
		return false
	}
	for _, s := range scopes {
		if !slices.Contains(c.Scopes, s) {
			return false
		}
	}
	return true
}

// Covers tells if the consent is valid for the scopes and has the policy version. An
// authorization request uses it: after a new version of the policy text, the consent
// step occurs again.
func (c *Consent) Covers(policyVersion string, scopes []string) bool {
	return c.PolicyVersion == policyVersion && c.Allows(scopes)
}

const consentCols = `tenant_id, identity_id, client_id, purpose, policy_version, scopes, granted_at, updated_at, revoked_at`

func scanConsent(row pgx.Row) (*Consent, error) {
	var c Consent
	if err := row.Scan(&c.TenantID, &c.IdentityID, &c.ClientID, &c.Purpose, &c.PolicyVersion, &c.Scopes, &c.GrantedAt,
		&c.UpdatedAt, &c.RevokedAt); err != nil {
		return nil, mapErr(err)
	}
	return &c, nil
}

// GetConsent reads the consent of an identity for a client.
func (q *Q) GetConsent(ctx context.Context, tenantID, identityID, clientID string) (*Consent, error) {
	return scanConsent(q.db.QueryRow(ctx, `SELECT `+consentCols+` FROM consents WHERE tenant_id = $1 AND identity_id = $2
		AND client_id = $3`, tenantID, identityID, clientID))
}

// ConsentCovers tells if the identity has a consent for the client that covers the
// scopes with the current policy version of the client.
func (q *Q) ConsentCovers(ctx context.Context, tenantID, identityID string, c *Client, scopes []string) (bool, error) {
	cs, err := q.GetConsent(ctx, tenantID, identityID, c.ID)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return cs.Covers(policyVersionOr(c.ConsentPolicyVersion), scopes), nil
}

// GrantConsent stores the consent of c.IdentityID for c.ClientID with c.Scopes and
// returns the stored consent in c. The database clock gives the times. These rules
// apply:
//   - An active consent with the same purpose and policy version gets the union of
//     the two sets of scopes. The grant time stays.
//   - Else the consent gets only the new scopes and the new grant time, and it is
//     active.
func (q *Q) GrantConsent(ctx context.Context, c *Consent) error {
	got, err := scanConsent(q.db.QueryRow(ctx, `INSERT INTO consents AS cs (tenant_id, identity_id, client_id, purpose,
		policy_version, scopes, granted_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,now(),now())
		ON CONFLICT (tenant_id, identity_id, client_id) DO UPDATE SET
		scopes = CASE WHEN cs.revoked_at IS NULL AND cs.purpose = EXCLUDED.purpose AND cs.policy_version = EXCLUDED.policy_version
			THEN ARRAY(SELECT s FROM unnest(cs.scopes || EXCLUDED.scopes) WITH ORDINALITY AS u(s, n) GROUP BY s ORDER BY min(n))
			ELSE EXCLUDED.scopes END,
		granted_at = CASE WHEN cs.revoked_at IS NULL THEN cs.granted_at ELSE EXCLUDED.granted_at END,
		purpose = EXCLUDED.purpose, policy_version = EXCLUDED.policy_version, updated_at = EXCLUDED.updated_at,
		revoked_at = NULL
		RETURNING `+consentCols, c.TenantID, c.IdentityID, c.ClientID, c.Purpose, c.PolicyVersion, nz(c.Scopes)))
	if err != nil {
		return err
	}
	*c = *got
	return nil
}

// DeleteConsentCodes removes the codes of an identity for a client that the client
// did not use. A revocation of a consent calls it. The used codes stay: the token
// endpoint must find a used code that comes back.
func (q *Q) DeleteConsentCodes(ctx context.Context, tenantID, identityID, clientID string) error {
	_, err := q.db.Exec(ctx, `DELETE FROM auth_requests WHERE tenant_id = $1 AND client_id = $2 AND subject = $3 AND done`,
		tenantID, clientID, identityID)
	return err
}

// RemoveConsentScopes removes the scopes drop from the active consents of the client.
// The Admin API calls it when the client loses or gets these scopes. Thus a scope
// that the client gets again shows the consent step again. A consent that loses all
// its scopes is revoked: the row stays as the record. The database clock gives
// updated_at and revoked_at. It does not revoke tokens. It returns the count of the
// consents that keep a scope and the count of the revoked consents.
func (q *Q) RemoveConsentScopes(ctx context.Context, tenantID, clientID string, drop []string) (reduced, revoked int64, err error) {
	err = q.db.QueryRow(ctx, `WITH changed AS (UPDATE consents SET scopes = `+dropScopesSQL+`,
		revoked_at = CASE WHEN scopes <@ $3::text[] THEN now() END, updated_at = now()
		WHERE tenant_id = $1 AND client_id = $2 AND revoked_at IS NULL AND scopes && $3::text[] RETURNING revoked_at)
		SELECT count(*) FILTER (WHERE revoked_at IS NULL), count(*) FILTER (WHERE revoked_at IS NOT NULL) FROM changed`,
		tenantID, clientID, nz(drop)).Scan(&reduced, &revoked)
	return reduced, revoked, err
}

// RevokeConsent revokes the active consent of an identity for a client at the time
// at, and returns it. It returns ErrNotFound if the identity has no active consent
// for the client.
func (q *Q) RevokeConsent(ctx context.Context, tenantID, identityID, clientID string, at time.Time) (*Consent, error) {
	return scanConsent(q.db.QueryRow(ctx, `UPDATE consents SET revoked_at = $4, updated_at = $4 WHERE tenant_id = $1
		AND identity_id = $2 AND client_id = $3 AND revoked_at IS NULL RETURNING `+consentCols,
		tenantID, identityID, clientID, at))
}

// ListConsents lists all consents of an identity, also the revoked consents, in the
// order of the client IDs. Each consent has the name of its client. It is for the
// data export of the identity (issue #23). The settings flow also uses it.
func (q *Q) ListConsents(ctx context.Context, tenantID, identityID string) ([]*Consent, error) {
	rows, err := q.db.Query(ctx, `SELECT cs.tenant_id, cs.identity_id, cs.client_id, cs.purpose, cs.policy_version,
		cs.scopes, cs.granted_at, cs.updated_at, cs.revoked_at, coalesce(cl.name, '')
		FROM consents cs LEFT JOIN clients cl ON cl.tenant_id = cs.tenant_id AND cl.id = cs.client_id
		WHERE cs.tenant_id = $1 AND cs.identity_id = $2 ORDER BY cs.client_id`, tenantID, identityID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Consent{}
	for rows.Next() {
		var c Consent
		if err := rows.Scan(&c.TenantID, &c.IdentityID, &c.ClientID, &c.Purpose, &c.PolicyVersion, &c.Scopes, &c.GrantedAt,
			&c.UpdatedAt, &c.RevokedAt, &c.ClientName); err != nil {
			return nil, err
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}
