package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/go-jose/go-jose/v4"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/store"
)

var clientIDRe = regexp.MustCompile(`^cli_[0-9A-Za-z_]+$`)

// The native apps of a client (issue #156). An iOS app ID is "<Team ID>.<bundle
// ID>": the Team ID has 10 characters. An Android package name has two or more
// segments. A fingerprint is the SHA-256 hash of a signing certificate in hex, with a
// colon between two bytes.
var (
	iosAppIDRe       = regexp.MustCompile(`^[A-Z0-9]{10}\.[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*$`)
	androidPackageRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)
	fingerprintRe    = regexp.MustCompile(`^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){31}$`)
)

// The limits of the native apps of one client.
const (
	maxNativeApps      = 20
	maxFingerprints    = 10
	maxNativeAppIDSize = 255
)

var (
	authMethods = map[string]bool{"none": true, "client_secret_basic": true, "client_secret_post": true, "private_key_jwt": true}
	// secretMethods are the authentication methods of a client with a secret.
	secretMethods = map[string]bool{"client_secret_basic": true, "client_secret_post": true}
	grantTypes    = map[string]bool{"authorization_code": true, "refresh_token": true, "client_credentials": true}
)

// clientDoc is the write form of a client.
type clientDoc struct {
	ID                      string             `json:"id,omitempty"`
	Name                    string             `json:"name"`
	FirstParty              bool               `json:"first_party"`
	RedirectURIs            []string           `json:"redirect_uris"`
	PostLogoutRedirectURIs  []string           `json:"post_logout_redirect_uris"`
	AllowedOrigins          []string           `json:"allowed_origins"`
	GrantTypes              []string           `json:"grant_types"`
	Scopes                  []string           `json:"scopes"`
	TokenEndpointAuthMethod string             `json:"token_endpoint_auth_method"`
	JWKS                    json.RawMessage    `json:"jwks"`
	IDTokenAlg              string             `json:"id_token_signed_response_alg"`
	ThemeID                 *string            `json:"theme_id"`
	ConsentPolicyVersion    string             `json:"consent_policy_version"`
	IOSAppIDs               []string           `json:"ios_app_ids"`
	AndroidApps             []store.AndroidApp `json:"android_apps"`
}

func clientDocOf(c *store.Client) clientDoc {
	return clientDoc{
		Name: c.Name, FirstParty: c.FirstParty, RedirectURIs: nz(c.RedirectURIs),
		PostLogoutRedirectURIs: nz(c.PostLogoutRedirectURIs), AllowedOrigins: nz(c.AllowedOrigins),
		GrantTypes: nz(c.GrantTypes), Scopes: nz(c.Scopes), TokenEndpointAuthMethod: c.TokenEndpointAuthMethod,
		JWKS: c.JWKS, IDTokenAlg: c.IDTokenAlg, ThemeID: c.ThemeID, ConsentPolicyVersion: c.ConsentPolicyVersion,
		IOSAppIDs: nz(c.IOSAppIDs), AndroidApps: nzApps(c.AndroidApps),
	}
}

// nzApps returns the apps, or an empty list for nil.
func nzApps(v []store.AndroidApp) []store.AndroidApp {
	if v == nil {
		return []store.AndroidApp{}
	}
	return v
}

// validateNativeApps does a check of the native apps of the client document and
// writes the fingerprints in uppercase. Only a first-party client can have native
// apps: a native app uses the passkeys of the tenant directly, without the consent
// step.
func (d *clientDoc) validateNativeApps(e *fieldErrs) {
	if len(d.IOSAppIDs) > maxNativeApps {
		e.add("/ios_app_ids", "too_many", "a client has at most "+itoa(maxNativeApps)+" iOS apps")
	}
	seen := map[string]bool{}
	for i, v := range d.IOSAppIDs {
		switch {
		case len(v) > maxNativeAppIDSize || !iosAppIDRe.MatchString(v):
			e.add("/ios_app_ids/"+itoa(i), "invalid", "an iOS app ID is <Team ID>.<bundle ID>, for example ABCDE12345.com.example.app")
		case seen[v]:
			e.add("/ios_app_ids/"+itoa(i), "duplicate", "")
		}
		seen[v] = true
	}
	if len(d.AndroidApps) > maxNativeApps {
		e.add("/android_apps", "too_many", "a client has at most "+itoa(maxNativeApps)+" Android apps")
	}
	packages := map[string]bool{}
	for i := range d.AndroidApps {
		a := &d.AndroidApps[i]
		ptr := "/android_apps/" + itoa(i)
		switch {
		case a.PackageName == "":
			e.add(ptr+"/package_name", "required", "")
		case len(a.PackageName) > maxNativeAppIDSize || !androidPackageRe.MatchString(a.PackageName):
			e.add(ptr+"/package_name", "invalid", "a package name has two or more segments, for example com.example.app")
		case packages[a.PackageName]:
			e.add(ptr+"/package_name", "duplicate", "")
		}
		packages[a.PackageName] = true
		switch n := len(a.SHA256CertFingerprints); {
		case n == 0:
			e.add(ptr+"/sha256_cert_fingerprints", "required", "an Android app has at least one fingerprint")
		case n > maxFingerprints:
			e.add(ptr+"/sha256_cert_fingerprints", "too_many", "an Android app has at most "+itoa(maxFingerprints)+" fingerprints")
		}
		prints := map[string]bool{}
		for j, f := range a.SHA256CertFingerprints {
			f = strings.ToUpper(f)
			a.SHA256CertFingerprints[j] = f
			switch {
			case !fingerprintRe.MatchString(f):
				e.add(ptr+"/sha256_cert_fingerprints/"+itoa(j), "invalid",
					"a fingerprint is the SHA-256 hash of the signing certificate: 32 bytes in hex, with a colon between two bytes")
			case prints[f]:
				e.add(ptr+"/sha256_cert_fingerprints/"+itoa(j), "duplicate", "")
			}
			prints[f] = true
		}
	}
	if !d.FirstParty {
		if len(d.IOSAppIDs) > 0 {
			e.add("/ios_app_ids", "first_party_required", "only a first-party client can have native apps")
		}
		if len(d.AndroidApps) > 0 {
			e.add("/android_apps", "first_party_required", "only a first-party client can have native apps")
		}
	}
}

func isNull(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || string(t) == "null"
}

// validate does a check of the client document. q reads the theme.
func (d *clientDoc) validate(ctx context.Context, q *store.Q, tenantID string, create bool) error {
	var e fieldErrs
	if create && d.ID != "" && (!clientIDRe.MatchString(d.ID) || len(d.ID) > 128) {
		e.add("/id", "invalid", "the client ID must match ^cli_[0-9A-Za-z_]+$")
	}
	d.Name = strings.TrimSpace(d.Name)
	if d.Name == "" {
		e.add("/name", "required", "")
	} else if len(d.Name) > 200 {
		e.add("/name", "too_long", "")
	}
	switch {
	case d.TokenEndpointAuthMethod == "":
		e.add("/token_endpoint_auth_method", "required", "")
	case !authMethods[d.TokenEndpointAuthMethod]:
		e.add("/token_endpoint_auth_method", "invalid_enum", "the value must be none, client_secret_basic, client_secret_post or private_key_jwt")
	}
	public := d.TokenEndpointAuthMethod == "none"
	for i, u := range d.RedirectURIs {
		if !absURL(u, false) {
			e.add("/redirect_uris/"+itoa(i), "invalid_url", "a redirect URI must be an absolute URL without a fragment")
		}
	}
	for i, u := range d.PostLogoutRedirectURIs {
		if !absURL(u, false) {
			e.add("/post_logout_redirect_uris/"+itoa(i), "invalid_url", "a redirect URI must be an absolute URL without a fragment")
		}
	}
	for i, o := range d.AllowedOrigins {
		if !isOrigin(o) {
			e.add("/allowed_origins/"+itoa(i), "invalid_origin", "an origin has a scheme, a host and an optional port")
		}
	}
	seen := map[string]bool{}
	for i, g := range d.GrantTypes {
		switch {
		case !grantTypes[g]:
			e.add("/grant_types/"+itoa(i), "invalid_enum", "the value must be authorization_code, refresh_token or client_credentials")
		case seen[g]:
			e.add("/grant_types/"+itoa(i), "duplicate", "")
		case g == "client_credentials" && public:
			e.add("/grant_types/"+itoa(i), "not_permitted", "a public client cannot use client_credentials")
		}
		seen[g] = true
	}
	// A client without the first-party flag gets the codes and the tokens of a
	// person only after the consent of the person. After a new version of the policy
	// text, the consent step occurs again.
	d.ConsentPolicyVersion = strings.TrimSpace(d.ConsentPolicyVersion)
	if d.ConsentPolicyVersion == "" {
		d.ConsentPolicyVersion = store.DefaultConsentPolicyVersion
	} else if utf8.RuneCountInString(d.ConsentPolicyVersion) > 64 || strings.ContainsFunc(d.ConsentPolicyVersion, unicode.IsControl) {
		e.add("/consent_policy_version", "invalid", "the version is a text of 1 to 64 characters without control characters")
	}
	for i, s := range d.Scopes {
		if s == "" || len(s) > 200 || strings.ContainsAny(s, " \t\r\n\"\\") {
			e.add("/scopes/"+itoa(i), "invalid", "a scope is a token without spaces")
		}
	}
	if d.IDTokenAlg == "" {
		d.IDTokenAlg = string(keys.DefaultAlg)
	} else if !keys.Supported(d.IDTokenAlg) {
		e.add("/id_token_signed_response_alg", "invalid_enum", "the value must be "+strings.Join(keys.AlgorithmNames(), " or "))
	}
	if isNull(d.JWKS) {
		d.JWKS = nil
		if d.TokenEndpointAuthMethod == "private_key_jwt" {
			e.add("/jwks", "required", "private_key_jwt requires a JWK Set with at least one key")
		}
	} else {
		var set jose.JSONWebKeySet
		if err := json.Unmarshal(d.JWKS, &set); err != nil {
			e.add("/jwks", "invalid", "the value is not a valid JWK Set")
		} else if len(set.Keys) == 0 {
			if d.TokenEndpointAuthMethod == "private_key_jwt" {
				e.add("/jwks/keys", "required", "private_key_jwt requires a JWK Set with at least one key")
			}
		} else {
			for i, k := range set.Keys {
				if !k.IsPublic() {
					e.add("/jwks/keys/"+itoa(i), "not_public", "the JWK Set must hold only public keys")
				}
			}
		}
	}
	d.validateNativeApps(&e)
	if d.ThemeID != nil {
		if _, err := q.GetTheme(ctx, tenantID, *d.ThemeID); errors.Is(err, store.ErrNotFound) {
			e.add("/theme_id", "not_found", "the theme does not exist")
		} else if err != nil {
			return err
		}
	}
	return e.err()
}

// apply writes the document fields to the client.
func (d *clientDoc) apply(c *store.Client) {
	c.Name, c.FirstParty = d.Name, d.FirstParty
	c.RedirectURIs, c.PostLogoutRedirectURIs, c.AllowedOrigins = nz(d.RedirectURIs), nz(d.PostLogoutRedirectURIs), nz(d.AllowedOrigins)
	c.GrantTypes, c.Scopes = nz(d.GrantTypes), nz(d.Scopes)
	c.TokenEndpointAuthMethod, c.JWKS, c.IDTokenAlg, c.ThemeID = d.TokenEndpointAuthMethod, d.JWKS, d.IDTokenAlg, d.ThemeID
	c.ConsentPolicyVersion = d.ConsentPolicyVersion
	c.IOSAppIDs, c.AndroidApps = nz(d.IOSAppIDs), nzApps(d.AndroidApps)
	if !secretMethods[c.TokenEndpointAuthMethod] {
		// A secret stops when the client does not use it.
		c.SecretHash = nil
	}
}

type clientOut struct {
	ID                      string             `json:"id"`
	Name                    string             `json:"name"`
	Type                    string             `json:"type"`
	FirstParty              bool               `json:"first_party"`
	RedirectURIs            []string           `json:"redirect_uris"`
	PostLogoutRedirectURIs  []string           `json:"post_logout_redirect_uris"`
	AllowedOrigins          []string           `json:"allowed_origins"`
	GrantTypes              []string           `json:"grant_types"`
	Scopes                  []string           `json:"scopes"`
	TokenEndpointAuthMethod string             `json:"token_endpoint_auth_method"`
	JWKS                    json.RawMessage    `json:"jwks"`
	IDTokenAlg              string             `json:"id_token_signed_response_alg"`
	ThemeID                 *string            `json:"theme_id"`
	ConsentPolicyVersion    string             `json:"consent_policy_version"`
	IOSAppIDs               []string           `json:"ios_app_ids"`
	AndroidApps             []store.AndroidApp `json:"android_apps"`
	CreatedAt               time.Time          `json:"created_at"`
	UpdatedAt               time.Time          `json:"updated_at"`
	ClientSecret            string             `json:"client_secret,omitempty"`
}

func clientView(c *store.Client) clientOut {
	typ := "confidential"
	if c.Public() {
		typ = "public"
	}
	jwks := c.JWKS
	if len(jwks) == 0 {
		jwks = json.RawMessage("null")
	}
	return clientOut{
		ID: c.ID, Name: c.Name, Type: typ, FirstParty: c.FirstParty, RedirectURIs: nz(c.RedirectURIs),
		PostLogoutRedirectURIs: nz(c.PostLogoutRedirectURIs), AllowedOrigins: nz(c.AllowedOrigins),
		GrantTypes: nz(c.GrantTypes), Scopes: nz(c.Scopes), TokenEndpointAuthMethod: c.TokenEndpointAuthMethod,
		JWKS: jwks, IDTokenAlg: c.IDTokenAlg, ThemeID: c.ThemeID, ConsentPolicyVersion: c.ConsentPolicyVersion,
		IOSAppIDs: nz(c.IOSAppIDs), AndroidApps: nzApps(c.AndroidApps),
		CreatedAt: utc(c.CreatedAt), UpdatedAt: utc(c.UpdatedAt),
	}
}

func newClientSecret() (secret, hash string) {
	secret = "cs_" + id.Secret(32)
	return secret, id.HashString(secret)
}

func (a *API) listClients(w http.ResponseWriter, r *http.Request) {
	p, err := page(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	cs, next, err := a.d.Store.Q().ListClients(r.Context(), tenantFrom(r.Context()).ID, p)
	if err != nil {
		fail(w, r, err)
		return
	}
	out := make([]clientOut, 0, len(cs))
	for _, c := range cs {
		out = append(out, clientView(c))
	}
	httpx.WriteJSON(w, http.StatusOK, listOf(out, next))
}

func (a *API) createClient(w http.ResponseWriter, r *http.Request) {
	raw, err := readObject(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	d := clientDoc{
		GrantTypes: []string{"authorization_code", "refresh_token"},
		Scopes:     []string{"openid", "profile", "email", "offline_access"},
		IDTokenAlg: "RS256",
	}
	if err := decodeInto(raw, &d); err != nil {
		fail(w, r, err)
		return
	}
	if d.GrantTypes == nil {
		d.GrantTypes = []string{"authorization_code", "refresh_token"}
	}
	if d.Scopes == nil {
		d.Scopes = []string{"openid", "profile", "email", "offline_access"}
	}
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	c := &store.Client{TenantID: tid, ID: d.ID}
	var secret string
	err = a.d.Store.Tx(ctx, func(q *store.Q) error {
		if err := d.validate(ctx, q, tid, true); err != nil {
			return err
		}
		if c.ID == "" {
			c.ID = id.New(id.Client)
		}
		d.apply(c)
		if secretMethods[c.TokenEndpointAuthMethod] {
			var hash string
			secret, hash = newClientSecret()
			c.SecretHash = &hash
		}
		if err := q.CreateClient(ctx, c); err != nil {
			return err
		}
		return audit.Write(ctx, q, tid, audit.Entry{Action: "client.created", TargetType: "client", TargetID: c.ID})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	a.invalidateTenants()
	out := clientView(c)
	out.ClientSecret = secret
	writeTagged(w, http.StatusCreated, c.Version, out)
}

func (a *API) getClient(w http.ResponseWriter, r *http.Request) {
	c, err := a.d.Store.Q().GetClient(r.Context(), tenantFrom(r.Context()).ID, chi.URLParam(r, "client_id"))
	if err != nil {
		fail(w, r, err)
		return
	}
	writeTagged(w, http.StatusOK, c.Version, clientView(c))
}

func (a *API) updateClient(w http.ResponseWriter, r *http.Request) {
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
	// methodSent tells if the request body has the member
	// token_endpoint_auth_method, also with the value of the client.
	var members map[string]json.RawMessage
	if err := json.Unmarshal(patch, &members); err != nil {
		fail(w, r, httpx.E(httpx.ErrInvalidRequest, "the body is not valid JSON"))
		return
	}
	_, methodSent := members["token_endpoint_auth_method"]
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	var c *store.Client
	var secret string
	err = a.d.Store.Tx(ctx, func(q *store.Q) error {
		// The exclusive lock of the tokens of the client, before the writes. An issue
		// of tokens that started before the change ends first. Thus the revocation
		// below sees its refresh token. An issue after the change sees the change.
		if err := q.LockClientTokens(ctx, tid, chi.URLParam(r, "client_id")); err != nil {
			return err
		}
		cur, err := q.GetClient(ctx, tid, chi.URLParam(r, "client_id"))
		if err != nil {
			return err
		}
		if err := checkMatch(match, cur.Version); err != nil {
			return err
		}
		merged, err := mergePatch(clientDocOf(cur), patch)
		if err != nil {
			return err
		}
		var d clientDoc
		if err := decodeInto(merged, &d); err != nil {
			return err
		}
		if err := d.validate(ctx, q, tid, false); err != nil {
			return err
		}
		c = cur
		version, wasFirstParty, hadRefresh := cur.Version, cur.FirstParty, cur.HasGrant("refresh_token")
		fromMethod, hadSecret := cur.TokenEndpointAuthMethod, cur.SecretHash != nil
		fromRedirects, fromScopes := slices.Clone(cur.RedirectURIs), cur.KeepScopes(cur.Scopes)
		d.apply(c)
		// The secret: a request can send token_endpoint_auth_method with a secret
		// method. It makes a new secret if the client comes from a method without a
		// secret, or if the client has no stored secret. The response gives the
		// secret one time. A change between two secret methods keeps the stored
		// secret. A request without the member changes nothing about the secret: a
		// client without a secret uses the secret rotation. apply removed the secret
		// for a method without a secret. The audit event records the change of the
		// method and the action on the secret, never the secret.
		details := map[string]any{}
		toMethod := c.TokenEndpointAuthMethod
		if toMethod != fromMethod {
			details["method_from"], details["method_to"] = fromMethod, toMethod
		}
		switch {
		case methodSent && secretMethods[toMethod] && (!secretMethods[fromMethod] || !hadSecret):
			var hash string
			secret, hash = newClientSecret()
			c.SecretHash = &hash
			details["secret"] = "created"
		case !secretMethods[toMethod] && hadSecret:
			details["secret"] = "deleted"
		}
		if err := q.UpdateClient(ctx, c, version); err != nil {
			return err
		}
		// A removed redirect URI also removes the codes of the client for that URI
		// that the client did not exchange. The refresh tokens stay: they do not use
		// the redirect URI. The audit event records the count if it is more than 0.
		var removed []string
		for _, u := range fromRedirects {
			if !slices.Contains(c.RedirectURIs, u) {
				removed = append(removed, u)
			}
		}
		if len(removed) > 0 {
			n, err := q.DeleteClientCodes(ctx, tid, c.ID, removed)
			if err != nil {
				return err
			}
			if n > 0 {
				details["codes_removed"] = n
			}
		}
		// Some changes revoke the refresh tokens and the auth requests of the client.
		// The audit event records the causes and the count of the revoked tokens.
		//   - public_client: the client becomes a public client. Its tokens were
		//     issued with client authentication, and a public client uses them
		//     without client authentication.
		//   - first_party_removed: the client got its tokens without the consent
		//     step.
		//   - refresh_token_grant_removed: the client cannot use refresh tokens. It
		//     lost the grant refresh_token, or it lost the scope offline_access. For
		//     the scope only, the codes stay: the change of the scopes removes
		//     offline_access from them.
		var causes []string
		allTokens := false
		if fromMethod != "none" && toMethod == "none" {
			causes, allTokens = append(causes, "public_client"), true
		}
		if wasFirstParty && !c.FirstParty {
			causes, allTokens = append(causes, "first_party_removed"), true
		}
		toScopes := c.KeepScopes(c.Scopes)
		switch {
		case hadRefresh && !c.HasGrant("refresh_token"):
			causes, allTokens = append(causes, "refresh_token_grant_removed"), true
		case slices.Contains(fromScopes, "offline_access") && !slices.Contains(toScopes, "offline_access"):
			causes = append(causes, "refresh_token_grant_removed")
		}
		if len(causes) > 0 {
			revoke := q.RevokeRefreshTokensOfClient
			if allTokens {
				revoke = q.RevokeClientTokens
			}
			n, err := revoke(ctx, tid, c.ID, time.Now().UTC())
			if err != nil {
				return err
			}
			details["tokens_revoked"], details["revoke_causes"] = n, causes
		}
		if err := applyScopeChange(ctx, q, tid, c.ID, fromScopes, toScopes, details); err != nil {
			return err
		}
		return audit.Write(ctx, q, tid, audit.Entry{Action: "client.updated", TargetType: "client", TargetID: c.ID, Details: details})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	a.invalidateTenants()
	out := clientView(c)
	out.ClientSecret = secret
	writeTagged(w, http.StatusOK, c.Version, out)
}

// applyScopeChange applies a change of the scopes of the client cid to the stored
// grants of the client, in the transaction of q. These are the scopes that the
// client can get (Client.KeepScopes). from and to are these scopes before and after
// the update of the client. Call it after the update and after a revoke of the
// tokens of the client.
//
// The drop set has each scope that the client lost and each scope that the client
// got. While the client does not have a scope, no grant can hold it correctly. A
// grant gets only the scopes that the client has at that time. Thus a grant that
// holds a scope that the client gets again comes from before a removal. The active
// refresh tokens, the codes (pending and used) and the active consents of the client
// lose the drop set:
//   - A refresh after the change gives the smaller set. The token endpoint applies
//     the same rule each time that it uses a stored grant.
//   - A consent without scopes is revoked. This does not revoke tokens: the change
//     of the tokens applies. For a client without the first-party flag, the next
//     authorization request with a scope of the drop set shows the consent step.
//
// The function writes four counts to details, each only if it is more than 0:
// tokens_scope_reduced, codes_scope_reduced, consents_reduced (the consents that
// keep a scope) and consents_revoked.
func applyScopeChange(ctx context.Context, q *store.Q, tid, cid string, from, to []string, details map[string]any) error {
	var drop []string
	for _, s := range from {
		if !slices.Contains(to, s) {
			drop = append(drop, s)
		}
	}
	for _, s := range to {
		if !slices.Contains(from, s) {
			drop = append(drop, s)
		}
	}
	if len(drop) == 0 {
		return nil
	}
	n, err := q.RemoveRefreshTokenScopes(ctx, tid, cid, drop)
	if err != nil {
		return err
	}
	if n > 0 {
		details["tokens_scope_reduced"] = n
	}
	if n, err = q.RemoveCodeScopes(ctx, tid, cid, drop); err != nil {
		return err
	}
	if n > 0 {
		details["codes_scope_reduced"] = n
	}
	reduced, revoked, err := q.RemoveConsentScopes(ctx, tid, cid, drop)
	if err != nil {
		return err
	}
	if reduced > 0 {
		details["consents_reduced"] = reduced
	}
	if revoked > 0 {
		details["consents_revoked"] = revoked
	}
	return nil
}

func (a *API) deleteClient(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	cid := chi.URLParam(r, "client_id")
	err := a.d.Store.Tx(ctx, func(q *store.Q) error {
		// The lock of updateClient.
		if err := q.LockClientTokens(ctx, tid, cid); err != nil {
			return err
		}
		if err := q.DeleteClient(ctx, tid, cid); err != nil {
			return err
		}
		// A new client with the same ID must not get the tokens of the deleted client.
		if _, err := q.RevokeClientTokens(ctx, tid, cid, time.Now().UTC()); err != nil {
			return err
		}
		return audit.Write(ctx, q, tid, audit.Entry{Action: "client.deleted", TargetType: "client", TargetID: cid})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	a.invalidateTenants()
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) rotateClientSecret(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	var c *store.Client
	var secret string
	err := a.d.Store.Tx(ctx, func(q *store.Q) error {
		// The lock of updateClient. A token request with the replaced secret that
		// started before the rotation ends first. A request after it gets
		// invalid_client.
		if err := q.LockClientTokens(ctx, tid, chi.URLParam(r, "client_id")); err != nil {
			return err
		}
		cur, err := q.GetClient(ctx, tid, chi.URLParam(r, "client_id"))
		if err != nil {
			return err
		}
		if !secretMethods[cur.TokenEndpointAuthMethod] {
			return httpx.E(httpx.ErrConflict, "only a client with client_secret_basic or client_secret_post has a secret")
		}
		var hash string
		secret, hash = newClientSecret()
		cur.SecretHash = &hash
		if err := q.UpdateClient(ctx, cur, cur.Version); err != nil {
			return err
		}
		c = cur
		return audit.Write(ctx, q, tid, audit.Entry{Action: "client.secret_rotated", TargetType: "client", TargetID: c.ID})
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	out := clientView(c)
	out.ClientSecret = secret
	writeTagged(w, http.StatusOK, c.Version, out)
}
