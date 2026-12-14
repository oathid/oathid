// Package device keeps the known devices of identities (issue #142, record 0027,
// item 8). After each sign-in in browser mode, OathID sets a device cookie for the
// identity. Some flow submits have a valid device cookie of the identity of the code
// address. These submits use the counters of the device for the email codes. They
// do not use the shared counters of the identifier.
//
// The cookie value is the device ID and a random secret of 256 bits. The store keeps
// only the SHA-256 hash of the secret. Never write the cookie value, the secret or
// the device ID to a log or a metric label.
package device

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/telemetry"
	"github.com/oathid/oathid/internal/tenant"
)

// CookieBase is the base name of the device cookie.
const CookieBase = "oathid_device"

// The limits of the devices.
const (
	// Lifetime is the time from the last sign-in on a device to its end.
	Lifetime = 365 * 24 * time.Hour
	// MaxActive is the maximum number of active devices of an identity. A new
	// device revokes the devices with the oldest last use beyond this number.
	MaxActive = 50
	// secretBytes is the number of random bytes of the secret of a cookie.
	secretBytes = 32
	// maxCookie is the maximum length of a cookie value that OathID examines.
	maxCookie = 200
	// maxUserAgent is the maximum length of the stored user agent.
	maxUserAgent = 512
	// touchInterval is the minimum time between two writes of the last use.
	touchInterval = time.Minute
)

// The results of a check of a device cookie. They are the values of the label
// result of the metric oathid_device_cookie_checks_total.
const (
	ResultValid    = "valid"
	ResultInvalid  = "invalid"
	ResultRevoked  = "revoked"
	ResultExpired  = "expired"
	ResultMismatch = "mismatch"
)

// The causes of a revocation, in details.cause of the audit event device.revoked.
const (
	// CausePerson is a revocation by the person (DELETE /v1/devices/{device_id}).
	CausePerson = "person"
	// CauseLimit is a revocation because the identity has more than MaxActive
	// devices.
	CauseLimit = "device_limit"
	// CauseReplaced is a revocation because a different identity signed in with the
	// browser. The browser then has the device cookie of that identity, thus no
	// browser has the cookie of the revoked device.
	CauseReplaced = "replaced"
)

// AuditRevoked is the action of the audit event of a revocation.
const AuditRevoked = "device.revoked"

// cookieValue returns the cookie value of a device.
func cookieValue(deviceID, secret string) string { return deviceID + "." + secret }

// parse splits a cookie value into the device ID and the secret.
func parse(v string) (string, string, bool) {
	if len(v) > maxCookie {
		return "", "", false
	}
	deviceID, secret, ok := strings.Cut(v, ".")
	if !ok || !id.HasPrefix(deviceID, id.Device) || secret == "" {
		return "", "", false
	}
	return deviceID, secret, true
}

// Cookie returns the value of the device cookie of the request, or "".
func Cookie(r *http.Request, t *store.Tenant) string {
	c, err := r.Cookie(tenant.CookieName(t, CookieBase))
	if err != nil {
		return ""
	}
	return c.Value
}

// CookieID returns the device ID of the device cookie of the request, or "". It does
// not examine the secret.
func CookieID(r *http.Request, t *store.Tenant) string {
	deviceID, _, ok := parse(Cookie(r, t))
	if !ok {
		return ""
	}
	return deviceID
}

// Lookup examines the device cookie of the request. If the cookie is valid, Lookup
// returns the device and ResultValid. A valid cookie has the correct syntax, its
// device exists, its secret matches, and the device is not revoked and not expired.
// Else Lookup returns nil and the result. Without a device cookie, it returns nil
// and "".
func Lookup(ctx context.Context, q *store.Q, r *http.Request, t *store.Tenant, now time.Time) (*store.Device, string, error) {
	raw := Cookie(r, t)
	if raw == "" {
		return nil, "", nil
	}
	deviceID, secret, ok := parse(raw)
	if !ok {
		return nil, ResultInvalid, nil
	}
	d, err := q.GetDevice(ctx, t.ID, deviceID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ResultInvalid, nil
	}
	if err != nil {
		return nil, "", err
	}
	if subtle.ConstantTimeCompare(id.Hash(secret), d.SecretHash) != 1 {
		return nil, ResultInvalid, nil
	}
	if d.RevokedAt != nil {
		return nil, ResultRevoked, nil
	}
	if !d.ExpiresAt.After(now) {
		return nil, ResultExpired, nil
	}
	return d, ResultValid, nil
}

// ForIdentity returns the device of the device cookie of the request if the cookie
// is valid and belongs to the identity. Else it returns nil: the request then uses
// the shared counters. An empty identityID (an unknown address) never matches.
// ForIdentity counts each examined cookie in the metric. For a valid device, it
// records the time of the last use.
func ForIdentity(ctx context.Context, q *store.Q, r *http.Request, t *store.Tenant, identityID string, now time.Time) (*store.Device, error) {
	d, result, err := Lookup(ctx, q, r, t, now)
	if err != nil || result == "" {
		return nil, err
	}
	if d != nil && (identityID == "" || d.IdentityID != identityID) {
		d, result = nil, ResultMismatch
	}
	telemetry.DeviceCheck(result)
	if d == nil {
		return nil, nil
	}
	// The person sees when the device was used last. An error of this write does
	// not stop the submit.
	if now.Sub(d.LastUsedAt) >= touchInterval {
		if err := q.TouchDevice(ctx, t.ID, d.ID, now); err != nil {
			slog.WarnContext(ctx, "device: the time of the last use is not recorded", "tenant", t.ID, "err", err)
		}
	}
	return d, nil
}

// Issue gives the browser of the request a device cookie of the identity. If the
// request has a valid device cookie of the same identity, the device gets a new
// secret and a new end. Then a stolen copy of the previous cookie stops. Else Issue
// makes a new device, and it revokes the devices of the identity with the oldest last
// use beyond MaxActive. A valid device cookie of a different identity gets a
// revocation, because the new cookie replaces it in the browser.
//
// Issue returns the device and the cookie value. Call it in a transaction. Issue
// locks the devices of the identity until the transaction ends. Thus the limit of
// active devices applies also to parallel sign-ins. A parallel sign-in in the same
// browser sees the new secret, and it makes a new device. Thus the browser keeps a
// valid cookie in each sequence of the responses.
func Issue(ctx context.Context, q *store.Q, r *http.Request, t *store.Tenant, identityID string, now time.Time) (*store.Device, string, error) {
	if err := q.LockKey(ctx, "devices:"+t.ID+":"+identityID); err != nil {
		return nil, "", err
	}
	secret := id.Secret(secretBytes)
	ua := userAgent(r)
	cur, _, err := Lookup(ctx, q, r, t, now)
	if err != nil {
		return nil, "", err
	}
	if cur != nil && cur.IdentityID != identityID {
		if _, err := Revoke(ctx, q, t, cur, CauseReplaced, now); err != nil {
			return nil, "", err
		}
		cur = nil
	}
	if cur != nil {
		cur.SecretHash, cur.UserAgent, cur.LastUsedAt, cur.ExpiresAt = id.Hash(secret), ua, now, now.Add(Lifetime)
		err := q.RotateDevice(ctx, cur)
		if err == nil {
			return cur, cookieValue(cur.ID, secret), nil
		}
		// A revocation after the lookup gives a new device.
		if !errors.Is(err, store.ErrNotFound) {
			return nil, "", err
		}
	}
	d := &store.Device{
		TenantID: t.ID, ID: id.New(id.Device), IdentityID: identityID, SecretHash: id.Hash(secret), UserAgent: ua,
		CreatedAt: now, ExpiresAt: now.Add(Lifetime),
	}
	if err := q.CreateDevice(ctx, d); err != nil {
		return nil, "", err
	}
	revoked, err := q.RevokeExcessDevices(ctx, t.ID, identityID, d.ID, MaxActive, now)
	if err != nil {
		return nil, "", err
	}
	for _, deviceID := range revoked {
		if err := writeRevoked(ctx, q, t.ID, deviceID, identityID, CauseLimit); err != nil {
			return nil, "", err
		}
	}
	return d, cookieValue(d.ID, secret), nil
}

// Revoke revokes a device and writes the audit event device.revoked with the cause.
// It returns false if the device has a revocation before this call. Call it in a
// transaction.
func Revoke(ctx context.Context, q *store.Q, t *store.Tenant, d *store.Device, cause string, now time.Time) (bool, error) {
	ok, err := q.RevokeDevice(ctx, t.ID, d.ID, now)
	if err != nil || !ok {
		return false, err
	}
	return true, writeRevoked(ctx, q, t.ID, d.ID, d.IdentityID, cause)
}

// writeRevoked writes the audit event of a revocation. The actor comes from the
// context.
func writeRevoked(ctx context.Context, q *store.Q, tenantID, deviceID, identityID, cause string) error {
	return audit.Write(ctx, q, tenantID, audit.Entry{
		Action: AuditRevoked, TargetType: "device", TargetID: deviceID,
		Details: map[string]any{"identity_id": identityID, "cause": cause},
	})
}

// userAgent returns the user agent of the request for the store, or nil.
func userAgent(r *http.Request) *string {
	ua := r.UserAgent()
	if len(ua) > maxUserAgent {
		ua = ua[:maxUserAgent]
	}
	ua = strings.ToValidUTF8(ua, "")
	if ua == "" {
		return nil
	}
	return &ua
}

// SetCookie sets the device cookie with the value of Issue.
func SetCookie(w http.ResponseWriter, t *store.Tenant, value string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     tenant.CookieName(t, CookieBase),
		Value:    value,
		Path:     "/",
		Expires:  expires,
		MaxAge:   max(1, int(time.Until(expires)/time.Second)),
		HttpOnly: true,
		Secure:   tenant.Secure(t),
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearCookie removes the device cookie.
func ClearCookie(w http.ResponseWriter, t *store.Tenant) {
	http.SetCookie(w, &http.Cookie{
		Name:     tenant.CookieName(t, CookieBase),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   tenant.Secure(t),
		SameSite: http.SameSiteLaxMode,
	})
}
