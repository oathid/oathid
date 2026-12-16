package tenant

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"github.com/oathid/oathid/internal/store"
)

// AndroidOriginPrefix is the prefix of the WebAuthn origin of an Android app. The
// rest is the base64url form, without padding, of the SHA-256 fingerprint of the
// signing certificate.
const AndroidOriginPrefix = "android:apk-key-hash:"

// NativeApps are the native apps of the first-party clients of a tenant (issue
// #156). A client without the first-party flag has no native apps.
type NativeApps struct {
	// IOSAppIDs are the app IDs of the iOS apps, sorted, without duplicates.
	IOSAppIDs []string
	// Android are the Android apps, sorted by package name. Each package has the
	// fingerprints of all its clients, sorted, without duplicates.
	Android []store.AndroidApp
}

type cachedApps struct {
	apps NativeApps
	at   time.Time
}

// AndroidOrigin returns the WebAuthn origin of an Android app with the SHA-256
// fingerprint of its signing certificate ("AB:CD:...", 32 bytes). It returns an
// empty string for a fingerprint that is not valid.
func AndroidOrigin(fingerprint string) string {
	raw, err := hex.DecodeString(strings.ReplaceAll(fingerprint, ":", ""))
	if err != nil || len(raw) != 32 {
		return ""
	}
	return AndroidOriginPrefix + base64.RawURLEncoding.EncodeToString(raw)
}

// AndroidOrigins returns the WebAuthn origin of each signing certificate of the
// Android apps, sorted, without duplicates.
func (n NativeApps) AndroidOrigins() []string {
	var out []string
	for _, a := range n.Android {
		for _, f := range a.SHA256CertFingerprints {
			if o := AndroidOrigin(f); o != "" {
				out = append(out, o)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// nativeAppsOf merges the native apps of the clients.
func nativeAppsOf(clients []*store.Client) NativeApps {
	ios := []string{}
	byPackage := map[string][]string{}
	for _, c := range clients {
		if !c.FirstParty {
			continue
		}
		ios = append(ios, c.IOSAppIDs...)
		for _, a := range c.AndroidApps {
			for _, f := range a.SHA256CertFingerprints {
				byPackage[a.PackageName] = append(byPackage[a.PackageName], strings.ToUpper(f))
			}
		}
	}
	slices.Sort(ios)
	out := NativeApps{IOSAppIDs: slices.Compact(ios), Android: []store.AndroidApp{}}
	for name, fps := range byPackage {
		slices.Sort(fps)
		out.Android = append(out.Android, store.AndroidApp{PackageName: name, SHA256CertFingerprints: slices.Compact(fps)})
	}
	slices.SortFunc(out.Android, func(a, b store.AndroidApp) int { return strings.Compare(a.PackageName, b.PackageName) })
	return out
}

// NativeApps returns the native apps of the first-party clients of the tenant. It
// keeps the result for a short time, as the allowed origins. A nil resolver gives
// no apps.
func (r *Resolver) NativeApps(ctx context.Context, t *store.Tenant) (NativeApps, error) {
	if r == nil || r.Store == nil {
		return nativeAppsOf(nil), nil
	}
	now := r.clockTime()
	r.mu.Lock()
	c, ok := r.apps[t.ID]
	gen := r.gen
	r.mu.Unlock()
	if ok && now.Sub(c.at) < cacheTTL {
		return c.apps, nil
	}
	v, err := r.share(ctx, flightKey(gen, "apps:"+t.ID), func() (any, error) {
		r.loads.Add(1)
		lctx, cancel := loadContext(ctx)
		defer cancel()
		clients, err := r.Store.Q().ListNativeApps(lctx, t.ID)
		if err != nil {
			return nil, err
		}
		apps := nativeAppsOf(clients)
		runTestHook("apps.loaded")
		r.mu.Lock()
		if r.gen == gen {
			r.apps[t.ID] = cachedApps{apps: apps, at: now}
		}
		r.mu.Unlock()
		return apps, nil
	})
	if err != nil {
		return NativeApps{}, err
	}
	return v.(NativeApps), nil
}
