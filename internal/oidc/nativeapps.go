package oidc

import (
	"net/http"

	"github.com/oathid/oathid/internal/httpx"
)

// The association files of passkeys in native apps (issue #156, SDK plan decision
// D-10). Apple and Google read them only at the root of the domain of the relying
// party: https://{domain}/.well-known/... A tenant with its own domain, or with the
// host of the issuer as the RP ID, gets its files there. The files contain the apps
// of the first-party clients of the tenant.
const (
	pathAppleAssociation = "/.well-known/apple-app-site-association"
	pathAssetLinks       = "/.well-known/assetlinks.json"
)

// associationMaxAge is the cache time of the association files, in seconds. A
// change of a client gets to the files after the cache time of the tenant resolver.
const associationMaxAge = "300"

// relationGetLoginCreds lets the Android app use the credentials of the domain.
const relationGetLoginCreds = "delegate_permission/common.get_login_creds"

// appleAssociation is the apple-app-site-association file with the webcredentials
// service.
type appleAssociation struct {
	WebCredentials struct {
		Apps []string `json:"apps"`
	} `json:"webcredentials"`
}

// assetStatement is one statement of assetlinks.json (Digital Asset Links).
type assetStatement struct {
	Relation []string    `json:"relation"`
	Target   assetTarget `json:"target"`
}

type assetTarget struct {
	Namespace              string   `json:"namespace"`
	PackageName            string   `json:"package_name"`
	SHA256CertFingerprints []string `json:"sha256_cert_fingerprints"`
}

// writeAssociation writes an association file: status 200 with application/json,
// and a public cache time. A file of a tenant without native apps has an empty
// list.
func writeAssociation(w http.ResponseWriter, v any) {
	w.Header().Set("Cache-Control", "public, max-age="+associationMaxAge)
	httpx.WriteJSON(w, http.StatusOK, v)
}

// appleAppSiteAssociation serves the file that associates the iOS apps of the
// tenant with its domain for passkeys.
func (p *Provider) appleAppSiteAssociation(w http.ResponseWriter, r *http.Request) {
	t := tenantOf(w, r)
	if t == nil {
		return
	}
	apps, err := p.d.Tenants.NativeApps(r.Context(), t)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	var doc appleAssociation
	doc.WebCredentials.Apps = apps.IOSAppIDs
	writeAssociation(w, doc)
}

// assetLinks serves the file that associates the Android apps of the tenant with
// its domain for passkeys.
func (p *Provider) assetLinks(w http.ResponseWriter, r *http.Request) {
	t := tenantOf(w, r)
	if t == nil {
		return
	}
	apps, err := p.d.Tenants.NativeApps(r.Context(), t)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	out := make([]assetStatement, 0, len(apps.Android))
	for _, a := range apps.Android {
		out = append(out, assetStatement{
			Relation: []string{relationGetLoginCreds},
			Target:   assetTarget{Namespace: "android_app", PackageName: a.PackageName, SHA256CertFingerprints: a.SHA256CertFingerprints},
		})
	}
	writeAssociation(w, out)
}
