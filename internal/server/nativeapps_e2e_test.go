package server

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"testing"

	"github.com/oathid/oathid/internal/store"
)

const (
	fpOne = "14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5"
	fpTwo = "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F"
)

// association reads an association file and makes sure of the transport rules of
// Apple and Google: status 200, the media type application/json, no redirect.
func (e *e2e) association(path string, out any) {
	e.t.Helper()
	resp, body := e.do("GET", e.pub.URL+path, nil, nil)
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("%s: status %d: %s", path, resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		e.t.Fatalf("%s: Content-Type %q", path, ct)
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		e.t.Fatalf("%s: Location %q", path, loc)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "public, max-age=300" {
		e.t.Fatalf("%s: Cache-Control %q", path, cc)
	}
	if err := json.Unmarshal(body, out); err != nil {
		e.t.Fatalf("%s: %v: %s", path, err, body)
	}
}

type aasa struct {
	WebCredentials struct {
		Apps []string `json:"apps"`
	} `json:"webcredentials"`
}

type statement struct {
	Relation []string `json:"relation"`
	Target   struct {
		Namespace    string   `json:"namespace"`
		PackageName  string   `json:"package_name"`
		Fingerprints []string `json:"sha256_cert_fingerprints"`
	} `json:"target"`
}

// TestAssociationFiles makes sure that the server serves the association files of
// passkeys in native apps from the native apps of the first-party clients (issue
// #156): with no client, with one client and with many clients.
func TestAssociationFiles(t *testing.T) {
	e := newE2E(t)
	ctx := context.Background()

	// No client with a native app: two empty lists.
	var a aasa
	e.association("/.well-known/apple-app-site-association", &a)
	if a.WebCredentials.Apps == nil || len(a.WebCredentials.Apps) != 0 {
		t.Fatalf("aasa without apps: %+v", a)
	}
	var links []statement
	e.association("/.well-known/assetlinks.json", &links)
	if links == nil || len(links) != 0 {
		t.Fatalf("assetlinks without apps: %+v", links)
	}

	// One client, through the Admin API.
	clients := e.adm.URL + "/admin/v1/tenants/" + e.tn.ID + "/clients"
	auth := map[string]string{"Authorization": "Bearer " + devKey}
	if st := e.jsonDo("POST", clients, map[string]any{
		"id": "cli_mobile", "name": "Mobile", "token_endpoint_auth_method": "none", "first_party": true,
		"ios_app_ids":  []string{"ABCDE12345.com.example.app"},
		"android_apps": []map[string]any{{"package_name": "com.example.app", "sha256_cert_fingerprints": []string{fpOne}}},
	}, auth, nil); st != http.StatusCreated {
		t.Fatalf("create client: %d", st)
	}
	e.association("/.well-known/apple-app-site-association", &a)
	if !reflect.DeepEqual(a.WebCredentials.Apps, []string{"ABCDE12345.com.example.app"}) {
		t.Fatalf("aasa with one client: %+v", a)
	}
	e.association("/.well-known/assetlinks.json", &links)
	if len(links) != 1 || !reflect.DeepEqual(links[0].Relation, []string{"delegate_permission/common.get_login_creds"}) ||
		links[0].Target.Namespace != "android_app" || links[0].Target.PackageName != "com.example.app" ||
		!reflect.DeepEqual(links[0].Target.Fingerprints, []string{fpOne}) {
		t.Fatalf("assetlinks with one client: %+v", links)
	}

	// Many clients. A second first-party client shares the Android package with a
	// new certificate. A client without the first-party flag is not in the files,
	// also if its row has apps (the Admin API refuses them).
	if st := e.jsonDo("POST", clients, map[string]any{
		"id": "cli_tablet", "name": "Tablet", "token_endpoint_auth_method": "none", "first_party": true,
		"ios_app_ids": []string{"ABCDE12345.com.example.tablet", "ABCDE12345.com.example.app"},
		"android_apps": []map[string]any{
			{"package_name": "com.example.app", "sha256_cert_fingerprints": []string{fpTwo}},
			{"package_name": "com.example.tablet", "sha256_cert_fingerprints": []string{fpOne}},
		},
	}, auth, nil); st != http.StatusCreated {
		t.Fatalf("create client: %d", st)
	}
	if err := e.s.Q().CreateClient(ctx, &store.Client{TenantID: e.tn.ID, ID: "cli_partner", Name: "Partner",
		TokenEndpointAuthMethod: "none", IOSAppIDs: []string{"ZZZZZ99999.com.partner.app"},
		AndroidApps: []store.AndroidApp{{PackageName: "com.partner.app", SHA256CertFingerprints: []string{fpOne}}}}); err != nil {
		t.Fatal(err)
	}
	e.association("/.well-known/apple-app-site-association", &a)
	if !reflect.DeepEqual(a.WebCredentials.Apps, []string{"ABCDE12345.com.example.app", "ABCDE12345.com.example.tablet"}) {
		t.Fatalf("aasa with many clients: %+v", a)
	}
	e.association("/.well-known/assetlinks.json", &links)
	if len(links) != 2 || links[0].Target.PackageName != "com.example.app" || links[1].Target.PackageName != "com.example.tablet" ||
		!reflect.DeepEqual(links[0].Target.Fingerprints, []string{fpTwo, fpOne}) {
		t.Fatalf("assetlinks with many clients: %+v", links)
	}

	// A request with a query gets the same file.
	resp, _ := e.do("GET", e.pub.URL+"/.well-known/assetlinks.json?x=1", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("query: status %d", resp.StatusCode)
	}
}
