package device_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/device"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
)

// TestCookieAttributes makes sure of the name and the attributes of the device cookie.
// The tenant cookie rules apply: the "__Host-" prefix and Secure with an https
// issuer, and the slug of a tenant without a domain or with the "/t/{slug}" path.
// The other attributes are HttpOnly, SameSite=Lax, Path=/ and a lifetime of 365
// days.
func TestCookieAttributes(t *testing.T) {
	cases := []struct {
		domain, issuer, name string
		secure               bool
	}{
		{"id.example.com", "https://id.example.com", "__Host-oathid_device", true},
		{"", "https://id.example.com/t/acme", "__Host-oathid_device_acme", true},
		{"localhost:8000", "http://localhost:8000", "oathid_device", false},
		// A tenant without a domain can operate on a shared host: the slug.
		{"", "http://localhost:8000", "oathid_device_acme", false},
	}
	for _, c := range cases {
		ten := &store.Tenant{Slug: "acme", Issuer: c.issuer}
		if c.domain != "" {
			ten.Domain = &c.domain
		}
		w := httptest.NewRecorder()
		device.SetCookie(w, ten, "dvc_1.secret", time.Now().Add(device.Lifetime))
		cookies := w.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("%s: cookies %v", c.issuer, cookies)
		}
		ck := cookies[0]
		if ck.Name != c.name || ck.Secure != c.secure || !ck.HttpOnly || ck.SameSite != http.SameSiteLaxMode || ck.Path != "/" ||
			ck.Domain != "" || ck.MaxAge < 364*24*3600 || ck.MaxAge > 365*24*3600 {
			t.Fatalf("%s: cookie %+v", c.issuer, ck)
		}
		w = httptest.NewRecorder()
		device.ClearCookie(w, ten)
		if ck := w.Result().Cookies()[0]; ck.Name != c.name || ck.MaxAge >= 0 || ck.Value != "" {
			t.Fatalf("%s: clear %+v", c.issuer, ck)
		}
	}
}

// TestIssueLimit makes sure that an identity has at most MaxActive active devices. A
// new device revokes the device with the oldest last use. The audit event is
// device.revoked with the cause device_limit.
func TestIssueLimit(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	q := s.Q()
	ten := &store.Tenant{ID: "ten_lim", Slug: "lim", Name: "Lim", Issuer: "https://lim.example.com", UIURL: "https://lim.example.com/ui"}
	if err := q.CreateTenant(ctx, ten); err != nil {
		t.Fatal(err)
	}
	if err := q.CreateIdentity(ctx, &store.Identity{TenantID: ten.ID, ID: "idn_lim", SchemaID: store.DefaultSchemaID,
		State: "active", Traits: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/", nil)
	r.Header.Set("User-Agent", strings.Repeat("€", 300))
	now := time.Now().UTC().Add(-time.Hour)
	var first *store.Device
	for i := 0; i <= device.MaxActive; i++ {
		d, value, err := device.Issue(ctx, q, r, ten, "idn_lim", now.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(value, d.ID+".") || len(value) < len(d.ID)+40 {
			t.Fatalf("cookie value %q", value)
		}
		if i == 0 {
			first = d
			if d.UserAgent == nil || len(*d.UserAgent) > 512 {
				t.Fatalf("user agent %v", d.UserAgent)
			}
		}
	}
	list, _, err := q.ListDevices(ctx, ten.ID, "idn_lim", time.Now(), store.Page{Limit: 200})
	if err != nil || len(list) != device.MaxActive {
		t.Fatalf("active devices %d %v", len(list), err)
	}
	got, err := q.GetDevice(ctx, ten.ID, first.ID)
	if err != nil || got.RevokedAt == nil {
		t.Fatalf("oldest device %+v %v", got, err)
	}
	evs, _, err := q.ListAuditEvents(ctx, ten.ID, store.AuditFilter{Action: device.AuditRevoked}, store.Page{Limit: 10})
	if err != nil || len(evs) != 1 || evs[0].TargetID == nil || *evs[0].TargetID != first.ID ||
		!strings.Contains(strings.ReplaceAll(string(evs[0].Details), " ", ""), `"cause":"device_limit"`) {
		t.Fatalf("audit events %+v %v", evs, err)
	}
	// A new device stays active also if the clock of this process is behind the
	// times when the other devices were used last.
	d, _, err := device.Issue(ctx, q, r, ten, "idn_lim", now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := q.GetDevice(ctx, ten.ID, d.ID); err != nil || got.RevokedAt != nil {
		t.Fatalf("new device with an earlier clock %+v %v", got, err)
	}
	list, _, err = q.ListDevices(ctx, ten.ID, "idn_lim", time.Now(), store.Page{Limit: 200})
	if err != nil || len(list) != device.MaxActive {
		t.Fatalf("active devices %d %v", len(list), err)
	}

	// Parallel sign-ins keep the limit.
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- s.Tx(ctx, func(q *store.Q) error {
				_, _, err := device.Issue(ctx, q, r, ten, "idn_lim", time.Now().UTC())
				return err
			})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	list, _, err = q.ListDevices(ctx, ten.ID, "idn_lim", time.Now(), store.Page{Limit: 200})
	if err != nil || len(list) != device.MaxActive {
		t.Fatalf("active devices after parallel sign-ins %d %v", len(list), err)
	}
}
