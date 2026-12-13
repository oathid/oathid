package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/tenant"
)

// TestListsDoNotDependOnCollation runs the list endpoints of the Admin API on
// databases with a linguistic default collation (ICU and glibc). Customers run
// OathID on their own PostgreSQL with each collation. The lists must give the IDs in
// byte order ("C"), and the cursor pages must give each item one time.
func TestListsDoNotDependOnCollation(t *testing.T) {
	for _, collation := range []string{storetest.CollationICU, storetest.CollationGlibc} {
		t.Run(collation, func(t *testing.T) {
			s := storetest.NewWithCollation(t, collation)
			ctx := context.Background()
			km := keys.NewManager(s, storetest.MasterKey(t))
			if err := tenant.SeedDev(ctx, s, km, devKey); err != nil {
				t.Fatal(err)
			}
			app, err := New(config.Config{Role: config.RoleAll, SeedDev: true}, s, km)
			if err != nil {
				t.Fatal(err)
			}
			adm := httptest.NewServer(app.AdminHandler())
			defer adm.Close()
			e := &e2e{t: t, s: s, adm: adm, client: http.DefaultClient}
			tn, err := s.Q().GetTenantBySlug(ctx, tenant.DevSlug)
			if err != nil {
				t.Fatal(err)
			}
			auth := map[string]string{"Authorization": "Bearer " + devKey}
			base := adm.URL + "/admin/v1/tenants/" + tn.ID
			// IDs whose linguistic order differs from the byte order.
			want := []string{tenant.DevClientID}
			for _, id := range []string{"cli_Zeta", "cli_alpha", "cli_beta_2", "cli_beta2", "cli_Beta"} {
				body := map[string]any{"id": id, "name": id, "token_endpoint_auth_method": "client_secret_basic",
					"grant_types": []string{"client_credentials"}}
				if st := e.jsonDo("POST", base+"/clients", body, map[string]string{"Authorization": auth["Authorization"]}, nil); st != http.StatusCreated {
					t.Fatalf("create %s: status %d", id, st)
				}
				want = append(want, id)
			}
			sort.Strings(want)

			got := pageAll(t, e, base+"/clients", auth)
			if !slices.Equal(got, want) {
				t.Fatalf("clients in the order %v, want the byte order %v", got, want)
			}
			// The newest-first audit list gives each event one time.
			events := pageAll(t, e, base+"/audit-events", auth)
			if len(events) < len(want)-1 {
				t.Fatalf("audit events %d, want at least %d", len(events), len(want)-1)
			}
			for i := 1; i < len(events); i++ {
				if events[i-1] <= events[i] {
					t.Fatalf("audit events not newest first in byte order: %v", events)
				}
			}
		})
	}
}

// pageAll reads a list with limit=1 and the cursors, and returns the IDs.
func pageAll(t *testing.T, e *e2e, u string, hdr map[string]string) []string {
	t.Helper()
	var ids []string
	cursor := ""
	for i := 0; i < 100; i++ {
		q := url.Values{"limit": {"1"}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		var page struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
			NextCursor *string `json:"next_cursor"`
		}
		sep := "?"
		if strings.Contains(u, "?") {
			sep = "&"
		}
		if st := e.jsonDo("GET", u+sep+q.Encode(), nil, hdr, &page); st != http.StatusOK {
			t.Fatalf("GET %s: status %d", u, st)
		}
		for _, d := range page.Data {
			ids = append(ids, d.ID)
		}
		if page.NextCursor == nil {
			return ids
		}
		cursor = *page.NextCursor
	}
	t.Fatalf("more than 100 pages: %v", ids)
	return nil
}
