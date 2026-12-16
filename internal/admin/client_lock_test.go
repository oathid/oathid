package admin_test

import (
	"context"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/store"
)

// TestClientWritesWaitForTokenIssues: a change, a rotation of the secret and a
// deletion of a client take the exclusive lock of the client before their writes.
// Thus each waits for a token issue of the client that holds the shared lock (the
// token endpoint). The issue cannot store a token after the change.
func TestClientWritesWaitForTokenIssues(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("clientlock")
	base := "/tenants/" + tid + "/clients"
	r := h.do("POST", base, h.owner, map[string]any{
		"name": "Backend", "token_endpoint_auth_method": "client_secret_basic", "first_party": true,
		"redirect_uris": []string{"https://app.example.com/cb"}, "grant_types": []string{"authorization_code", "refresh_token"},
	})
	h.expect(r, 201, "")
	cid := r.m(t)["id"].(string)

	for _, c := range []struct {
		name   string
		method string
		path   string
		body   any
		etag   bool
		status int
	}{
		{"update", "PATCH", base + "/" + cid, map[string]any{"name": "Backend 2"}, true, 200},
		{"secret rotation", "POST", base + "/" + cid + "/rotate-secret", nil, false, 200},
		{"deletion", "DELETE", base + "/" + cid, nil, false, 204},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			locked, release, held := make(chan error, 1), make(chan struct{}), make(chan error, 1)
			go func() {
				held <- h.s.Tx(ctx, func(q *store.Q) error {
					err := q.LockClientTokensShared(ctx, tid, cid)
					locked <- err
					<-release
					return err
				})
			}()
			if err := <-locked; err != nil {
				t.Fatal(err)
			}
			var headers []string
			if c.etag {
				g := h.do("GET", base+"/"+cid, h.owner, nil)
				headers = []string{"If-Match", g.header.Get("ETag")}
			}
			done := make(chan resp, 1)
			go func() { done <- h.do(c.method, c.path, h.owner, c.body, headers...) }()
			waited := false
			deadline := time.After(30 * time.Second)
			for !waited {
				var n int
				if err := h.s.Pool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
					WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&n); err != nil {
					t.Fatal(err)
				}
				waited = n > 0
				if waited {
					break
				}
				select {
				case r := <-done:
					close(release)
					<-held
					t.Fatalf("the %s did not wait for the token issue: %d %s", c.name, r.status, r.body)
				case <-deadline:
					close(release)
					t.Fatalf("the %s does not end and does not wait", c.name)
				case <-time.After(5 * time.Millisecond):
				}
			}
			close(release)
			if err := <-held; err != nil {
				t.Fatal(err)
			}
			h.expect(<-done, c.status, "")
		})
	}
}
