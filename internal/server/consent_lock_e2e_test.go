package server

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/store"
)

// TestConsentAcceptWaitsForClientChange: the acceptance of a consent takes the shared
// lock of the tokens of the client before it reads the client. A change of the client
// by the Admin API takes the exclusive lock. Thus the change cannot occur between the
// read of the client and the write of the consent. The acceptance waits, and then it
// reads the changed client.
func TestConsentAcceptWaitsForClientChange(t *testing.T) {
	e := newE2E(t)
	e.addPartner()
	run, _ := e.partnerAuthorize("openid email offline_access", "st-lock")
	f := run.signIn("lock@example.com")
	expectConsentStep(t, f, []string{"openid", "email", "offline_access"})

	locked, release, held := make(chan error, 1), make(chan struct{}), make(chan error, 1)
	go func() {
		held <- e.s.Tx(t.Context(), func(q *store.Q) error {
			if err := q.LockClientTokens(t.Context(), e.tn.ID, partnerClient); err != nil {
				locked <- err
				return err
			}
			locked <- nil
			<-release
			// The change of the client: the removal of the scope email.
			c, err := q.GetClient(t.Context(), e.tn.ID, partnerClient)
			if err != nil {
				return err
			}
			c.Scopes = []string{"openid", "profile", "offline_access"}
			return q.UpdateClient(t.Context(), c, c.Version)
		})
	}()
	if err := <-locked; err != nil {
		t.Fatal(err)
	}
	type submitted struct {
		st int
		f  map[string]any
	}
	done := make(chan submitted, 1)
	go func() {
		st, f := run.submit("consent", map[string]any{"action": "accept"})
		done <- submitted{st, f}
	}()
	deadline := time.After(30 * time.Second)
	for waiting := 0; waiting == 0; {
		if err := e.s.Pool().QueryRow(t.Context(), `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		select {
		case r := <-done:
			close(release)
			<-held
			t.Fatalf("the acceptance of the consent did not wait for the change of the client: %d %v", r.st, r.f)
		case <-deadline:
			close(release)
			t.Fatal("the acceptance of the consent does not end and does not wait")
		case <-time.After(5 * time.Millisecond):
		}
	}
	close(release)
	if err := <-held; err != nil {
		t.Fatal(err)
	}
	if r := <-done; r.st != http.StatusOK {
		t.Fatalf("accept: %d %v", r.st, r.f)
	}
	// The consent has only the scopes of the changed client (Client.KeepScopes).
	var scopes []string
	if err := e.s.Pool().QueryRow(t.Context(), `SELECT scopes FROM consents WHERE tenant_id = $1 AND client_id = $2`,
		e.tn.ID, partnerClient).Scan(&scopes); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(scopes, "email") || !slices.Contains(scopes, "openid") {
		t.Fatalf("the consent has the scopes %v, want no email", scopes)
	}
}
