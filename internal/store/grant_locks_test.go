package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
)

// grantFixture makes a tenant, an identity and the sessions ses_1 and ses_2.
func grantFixture(t *testing.T) (*store.Store, string) {
	t.Helper()
	ctx := context.Background()
	s := storetest.New(t)
	q := s.Q()
	ten := &store.Tenant{ID: "ten_grant", Slug: "grant", Name: "Grant", Issuer: "https://grant.example.com", UIURL: "https://grant.example.com/ui"}
	if err := q.CreateTenant(ctx, ten); err != nil {
		t.Fatal(err)
	}
	if err := q.CreateIdentity(ctx, &store.Identity{TenantID: ten.ID, ID: "idn_grant", SchemaID: store.DefaultSchemaID,
		State: "active", Traits: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, sid := range []string{"ses_1", "ses_2"} {
		if err := q.CreateSession(ctx, &store.Session{TenantID: ten.ID, ID: sid, IdentityID: "idn_grant", TokenHash: id.Hash(sid),
			ACR: "aal1", AuthenticatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	return s, ten.ID
}

// holdTx runs fn in a transaction in a goroutine and keeps the transaction open
// until release is closed. It returns when fn ended.
func holdTx(t *testing.T, s *store.Store, fn func(q *store.Q) error) (release chan struct{}, done chan error) {
	t.Helper()
	ready, release, done := make(chan error, 1), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- s.Tx(context.Background(), func(q *store.Q) error {
			err := fn(q)
			ready <- err
			if err != nil {
				return err
			}
			<-release
			return nil
		})
	}()
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
	return release, done
}

// waitsForLock runs fn in a transaction and tells if it waited for a lock before
// it ended. It examines the state of the database and does not wait for a time.
func waitsForLock(t *testing.T, s *store.Store, fn func(q *store.Q) error) (bool, chan error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- s.Tx(context.Background(), fn) }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for {
		var n int
		if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return true, done
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			closed := make(chan error, 1)
			closed <- nil
			return false, closed
		case <-ctx.Done():
			t.Fatal("the transaction does not end and does not wait for a lock")
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// TestClientTokensLocks examines the advisory locks of the tokens of a client. Two
// shared locks do not wait for each other. The exclusive lock waits for a shared
// lock of the same client. The lock of a client of a different tenant does not wait.
func TestClientTokensLocks(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	release, held := holdTx(t, s, func(q *store.Q) error { return q.LockClientTokensShared(ctx, "ten_a", "cli_x") })
	if waited, _ := waitsForLock(t, s, func(q *store.Q) error { return q.LockClientTokensShared(ctx, "ten_a", "cli_x") }); waited {
		t.Fatal("a shared lock waits for a shared lock")
	}
	if waited, _ := waitsForLock(t, s, func(q *store.Q) error { return q.LockClientTokens(ctx, "ten_b", "cli_x") }); waited {
		t.Fatal("the lock of a client of a different tenant waits")
	}
	waited, done := waitsForLock(t, s, func(q *store.Q) error { return q.LockClientTokens(ctx, "ten_a", "cli_x") })
	if !waited {
		t.Fatal("the exclusive lock does not wait for the shared lock")
	}
	close(release)
	if err := <-held; err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// TestGetSessionForNoKeyUpdate: the lock of the session row stops a revocation of the
// session until the end of the transaction.
func TestGetSessionForNoKeyUpdate(t *testing.T) {
	ctx := context.Background()
	s, tid := grantFixture(t)
	release, held := holdTx(t, s, func(q *store.Q) error {
		got, err := q.GetSessionForNoKeyUpdate(ctx, tid, "ses_1")
		if err == nil && got.ID != "ses_1" {
			t.Errorf("session %s", got.ID)
		}
		return err
	})
	waited, done := waitsForLock(t, s, func(q *store.Q) error {
		_, err := q.RevokeSession(ctx, tid, "ses_1", "sign_out", time.Now().UTC())
		return err
	})
	if !waited {
		t.Fatal("the revocation does not wait for the lock of the session")
	}
	close(release)
	if err := <-held; err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := s.Q().GetSessionForNoKeyUpdate(ctx, tid, "ses_none"); err != store.ErrNotFound {
		t.Fatalf("unknown session: %v", err)
	}
}

// addToken adds a refresh token of the session for the client and returns its hash.
func addToken(t *testing.T, q *store.Q, tid, sessionID, clientID string) []byte {
	t.Helper()
	sid := sessionID
	now := time.Now().UTC()
	rt := &store.RefreshToken{TenantID: tid, ID: id.New(id.Refresh), TokenHash: id.Hash(id.Secret(16)), SessionID: &sid,
		IdentityID: "idn_grant", ClientID: clientID, AuthTime: now, ExpiresAt: now.Add(time.Hour)}
	if err := q.CreateRefreshToken(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	return rt.TokenHash
}

// TestGetRefreshTokenByHashNoLock: the read without a lock does not wait for a lock
// of the refresh token row.
func TestGetRefreshTokenByHashNoLock(t *testing.T) {
	ctx := context.Background()
	s, tid := grantFixture(t)
	hash := addToken(t, s.Q(), tid, "ses_1", "cli_a")
	release, held := holdTx(t, s, func(q *store.Q) error {
		_, err := q.GetRefreshTokenByHash(ctx, tid, hash)
		return err
	})
	waited, _ := waitsForLock(t, s, func(q *store.Q) error {
		rt, err := q.GetRefreshTokenByHashNoLock(ctx, tid, hash)
		if err == nil && rt.ClientID != "cli_a" {
			t.Errorf("client %s", rt.ClientID)
		}
		return err
	})
	close(release)
	if err := <-held; err != nil {
		t.Fatal(err)
	}
	if waited {
		t.Fatal("the read without a lock waits for the lock of the row")
	}
	if _, err := s.Q().GetRefreshTokenByHashNoLock(ctx, tid, []byte("none")); err != store.ErrNotFound {
		t.Fatalf("unknown token: %v", err)
	}
}

// TestRevokeSessionClientRefreshTokens: only the refresh tokens of the session for the
// client stop.
func TestRevokeSessionClientRefreshTokens(t *testing.T) {
	ctx := context.Background()
	s, tid := grantFixture(t)
	q := s.Q()
	same := [][]byte{addToken(t, q, tid, "ses_1", "cli_a"), addToken(t, q, tid, "ses_1", "cli_a")}
	others := [][]byte{addToken(t, q, tid, "ses_1", "cli_b"), addToken(t, q, tid, "ses_2", "cli_a")}
	if err := q.RevokeSessionClientRefreshTokens(ctx, tid, "ses_1", "cli_a", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	for i, h := range append(same, others...) {
		rt, err := q.GetRefreshTokenByHashNoLock(ctx, tid, h)
		if err != nil {
			t.Fatal(err)
		}
		if want := i < len(same); (rt.RevokedAt != nil) != want {
			t.Errorf("token %d (%s, %s): revoked %v, want %v", i, *rt.SessionID, rt.ClientID, rt.RevokedAt != nil, want)
		}
	}
}
