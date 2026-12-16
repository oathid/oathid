package store_test

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
)

// TestTenantDomainHost: the store keeps the domain of a tenant in the canonical form,
// and the unique column domain_host gives each canonical host, without the port, to
// one tenant only. A variant with a port, a dot at the end or upper case is the same
// host.
func TestTenantDomainHost(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := func(slug, domain, issuer string) (*store.Tenant, error) {
		ten := &store.Tenant{ID: id.New(id.Tenant), Slug: slug, Name: slug, Issuer: issuer, UIURL: issuer}
		if domain != "" {
			ten.Domain = &domain
		}
		return ten, s.Q().CreateTenant(ctx, ten)
	}
	alpha, err := mk("alpha", "Alpha.Example.COM.", "https://alpha.example.com")
	if err != nil || alpha.Domain == nil || *alpha.Domain != "alpha.example.com" {
		t.Fatalf("create: %+v %v", alpha, err)
	}
	if got, err := s.Q().HostOwner(ctx, "alpha.example.com"); err != nil || got.ID != alpha.ID {
		t.Fatalf("HostOwner: %+v %v", got, err)
	}
	// A tenant without a domain does not own the host of its issuer.
	if _, err := mk("pathco", "", "https://pathco.example.com/t/pathco"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Q().HostOwner(ctx, "pathco.example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("HostOwner of the host of a tenant without a domain: %+v %v", got, err)
	}
	for i, d := range []string{"alpha.example.com:8443", "ALPHA.example.com.", "alpha.example.com.:8080"} {
		var he *store.HostError
		if _, err := mk("variant"+string(rune('a'+i)), d, "https://variant"+string(rune('a'+i))+".example.com"); !errors.As(err, &he) || he.Code != "taken" {
			t.Fatalf("create with the domain %s: %v", d, err)
		}
	}
	// The unique column refuses the same canonical host also without the check of
	// the store.
	if _, err := s.Pool().Exec(ctx, `INSERT INTO tenants (id, slug, name, domain, domain_host, issuer, issuer_host, ui_url)
		VALUES ('ten_raw', 'raw', 'Raw', 'alpha.example.com:9999', 'alpha.example.com', 'https://raw.example.com', 'raw.example.com', 'https://raw.example.com')`); err == nil {
		t.Fatal("the unique column accepted a second tenant on the same canonical host")
	}
	bravo, err := mk("bravo", "bravo.example.com", "https://bravo.example.com")
	if err != nil {
		t.Fatal(err)
	}
	d := "alpha.example.com:9443"
	bravo.Domain = &d
	var he *store.HostError
	if err := s.Q().UpdateTenant(ctx, bravo, bravo.Version); !errors.As(err, &he) || he.Code != "taken" {
		t.Fatalf("update to a port variant: %v", err)
	}
	if _, err := mk("bad", "a/b", "https://bad.example.com"); !errors.As(err, &he) || he.Field != "domain" {
		t.Fatalf("create with a domain that is not a host name: %v", err)
	}
	// A domain whose ASCII form the IDNA rules refuse is a field error, not an
	// internal error of the schema.
	if _, err := mk("bad-idna", "ℶA", "https://bad-idna.example.com"); !errors.As(err, &he) || he.Field != "domain" || he.Code != "invalid" {
		t.Fatalf("create with a domain with an unstable ASCII form: %v", err)
	}

	// A write with an old version gets ErrVersion, also if its domain is taken.
	bd := "bravo.example.com"
	bravo.Domain = &bd
	old := *bravo
	bravo.Name = "Bravo 2"
	if err := s.Q().UpdateTenant(ctx, bravo, bravo.Version); err != nil {
		t.Fatal(err)
	}
	old.Domain = &d
	if err := s.Q().UpdateTenant(ctx, &old, old.Version); !errors.Is(err, store.ErrVersion) {
		t.Fatalf("update with an old version and a taken domain: %v", err)
	}

	// Two spellings of one IPv6 address are the same host.
	if _, err := mk("six", "[::1]:8000", "https://six.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := mk("sixb", "[0:0:0:0:0:0:0:1]:9000", "https://sixb.example.com"); !errors.As(err, &he) || he.Code != "taken" {
		t.Fatalf("create with a different spelling of an IPv6 address: %v", err)
	}

	// The domain cannot have the default port of the scheme of the issuer. A
	// browser does not send that port in the Host header.
	for _, c := range []struct {
		domain, issuer string
		ok             bool
	}{
		{"port-a.example.com:443", "https://port-a.example.com", false},
		{"port-b.example.com:80", "http://port-b.example.com", false},
		{"port-c.example.com:80", "https://port-c.example.com", true},
		{"port-d.example.com:443", "http://port-d.example.com", true},
	} {
		_, err := mk(strings.SplitN(c.domain, ".", 2)[0], c.domain, c.issuer)
		if c.ok && err != nil || !c.ok && (!errors.As(err, &he) || he.Field != "domain" || he.Code != "invalid") {
			t.Fatalf("domain %s with the issuer %s: %v", c.domain, c.issuer, err)
		}
	}
}

// TestTenantHostsStoredColumns: the check compares the stored host columns of the
// other tenants. It does not make them again from the domain and the issuer. The
// schema refuses incorrect host columns. A stored row with incorrect host columns
// gives an internal error, not a HostError.
func TestTenantHostsStoredColumns(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := func(slug, domain, issuer string) error {
		ten := &store.Tenant{ID: id.New(id.Tenant), Slug: slug, Name: slug, Issuer: issuer, UIURL: issuer}
		if domain != "" {
			ten.Domain = &domain
		}
		return s.Q().CreateTenant(ctx, ten)
	}
	// The stored host of the domain is not the host of the domain text: an example
	// is a different version of the IDNA code.
	if _, err := s.Pool().Exec(ctx, `INSERT INTO tenants (id, slug, name, domain, domain_host, issuer, issuer_host, ui_url)
		VALUES ('ten_stored', 'stored', 'Stored', 'text.example.com', 'stored.example.com', 'https://text.example.com',
		'stored.example.com', 'https://text.example.com')`); err != nil {
		t.Fatal(err)
	}
	var he *store.HostError
	if err := mk("on-stored", "", "https://stored.example.com/t/on-stored"); !errors.As(err, &he) || he.Code != "taken" {
		t.Fatalf("issuer on the stored host: %v", err)
	}
	// The schema refuses a domain without a stored host, a stored host without a
	// domain, and an empty stored host.
	broken := `INSERT INTO tenants (id, slug, name, domain, domain_host, issuer, issuer_host, ui_url)
		VALUES ('ten_broken', 'broken', 'Broken', 'broken.example.com', NULL, 'https://broken.example.com',
		'broken.example.com', 'https://broken.example.com')`
	for _, bad := range []string{
		broken,
		`INSERT INTO tenants (id, slug, name, domain, domain_host, issuer, issuer_host, ui_url)
		VALUES ('ten_bad2', 'bad2', 'Bad 2', NULL, 'bad2.example.com', 'https://bad2.example.com/t/bad2', 'bad2.example.com', 'https://bad2.example.com/t/bad2')`,
		`INSERT INTO tenants (id, slug, name, domain, domain_host, issuer, issuer_host, ui_url)
		VALUES ('ten_bad3', 'bad3', 'Bad 3', 'bad3.example.com', '', 'https://bad3.example.com', 'bad3.example.com', 'https://bad3.example.com')`,
		`INSERT INTO tenants (id, slug, name, domain, domain_host, issuer, issuer_host, ui_url)
		VALUES ('ten_bad4', 'bad4', 'Bad 4', NULL, NULL, 'https://bad4.example.com/t/bad4', '', 'https://bad4.example.com/t/bad4')`,
	} {
		if _, err := s.Pool().Exec(ctx, bad); err == nil {
			t.Fatalf("the schema accepted the row %.200s", bad)
		}
	}
	// Without the check of the schema, a stored row with a domain and without a
	// stored host of the domain gives an internal error of the store.
	if _, err := s.Pool().Exec(ctx, `ALTER TABLE tenants DROP CONSTRAINT tenants_domain_host_check`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool().Exec(ctx, broken); err != nil {
		t.Fatal(err)
	}
	if err := mk("on-broken", "", "https://broken.example.com/t/on-broken"); err == nil || errors.As(err, &he) {
		t.Fatalf("issuer on the host of a row with incorrect host columns: %v, want an internal error", err)
	}
	if _, err := s.Q().HostOwner(ctx, "nobody.example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("HostOwner of a host without a tenant: %v", err)
	}
	// Two tenants with a domain and the same host of the issuer: HostOwner gives an
	// error and not one of them.
	if _, err := s.Pool().Exec(ctx, `INSERT INTO tenants (id, slug, name, domain, domain_host, issuer, issuer_host, ui_url)
		VALUES ('ten_twin1', 'twin1', 'Twin 1', 'twin1.internal', 'twin1.internal', 'https://twin.example.com/one', 'twin.example.com', 'https://twin.example.com/one'),
		('ten_twin2', 'twin2', 'Twin 2', 'twin2.internal', 'twin2.internal', 'https://twin.example.com/two', 'twin.example.com', 'https://twin.example.com/two')`); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Q().HostOwner(ctx, "twin.example.com"); err == nil || errors.Is(err, store.ErrNotFound) {
		t.Fatalf("HostOwner of a host of two tenants with a domain: %+v %v, want an error", got, err)
	}
}

// TestTenantHostsLockSequence: two writes take the locks of the same two hosts. The
// sequence of the hosts of one write is the reverse of the other: the host of the
// issuer comes first. Each write stops after its first lock until the other write
// also has a lock, or for at most 500 ms. The writes take the locks in sorted
// sequence, thus they do not wait for each other in a cycle: one passes, and the
// other sees the hosts of the first. A cycle gives a deadlock error of PostgreSQL.
func TestTenantHostsLockSequence(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	var calls atomic.Int32
	both := make(chan struct{})
	store.SetAfterHostLock(t, func() {
		switch calls.Add(1) {
		case 1:
			select {
			case <-both:
			case <-time.After(500 * time.Millisecond):
			}
		case 2:
			close(both)
		}
	})
	errs := make(chan error, 2)
	for _, c := range []struct{ slug, domain, issuer string }{
		{"one", "a.example.com", "https://b.example.com"},
		{"two", "b.example.com", "https://a.example.com"},
	} {
		go func() {
			d := c.domain
			errs <- s.Q().CreateTenant(ctx, &store.Tenant{ID: id.New(id.Tenant), Slug: c.slug, Name: c.slug, Domain: &d,
				Issuer: c.issuer, UIURL: c.issuer})
		}()
	}
	var passed, taken int
	for range 2 {
		var he *store.HostError
		switch err := <-errs; {
		case err == nil:
			passed++
		case errors.As(err, &he) && he.Code == "taken":
			taken++
		default:
			t.Fatalf("write: %v", err)
		}
	}
	if passed != 1 || taken != 1 {
		t.Fatalf("%d writes passed and %d got taken, want 1 and 1", passed, taken)
	}
}

// TestTenantHostRulesInStore: each write of a tenant applies the host rules, also a
// direct write of the store. A tenant with a domain cannot take a host of a
// different tenant, and a tenant without a domain cannot have its issuer on a host
// of a tenant with a domain. An issuer host that is not canonical is refused.
func TestTenantHostRulesInStore(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	mk := func(slug, domain, issuer string) error {
		ten := &store.Tenant{ID: id.New(id.Tenant), Slug: slug, Name: slug, Issuer: issuer, UIURL: issuer}
		if domain != "" {
			ten.Domain = &domain
		}
		return s.Q().CreateTenant(ctx, ten)
	}
	if err := mk("proxy", "proxy.internal:8080", "https://proxy.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := mk("shared", "", "https://shared.example.com/t/shared"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, slug, domain, issuer, field, code string }{
		{"domain on the issuer host of a tenant with a domain", "a", "proxy.example.com", "https://proxy.example.com", "domain", "taken"},
		{"issuer on the domain host of a tenant", "b", "b.example.com", "https://proxy.internal/x", "issuer", "taken"},
		{"path tenant on a host of a tenant with a domain", "c", "", "https://proxy.example.com/t/c", "issuer", "taken"},
		{"domain on the shared host", "d", "shared.example.com", "https://shared.example.com", "domain", "taken"},
		{"issuer host not canonical", "e", "", "https://Shared.example.com/t/e", "issuer", "invalid_url"},
		{"domain that is not a host", "f", "a..example.com", "https://f.example.com", "domain", "invalid"},
	} {
		var he *store.HostError
		if err := mk(c.slug, c.domain, c.issuer); !errors.As(err, &he) || he.Field != c.field || he.Code != c.code {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	if err := mk("shared2", "", "https://shared.example.com/t/shared2"); err != nil {
		t.Fatalf("a second tenant without a domain on the shared host: %v", err)
	}
}

// TestTenantHostsConcurrent: two transactions put two tenants on the same canonical
// host at the same time. The first is the domain of one tenant, the second the
// issuer of a tenant without a domain. The unique column domain_host cannot compare
// them. The advisory lock of the store lets only the first pass: the second waits
// for the commit of the first and then sees its host.
func TestTenantHostsConcurrent(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	var x, y *store.Tenant
	for _, slug := range []string{"xray", "yankee"} {
		d := slug + ".example.com"
		ten := &store.Tenant{ID: id.New(id.Tenant), Slug: slug, Name: slug, Domain: &d, Issuer: "https://" + d, UIURL: "https://" + d}
		if err := s.Q().CreateTenant(ctx, ten); err != nil {
			t.Fatal(err)
		}
		if x == nil {
			x = ten
		} else {
			y = ten
		}
	}
	written := make(chan struct{})
	first := make(chan error, 1)
	go func() {
		first <- s.Tx(ctx, func(q *store.Q) error {
			d := "zulu.example.com"
			x.Domain, x.Issuer = &d, "https://zulu.example.com"
			if err := q.UpdateTenant(ctx, x, x.Version); err != nil {
				return err
			}
			close(written)
			// The second transaction starts while this one did not commit.
			time.Sleep(300 * time.Millisecond)
			return nil
		})
	}()
	select {
	case <-written:
	case err := <-first:
		t.Fatalf("first change: %v", err)
	}
	y.Domain, y.Issuer = nil, "https://zulu.example.com:8443/t/yankee"
	second := s.Q().UpdateTenant(ctx, y, y.Version)
	if err := <-first; err != nil {
		t.Fatalf("first change: %v", err)
	}
	var he *store.HostError
	if !errors.As(second, &he) || he.Code != "taken" {
		t.Fatalf("second change: %v", second)
	}
}

// TestTenantHostsPoolWrite: a write of a tenant on the pool, not in a transaction of
// the caller, also keeps the advisory lock from the check to the write. A second
// write to the same host waits, and then sees the first tenant. A write to a
// different host does not wait.
func TestTenantHostsPoolWrite(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	checked, release := make(chan struct{}), make(chan struct{})
	// If the test stops early, the first write continues and its connection closes.
	stop := sync.OnceFunc(func() { close(release) })
	t.Cleanup(stop)
	var calls atomic.Int32
	store.SetAfterHostCheck(t, func() {
		if calls.Add(1) == 1 {
			close(checked)
			<-release
		}
	})
	first := make(chan error, 1)
	go func() {
		d := "zulu.example.com"
		first <- s.Q().CreateTenant(ctx, &store.Tenant{ID: id.New(id.Tenant), Slug: "first", Name: "First", Domain: &d,
			Issuer: "https://zulu.example.com", UIURL: "https://zulu.example.com"})
	}()
	select {
	case <-checked:
	case err := <-first:
		t.Fatalf("first write: %v", err)
	}
	second := make(chan error, 1)
	go func() {
		second <- s.Q().CreateTenant(ctx, &store.Tenant{ID: id.New(id.Tenant), Slug: "second", Name: "Second",
			Issuer: "https://zulu.example.com:8443/t/second", UIURL: "https://zulu.example.com:8443/t/second"})
	}()
	// A write on a different host does not wait: each host has its lock.
	other := make(chan error, 1)
	go func() {
		d := "yankee.example.com"
		other <- s.Q().CreateTenant(ctx, &store.Tenant{ID: id.New(id.Tenant), Slug: "other", Name: "Other", Domain: &d,
			Issuer: "https://yankee.example.com", UIURL: "https://yankee.example.com"})
	}()
	select {
	case err := <-other:
		if err != nil {
			t.Fatalf("write on a different host: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a write on a different host waits for the lock of the first write")
	}
	// The second write waits for the lock of the first.
	select {
	case err := <-second:
		t.Fatalf("the second write did not wait: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	stop()
	if err := <-first; err != nil {
		t.Fatalf("first write: %v", err)
	}
	var he *store.HostError
	if err := <-second; !errors.As(err, &he) || he.Code != "taken" {
		t.Fatalf("second write: %v", err)
	}
}

// TestPoolReadCommitted: each transaction of the store uses the isolation level read
// committed, also if the default of the database is repeatable read. The advisory
// locks of the store serialize writes only in read committed. A write of a tenant
// in a transaction of the caller with a different level gives an error.
func TestPoolReadCommitted(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	var name string
	if err := s.Pool().QueryRow(ctx, `SELECT current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool().Exec(ctx, `ALTER DATABASE `+name+` SET default_transaction_isolation = 'repeatable read'`); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(storetest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	s2, err := store.Open(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s2.Close)
	// A session of the pool gets the default of the database. Thus the test can see
	// the default.
	var level string
	if err := s2.Pool().QueryRow(ctx, `SHOW transaction_isolation`).Scan(&level); err != nil || level != "repeatable read" {
		t.Fatalf("default of the database: %q %v, want repeatable read", level, err)
	}
	if err := s2.Tx(ctx, func(q *store.Q) error {
		level, err = q.IsolationLevel(ctx)
		return err
	}); err != nil || level != "read committed" {
		t.Fatalf("isolation level of Store.Tx: %q %v, want read committed", level, err)
	}
	// A write of a tenant on the pool: the second write sees the first.
	var he *store.HostError
	if err := concurrentHostWrites(t, s2); !errors.As(err, &he) || he.Code != "taken" {
		t.Fatalf("second write on the pool: %v", err)
	}
	// A write of a tenant in a transaction of the caller.
	write := func(q *store.Q, slug string) error {
		return q.CreateTenant(ctx, &store.Tenant{ID: id.New(id.Tenant), Slug: slug, Name: slug,
			Issuer: "https://callers.example.com/t/" + slug, UIURL: "https://callers.example.com/t/" + slug})
	}
	for _, c := range []struct {
		name  string
		level pgx.TxIsoLevel
	}{{"repeatable", pgx.RepeatableRead}, {"serializable", pgx.Serializable}} {
		err = pgx.BeginTxFunc(ctx, s2.Pool(), pgx.TxOptions{IsoLevel: c.level}, func(tx pgx.Tx) error {
			return write(store.NewQ(tx), c.name)
		})
		if err == nil || !strings.Contains(err.Error(), "read committed") {
			t.Fatalf("write in a transaction with the level %s: %v, want an error", c.level, err)
		}
	}
	if err := s2.Tx(ctx, func(q *store.Q) error { return write(q, "committed") }); err != nil {
		t.Fatalf("write in a transaction of Store.Tx: %v", err)
	}
}

// concurrentHostWrites runs two writes to the same canonical host on the pool of s.
// The first write stops after its check until the second write waits for the lock.
// It returns the error of the second write.
func concurrentHostWrites(t *testing.T, s *store.Store) error {
	t.Helper()
	ctx := context.Background()
	checked, release := make(chan struct{}), make(chan struct{})
	stop := sync.OnceFunc(func() { close(release) })
	t.Cleanup(stop)
	var calls atomic.Int32
	store.SetAfterHostCheck(t, func() {
		if calls.Add(1) == 1 {
			close(checked)
			<-release
		}
	})
	first := make(chan error, 1)
	go func() {
		d := "zulu.example.com"
		first <- s.Q().CreateTenant(ctx, &store.Tenant{ID: id.New(id.Tenant), Slug: "first", Name: "First", Domain: &d,
			Issuer: "https://zulu.example.com", UIURL: "https://zulu.example.com"})
	}()
	select {
	case <-checked:
	case err := <-first:
		t.Fatalf("first write: %v", err)
	}
	second := make(chan error, 1)
	go func() {
		second <- s.Q().CreateTenant(ctx, &store.Tenant{ID: id.New(id.Tenant), Slug: "second", Name: "Second",
			Issuer: "https://zulu.example.com:8443/t/second", UIURL: "https://zulu.example.com:8443/t/second"})
	}()
	waitForLockQueue(t, s)
	stop()
	if err := <-first; err != nil {
		t.Fatalf("first write: %v", err)
	}
	return <-second
}

// waitForLockQueue waits until a session waits for an advisory lock (pg_locks has
// a lock of this type with granted = false). It stops the test after 10 seconds.
func waitForLockQueue(t *testing.T, s *store.Store) {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var n int
		if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid
			WHERE a.datname = current_database() AND l.locktype = 'advisory' AND NOT l.granted`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no session waits for an advisory lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestTenantUpdateChildRows: a change of a tenant does not wait for a transaction
// that inserts a row that refers to the tenant, for example a flow of a sign-in.
// Such an insert locks the row of the tenant in the mode FOR KEY SHARE.
func TestTenantUpdateChildRows(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	d := "child.example.com"
	ten := &store.Tenant{ID: id.New(id.Tenant), Slug: "child", Name: "Child", Domain: &d, Issuer: "https://child.example.com", UIURL: "https://child.example.com"}
	if err := s.Q().CreateTenant(ctx, ten); err != nil {
		t.Fatal(err)
	}
	inserted, release := make(chan struct{}), make(chan struct{})
	stop := sync.OnceFunc(func() { close(release) })
	t.Cleanup(stop)
	child := make(chan error, 1)
	go func() {
		child <- s.Tx(ctx, func(q *store.Q) error {
			if err := q.CreateSchema(ctx, &store.IdentitySchema{TenantID: ten.ID, ID: "child", Name: "Child", Schema: []byte(store.DefaultSchema)}); err != nil {
				return err
			}
			close(inserted)
			<-release
			return nil
		})
	}()
	select {
	case <-inserted:
	case err := <-child:
		t.Fatalf("child insert: %v", err)
	}
	updated := make(chan error, 1)
	go func() {
		ten.Name = "Child 2"
		updated <- s.Q().UpdateTenant(ctx, ten, ten.Version)
	}()
	select {
	case err := <-updated:
		if err != nil {
			t.Fatalf("update: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the change of the tenant waits for the open insert of a row that refers to the tenant")
	}
	stop()
	if err := <-child; err != nil {
		t.Fatalf("child insert: %v", err)
	}
}

// TestTenantConcurrentVersion: two changes of one tenant to different hosts have the
// same version. The row lock of the first change makes the second change wait.
// After the commit of the first, the second sees a different version and gets
// ErrVersion. Exactly one change passes.
func TestTenantConcurrentVersion(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	d := "base.example.com"
	ten := &store.Tenant{ID: id.New(id.Tenant), Slug: "base", Name: "Base", Domain: &d, Issuer: "https://base.example.com", UIURL: "https://base.example.com"}
	if err := s.Q().CreateTenant(ctx, ten); err != nil {
		t.Fatal(err)
	}
	// Both changes pass the host locks of their own hosts. The first change stops
	// after the check, with the row lock, until the second change waits for the row.
	checked, release := make(chan struct{}), make(chan struct{})
	stop := sync.OnceFunc(func() { close(release) })
	t.Cleanup(stop)
	var calls atomic.Int32
	store.SetAfterHostCheck(t, func() {
		if calls.Add(1) == 1 {
			close(checked)
			<-release
		}
	})
	change := func(host string) error {
		c := *ten
		h := host
		c.Domain, c.Issuer, c.UIURL = &h, "https://"+host, "https://"+host
		return s.Q().UpdateTenant(ctx, &c, ten.Version)
	}
	errs := make(chan error, 2)
	go func() { errs <- change("one.example.com") }()
	select {
	case <-checked:
	case err := <-errs:
		t.Fatalf("first change: %v", err)
	}
	go func() { errs <- change("two.example.com") }()
	waitForRowLockQueue(t, s)
	stop()
	var passed, stale int
	for range 2 {
		switch err := <-errs; {
		case err == nil:
			passed++
		case errors.Is(err, store.ErrVersion):
			stale++
		default:
			t.Fatalf("change: %v", err)
		}
	}
	if passed != 1 || stale != 1 {
		t.Fatalf("%d changes passed and %d got ErrVersion, want 1 and 1", passed, stale)
	}
}

// waitForRowLockQueue waits until a session waits for a lock of a transaction ID or
// of a row (pg_locks, granted = false), which is the wait for the row of a tenant.
func waitForRowLockQueue(t *testing.T, s *store.Store) {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var n int
		if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid
			WHERE a.datname = current_database() AND l.locktype IN ('transactionid', 'tuple') AND NOT l.granted`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no session waits for the row of the tenant")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
