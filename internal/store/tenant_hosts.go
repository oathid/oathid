package store

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/oathid/oathid/internal/hostname"
)

// HostError tells that the domain or the issuer of a tenant does not obey the host
// rules (checkTenantHosts). Field is "domain" or "issuer". Code is "taken",
// "invalid" or "invalid_url". For the code "taken", Holder is the ID of the tenant that
// holds the host. The caller shows it only to a key with the role owner.
type HostError struct {
	Field, Code, Detail string
	Holder              string
}

func (e *HostError) Error() string {
	if e.Holder != "" {
		return "store: " + e.Field + ": " + e.Detail + " (holder " + e.Holder + ")"
	}
	return "store: " + e.Field + ": " + e.Detail
}

// tenantHostLock is the prefix of the advisory lock of a canonical host. The unique
// column tenants.domain_host gives each canonical host to one tenant with a domain.
// The column cannot compare the host of a domain with the host of an issuer of a
// different tenant. Thus a write of a tenant takes the lock of each of its hosts,
// and the check of the hosts and the write occur while the transaction has the
// locks. Two writes that can conflict have a host in common, thus only one of them
// passes. Writes on different hosts do not wait.
//
// The sequence of the locks of a write of a tenant is: the lock sms_config of the
// Admin API, then the host locks in sorted sequence, then the row of the tenant,
// then the locks of the keys of the tenant.
const tenantHostLock = "tenant-host:"

// hostsOfTenant are the stored host values of a tenant.
type hostsOfTenant struct {
	domain, domainHost *string
	issuerHost         string
}

// tenantHosts returns the stored host values of the tenant t. These are the domain
// in the canonical form (hostname.CanonicalPort), the canonical host of the domain
// (hostname.Canonical) and the canonical host of the issuer. Browsers do not
// separate cookies by port, thus the hosts have no port. The host of the issuer
// must be in the canonical form. The domain cannot have the default port of the
// scheme of the issuer: a browser does not send that port, thus the resolver does
// not find such a domain.
func tenantHosts(t *Tenant) (hostsOfTenant, error) {
	var h hostsOfTenant
	u, err := url.Parse(t.Issuer)
	if t.Domain != nil {
		d := hostname.CanonicalPort(*t.Domain)
		if d == "" {
			return h, &HostError{Field: "domain", Code: "invalid", Detail: "the domain is a host and an optional port"}
		}
		if _, port, perr := net.SplitHostPort(d); perr == nil && err == nil && port == hostname.DefaultPort(u.Scheme) {
			return h, &HostError{Field: "domain", Code: "invalid",
				Detail: "the domain has the default port of the scheme of the issuer: remove the port"}
		}
		dh := hostname.Canonical(d)
		// Canonical is idempotent, thus this check cannot occur now. It is defence in
		// depth: an empty host must not reach the schema constraint.
		if dh == "" {
			return h, &HostError{Field: "domain", Code: "invalid", Detail: "the domain is a host and an optional port"}
		}
		h.domain, h.domainHost = &d, &dh
	}
	h.issuerHost = hostname.URLHost(t.Issuer)
	if err != nil || h.issuerHost == "" || h.issuerHost != u.Hostname() {
		return h, &HostError{Field: "issuer", Code: "invalid_url",
			Detail: "the host of the issuer must be in lower case and in the ASCII form, without a dot at the end"}
	}
	return h, nil
}

// hosts returns the canonical hosts: the host of the issuer, and the host of the
// domain if the tenant has a domain.
func (h hostsOfTenant) hosts() []string {
	out := []string{h.issuerHost}
	if h.domainHost != nil && *h.domainHost != h.issuerHost {
		out = append(out, *h.domainHost)
	}
	return out
}

// afterHostLock runs after the lock of each host, and afterHostCheck runs between
// the check of the hosts and the write. Only the tests set them.
var (
	afterHostLock  = func() {}
	afterHostCheck = func() {}
)

// writeTenant writes the tenant t with write. expectedVersion is nil for a new
// tenant. The steps occur in one transaction: a new transaction in the isolation
// level read committed on a pool, or a savepoint in a transaction of the caller.
// The transaction of the caller must have the level read committed (readCommitted).
//  1. Take the lock of each host of t (tenantHostLock), in sorted sequence. Thus
//     two writes with the same hosts do not wait for each other in a cycle.
//  2. For a change: lock the row of t and compare its version with
//     expectedVersion. Thus a write with an old version gets ErrVersion, also if
//     its hosts do not obey the rules. The lock mode FOR NO KEY UPDATE does not
//     wait for the inserts of rows that refer to the tenant. The UPDATE of a
//     domain or an issuer changes a unique column, and then it waits for them.
//  3. Do the check of the hosts (checkTenantHosts).
//  4. Write.
func (q *Q) writeTenant(ctx context.Context, t *Tenant, expectedVersion *int, write func(q *Q, h hostsOfTenant) error) error {
	h, err := tenantHosts(t)
	if err != nil {
		return err
	}
	steps := func(tx pgx.Tx) error {
		tq := &Q{db: tx}
		for _, host := range slices.Sorted(slices.Values(h.hosts())) {
			if err := tq.LockKey(ctx, tenantHostLock+host); err != nil {
				return err
			}
			afterHostLock()
		}
		if expectedVersion != nil {
			var version int
			if err := tq.db.QueryRow(ctx, `SELECT version FROM tenants WHERE id = $1 FOR NO KEY UPDATE`, t.ID).Scan(&version); err != nil {
				return mapErr(err)
			}
			if version != *expectedVersion {
				return ErrVersion
			}
		}
		if err := tq.checkTenantHosts(ctx, t.ID, h); err != nil {
			return err
		}
		afterHostCheck()
		return write(tq, h)
	}
	switch db := q.db.(type) {
	case pgx.Tx:
		var level string
		if err := db.QueryRow(ctx, `SELECT current_setting('transaction_isolation')`).Scan(&level); err != nil {
			return err
		}
		if level != "read committed" {
			return fmt.Errorf("store: the write of a tenant needs the isolation level read committed, not %s", level)
		}
		return pgx.BeginFunc(ctx, db, steps)
	case interface {
		BeginTx(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error)
	}:
		return pgx.BeginTxFunc(ctx, db, readCommitted, steps)
	}
	return errors.New("store: the write of a tenant needs a pool or a transaction")
}

// checkTenantHosts does a check of the hosts h of the tenant selfID against the
// stored hosts of the other tenants (the columns domain_host and issuer_host). The
// rules compare the canonical hosts, without the port, because browsers do not
// separate cookies by port:
//   - For a tenant with a domain, the host of the domain and the host of the issuer
//     are not a host of a different tenant. A host of a tenant is the host of its
//     domain or of its issuer. The issuer can be on a host that is not the domain.
//     An example is a proxy that changes the Host header.
//   - A tenant without a domain does not have its issuer on a host of a different
//     tenant with a domain. Tenants without a domain can share a host.
//
// A stored row with incorrect host values gives an internal error, not a HostError.
func (q *Q) checkTenantHosts(ctx context.Context, selfID string, h hostsOfTenant) error {
	rows, err := q.db.Query(ctx, `SELECT id, domain IS NOT NULL, domain_host, issuer_host FROM tenants
		WHERE (domain_host = ANY($1) OR issuer_host = ANY($1)) AND id <> $2 ORDER BY id`, h.hosts(), selfID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			id        string
			hasDomain bool
			oh        hostsOfTenant
		)
		if err := rows.Scan(&id, &hasDomain, &oh.domainHost, &oh.issuerHost); err != nil {
			return err
		}
		if hasDomain != (oh.domainHost != nil) || oh.issuerHost == "" || oh.domainHost != nil && *oh.domainHost == "" {
			return fmt.Errorf("store: the stored hosts of the tenant %s are not correct", id)
		}
		if e := conflict(h, oh); e != nil {
			e.Holder = id
			return e
		}
	}
	return rows.Err()
}

// conflict returns the error if the tenant with the hosts h has a host of the
// different tenant with the hosts oh, or nil.
func conflict(h, oh hostsOfTenant) *HostError {
	others := oh.hosts()
	switch {
	case h.domainHost != nil && slices.Contains(others, *h.domainHost):
		return &HostError{Field: "domain", Code: "taken", Detail: "the host is a host of a different tenant"}
	case h.domainHost != nil && slices.Contains(others, h.issuerHost):
		return &HostError{Field: "issuer", Code: "taken", Detail: "the host of the issuer is a host of a different tenant"}
	case h.domainHost == nil && oh.domainHost != nil && slices.Contains(others, h.issuerHost):
		return &HostError{Field: "issuer", Code: "taken", Detail: "the host of the issuer is a host of a different tenant with a domain"}
	}
	return nil
}
