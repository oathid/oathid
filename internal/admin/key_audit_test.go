package admin_test

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http/httptest"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/admin"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

// fullAuditItem is an audit event of a response with all its members.
type fullAuditItem struct {
	ID         string          `json:"id"`
	Time       time.Time       `json:"time"`
	Action     string          `json:"action"`
	Actor      auditRef        `json:"actor"`
	Target     auditRef        `json:"target"`
	CauseCodes []string        `json:"cause_codes"`
	Details    json.RawMessage `json:"details"`
	IPAddress  *string         `json:"ip_address"`
	TraceID    *string         `json:"trace_id"`
}

// auditPages reads all pages of an audit list with the page size limit. The query
// has the filters.
func (h *harness) auditPages(path, query string, limit int) []fullAuditItem {
	h.t.Helper()
	var all []fullAuditItem
	cursor := ""
	for range 500 {
		q := query
		if q != "" {
			q += "&"
		}
		q += "limit=" + strconv.Itoa(limit)
		if cursor != "" {
			q += "&cursor=" + url.QueryEscape(cursor)
		}
		r := h.do("GET", path+"?"+q, h.owner, nil)
		h.expect(r, 200, "")
		var page struct {
			Data       []fullAuditItem `json:"data"`
			NextCursor *string         `json:"next_cursor"`
		}
		r.decode(h.t, &page)
		all = append(all, page.Data...)
		if page.NextCursor == nil {
			return all
		}
		cursor = *page.NextCursor
	}
	h.t.Fatalf("%s?%s: more than 500 pages", path, query)
	return nil
}

// sameRef tells if two references have the same type and ID.
func sameRef(a, b auditRef) bool { return a.Type == b.Type && str(a.ID) == str(b.ID) }

func eventIDs(items []fullAuditItem) []string {
	out := []string{}
	for _, e := range items {
		out = append(out, e.ID)
	}
	return out
}

// eventsOf gives the actions of the events with the target key, in the order of the
// list.
func eventsOf(items []fullAuditItem, key string) []string {
	out := []string{}
	for _, e := range items {
		if e.Target.Type == "api_key" && str(e.Target.ID) == key {
			out = append(out, e.Action)
		}
	}
	return out
}

// makeKey makes an API key with the Admin API and gives its ID.
func (h *harness) makeKey(role string, tenants []string) string {
	h.t.Helper()
	body := map[string]any{"name": role, "role": role}
	if tenants != nil {
		body["tenant_ids"] = tenants
	}
	r := h.do("POST", "/api-keys", h.owner, body)
	h.expect(r, 201, "")
	return r.m(h.t)["id"].(string)
}

// TestKeyEventsInTenantLog examines the events of the API keys in the audit log of a
// tenant (issue #242). A key with all tenants and an owner key can use each tenant.
// Thus each tenant shows their events, also a tenant that is newer than the key. A
// key with a list of tenants shows only in the log of each tenant of its list, one
// time. The log of a tenant never shows a tenant ID or a detail other than role of
// these events.
func TestKeyEventsInTenantLog(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	ta := h.tenant("ka-a")
	tb := h.tenant("ka-b")
	star := h.makeKey(admin.RoleAuditor, []string{"*"})
	ops := h.makeKey(admin.RoleOwner, nil)
	listA := h.makeKey(admin.RoleTenantAdmin, []string{ta})
	tc := h.tenant("ka-c")
	h.expect(h.do("DELETE", "/api-keys/"+star, h.owner, nil), 204, "")
	h.expect(h.do("DELETE", "/api-keys/"+listA, h.owner, nil), 204, "")

	install := h.auditPages("/audit-events", "", 200)
	byID := map[string]fullAuditItem{}
	for _, e := range install {
		byID[e.ID] = e
	}
	revokedCreated := []string{"api_key.revoked", "api_key.created"}
	for _, c := range []struct {
		tenant, name string
		listA        []string
	}{
		{ta, "A", revokedCreated},
		{tb, "B", []string{}},
		{tc, "C (newer than the keys)", []string{}},
	} {
		log := h.auditPages("/tenants/"+c.tenant+"/audit-events", "", 200)
		if got := eventsOf(log, star); !slices.Equal(got, revokedCreated) {
			t.Fatalf("tenant %s: events of the key with all tenants %v", c.name, got)
		}
		if got := eventsOf(log, ops); !slices.Equal(got, []string{"api_key.created"}) {
			t.Fatalf("tenant %s: events of the owner key %v", c.name, got)
		}
		// The key of the list [A]: only the copies in A, one time each.
		if got := eventsOf(log, listA); !slices.Equal(got, c.listA) {
			t.Fatalf("tenant %s: events of the key of A %v, want %v", c.name, got, c.listA)
		}

		for _, e := range log {
			if e.Target.Type != "api_key" {
				continue
			}
			// Only the member role: no tenant_ids and no other detail.
			var details map[string]any
			if err := json.Unmarshal(e.Details, &details); err != nil {
				t.Fatal(err)
			}
			if len(details) != 1 || details["role"] == nil {
				t.Fatalf("tenant %s: details of %s %s: %s", c.name, e.Action, str(e.Target.ID), e.Details)
			}
			for _, other := range []string{ta, tb, tc} {
				if other != c.tenant && strings.Contains(string(e.Details), other) {
					t.Fatalf("tenant %s: the event %s names the tenant %s", c.name, e.ID, other)
				}
			}
			// An event of the install has the values of the install record, with the
			// actor. It has no IP address and no trace ID of the operator of the install.
			if src, ok := byID[e.ID]; ok {
				if !src.Time.Equal(e.Time) || src.Action != e.Action || !sameRef(src.Actor, e.Actor) || !sameRef(src.Target, e.Target) ||
					!slices.Equal(src.CauseCodes, e.CauseCodes) {
					t.Fatalf("tenant %s: the event %s is %+v, the install record has %+v", c.name, e.ID, e, src)
				}
				if e.IPAddress != nil || e.TraceID != nil {
					t.Fatalf("tenant %s: the event %s has the IP address %q and the trace ID %q", c.name, e.ID, str(e.IPAddress), str(e.TraceID))
				}
				if !strings.Contains(string(src.Details), "tenant_ids") || src.IPAddress == nil || src.TraceID == nil {
					t.Fatalf("the install record of %s has no tenant_ids, IP address or trace ID: the check cannot find a fault", e.ID)
				}
			}
		}

		// The store gives each event of the list the tenant of the list.
		events, _, err := h.s.Q().ListAuditEvents(ctx, c.tenant, store.AuditFilter{}, store.Page{Limit: 200})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range events {
			if e.TenantID != c.tenant {
				t.Fatalf("tenant %s: the event %s %s has the tenant %q", c.name, e.ID, e.Action, e.TenantID)
			}
		}
	}

	// The install list does not change: the events of the keys stay there, with all
	// details, and it has no event of a tenant.
	for _, key := range []string{star, ops, listA} {
		if got := eventsOf(install, key); len(got) == 0 {
			t.Fatalf("the install list has no events of %s", key)
		}
	}
	for _, e := range install {
		if e.Action == "tenant.created" {
			t.Fatalf("the install list has the event %s", e.Action)
		}
	}
}

// TestKeyEventsFiltersAndCursor examines the filters and the cursor on a tenant log
// with two parts (issue #242). The parts are the events of the tenant and the key
// events of the install. Pages of one event must give each event one time, in the
// order of the IDs. The install list with the parameter tenant_id gives the same
// events as the list of the tenant.
func TestKeyEventsFiltersAndCursor(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	tc := h.tenant("kf-c")
	adminC, adminCID := h.key(admin.RoleTenantAdmin, []string{tc})
	var keys []string
	var identity string
	var middle time.Time
	for i := range 4 {
		keys = append(keys, h.makeKey(admin.RoleOwner, nil))
		r := h.do("POST", "/tenants/"+tc+"/identities", adminC, map[string]any{
			"traits": map[string]any{"email": "kf" + strconv.Itoa(i) + "@example.com"}})
		h.expect(r, 201, "")
		identity = r.m(t)["id"].(string)
		keys = append(keys, h.makeKey(admin.RoleSupportAgent, []string{"*"}))
		if i == 1 {
			time.Sleep(5 * time.Millisecond)
			middle = time.Now()
			time.Sleep(5 * time.Millisecond)
		}
	}
	h.expect(h.do("DELETE", "/api-keys/"+keys[1], h.owner, nil), 204, "")

	// The expected events: the events of the tenant and the key events of the
	// install, in descending order of the IDs.
	var want []string
	rows, err := h.s.Pool().Query(ctx, `SELECT id FROM audit_events WHERE tenant_id = $1
		UNION ALL SELECT id FROM audit_events WHERE tenant_id = '' AND target_id = ANY ($2)`, tc, keys)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		want = append(want, id)
	}
	rows.Close()
	sort.Sort(sort.Reverse(sort.StringSlice(want)))

	path := "/tenants/" + tc + "/audit-events"
	full := h.auditPages(path, "", 200)
	if got := eventIDs(full); !slices.Equal(got, want) {
		t.Fatalf("the log of the tenant %v, want %v", got, want)
	}
	if !slices.Contains(eventsOf(full, keys[0]), "api_key.created") || len(h.auditPages(path, "action=identity.created", 200)) != 4 {
		t.Fatalf("the log does not mix the two parts: %+v", full)
	}

	for _, c := range []struct {
		query string
		keep  func(e fullAuditItem) bool
	}{
		{"", func(fullAuditItem) bool { return true }},
		{"actor=" + adminCID, func(e fullAuditItem) bool { return str(e.Actor.ID) == adminCID }},
		{"actor=" + h.ownerID, func(e fullAuditItem) bool { return str(e.Actor.ID) == h.ownerID }},
		{"target=" + keys[1], func(e fullAuditItem) bool { return str(e.Target.ID) == keys[1] }},
		{"action=api_key.created", func(e fullAuditItem) bool { return e.Action == "api_key.created" }},
		{"action=api_key.revoked", func(e fullAuditItem) bool { return e.Action == "api_key.revoked" }},
		// The list skips the key part for an action that is not a key action, and for
		// a target that is not an API key. The expected events come from the list
		// without a filter, which has the key part. Thus the skip must not change the
		// result.
		{"action=identity.created", func(e fullAuditItem) bool { return e.Action == "identity.created" }},
		{"target=" + identity, func(e fullAuditItem) bool { return str(e.Target.ID) == identity }},
		{"since=" + url.QueryEscape(middle.UTC().Format(time.RFC3339Nano)), func(e fullAuditItem) bool { return !e.Time.Before(middle) }},
		{"until=" + url.QueryEscape(middle.UTC().Format(time.RFC3339Nano)), func(e fullAuditItem) bool { return e.Time.Before(middle) }},
	} {
		var expected []string
		for _, e := range full {
			if c.keep(e) {
				expected = append(expected, e.ID)
			}
		}
		if len(expected) == 0 || (c.query != "" && len(expected) == len(full)) {
			t.Fatalf("filter %q: %d of %d events: the test cannot find a fault", c.query, len(expected), len(full))
		}
		for _, limit := range []int{1, 2, 200} {
			got := eventIDs(h.auditPages(path, c.query, limit))
			if !slices.Equal(got, expected) {
				t.Fatalf("filter %q, pages of %d: %v, want %v", c.query, limit, got, expected)
			}
			// The install list with tenant_id gives the same events.
			q := "tenant_id=" + tc
			if c.query != "" {
				q += "&" + c.query
			}
			if got := eventIDs(h.auditPages("/audit-events", q, limit)); !slices.Equal(got, expected) {
				t.Fatalf("install list, filter %q, pages of %d: %v, want %v", c.query, limit, got, expected)
			}
		}
	}
}

// requestIP gives the IP address of each request of the harness.
func requestIP(t *testing.T) string {
	t.Helper()
	ip, _, err := net.SplitHostPort(httptest.NewRequest("GET", "/", nil).RemoteAddr)
	if err != nil {
		t.Fatal(err)
	}
	return ip
}

// testTraceID gives the trace ID n. testTraceparent gives the traceparent header of
// a request with the trace ID n.
func testTraceID(n int) string { return fmt.Sprintf("%032x", 0x4b1d0000+n) }

func testTraceparent(n int) string { return "00-" + testTraceID(n) + "-00f067aa0ba902b7-01" }

// TestKeyCopiesAreStoredWithoutIPAddress examines the rows of the key events of a
// key with the list [A] (issue #242). The record of the install has the IP address
// and the trace ID of the request. The copy in A has no IP address and no trace ID.
// A different event of A keeps its IP address and its trace ID.
func TestKeyCopiesAreStoredWithoutIPAddress(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	ip := requestIP(t)
	ta := h.tenant("ks-a")
	r := h.do("POST", "/tenants/"+ta+"/identities", h.owner, map[string]any{
		"traits": map[string]any{"email": "ks@example.com"}}, "traceparent", testTraceparent(1))
	h.expect(r, 201, "")
	identity := r.m(t)["id"].(string)
	r = h.do("POST", "/api-keys", h.owner, map[string]any{"name": "list", "role": admin.RoleTenantAdmin,
		"tenant_ids": []string{ta}}, "traceparent", testTraceparent(2))
	h.expect(r, 201, "")
	key := r.m(t)["id"].(string)
	h.expect(h.do("DELETE", "/api-keys/"+key, h.owner, nil, "traceparent", testTraceparent(3)), 204, "")

	// The rows of each event of the key and the identity: the tenant and the action
	// give the expected IP address and trace ID. "-" is NULL.
	want := map[string]string{
		" api_key.created":       ip + " " + testTraceID(2),
		" api_key.revoked":       ip + " " + testTraceID(3),
		ta + " api_key.created":  "- -",
		ta + " api_key.revoked":  "- -",
		ta + " identity.created": ip + " " + testTraceID(1),
	}
	rows, err := h.s.Pool().Query(ctx, `SELECT tenant_id || ' ' || action, coalesce(ip_address, '-') || ' ' ||
		coalesce(trace_id, '-') FROM audit_events WHERE target_id = ANY ($1)`, []string{key, identity})
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string]string{}
	for rows.Next() {
		var event, values string
		if err := rows.Scan(&event, &values); err != nil {
			t.Fatal(err)
		}
		if _, ok := got[event]; ok {
			t.Fatalf("two rows of the event %q", event)
		}
		got[event] = values
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(got, want) {
		t.Fatalf("the rows have the IP addresses and the trace IDs %v, want %v", got, want)
	}
}

// TestKeyCopiesInTenantLogHaveNoIPAddress examines the IP address and the trace ID of
// the key events in the audit log of a tenant (issue #242). In the log of A and in
// the install list with tenant_id=A, each key event has no IP address and no trace
// ID. That applies to the copies of a key with the list [A] and to the events of a
// key with all tenants. It also applies to a copy with these values in its row.
// The install list keeps the values. A different event of A keeps its IP address
// and its trace ID.
func TestKeyCopiesInTenantLogHaveNoIPAddress(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	ip := requestIP(t)

	ta := h.tenant("kc-a")
	r := h.do("POST", "/tenants/"+ta+"/identities", h.owner, map[string]any{
		"traits": map[string]any{"email": "kc@example.com"}}, "traceparent", testTraceparent(1))
	h.expect(r, 201, "")
	identity := r.m(t)["id"].(string)
	r = h.do("POST", "/api-keys", h.owner, map[string]any{"name": "list", "role": admin.RoleTenantAdmin,
		"tenant_ids": []string{ta}}, "traceparent", testTraceparent(2))
	h.expect(r, 201, "")
	listA := r.m(t)["id"].(string)
	h.expect(h.do("DELETE", "/api-keys/"+listA, h.owner, nil, "traceparent", testTraceparent(3)), 204, "")
	r = h.do("POST", "/api-keys", h.owner, map[string]any{"name": "star", "role": admin.RoleAuditor,
		"tenant_ids": []string{"*"}}, "traceparent", testTraceparent(4))
	h.expect(r, 201, "")
	star := r.m(t)["id"].(string)

	// A copy from before the copies had no IP address and no trace ID: its row has
	// the values. Thus the list of A must remove them, and the check can find a fault.
	_, oldKey := h.key(admin.RoleTenantAdmin, []string{ta})
	oldTrace := testTraceID(5)
	details, err := json.Marshal(map[string]any{"role": admin.RoleTenantAdmin})
	if err != nil {
		t.Fatal(err)
	}
	old := &store.AuditEvent{TenantID: ta, ID: id.New(id.Audit), Action: "api_key.created", ActorType: "api_key",
		ActorID: &h.ownerID, TargetType: "api_key", TargetID: &oldKey, Details: details, IPAddress: &ip, TraceID: &oldTrace}
	if err := h.s.Q().InsertAuditEvent(ctx, old); err != nil {
		t.Fatal(err)
	}

	// hasValues tells if the event has the IP address of the request and the trace ID n.
	hasValues := func(e fullAuditItem, n int) bool {
		return str(e.IPAddress) == ip && str(e.TraceID) == testTraceID(n)
	}

	// The install list keeps the IP address and the trace ID of each key event.
	install := h.auditPages("/audit-events", "", 200)
	wantInstall := map[string]int{listA + " api_key.created": 2, listA + " api_key.revoked": 3, star + " api_key.created": 4}
	for _, e := range install {
		n, ok := wantInstall[str(e.Target.ID)+" "+e.Action]
		if !ok {
			continue
		}
		if !hasValues(e, n) {
			t.Fatalf("install list: the event %s %s has the IP address %q and the trace ID %q, want %q and %q",
				e.Action, str(e.Target.ID), str(e.IPAddress), str(e.TraceID), ip, testTraceID(n))
		}
		delete(wantInstall, str(e.Target.ID)+" "+e.Action)
	}
	if len(wantInstall) > 0 {
		t.Fatalf("install list: no events %v", wantInstall)
	}

	for _, path := range []string{"/tenants/" + ta + "/audit-events?", "/audit-events?tenant_id=" + ta} {
		p, query, _ := strings.Cut(path, "?")
		log := h.auditPages(p, query, 200)
		if got := eventsOf(log, listA); !slices.Equal(got, []string{"api_key.revoked", "api_key.created"}) {
			t.Fatalf("%s: events of the key of A %v", path, got)
		}
		if got := eventsOf(log, oldKey); !slices.Equal(got, []string{"api_key.created"}) {
			t.Fatalf("%s: events of the key with the copy from before %v", path, got)
		}
		if got := eventsOf(log, star); !slices.Equal(got, []string{"api_key.created"}) {
			t.Fatalf("%s: events of the key with all tenants %v", path, got)
		}
		var identityEvents int
		for _, e := range log {
			switch {
			case e.Target.Type == "api_key":
				// The actor stays: the staff of the tenant see which key made the key.
				if e.IPAddress != nil || e.TraceID != nil || e.Actor.Type != "api_key" || str(e.Actor.ID) != h.ownerID {
					t.Fatalf("%s: the event %s %s has the IP address %q, the trace ID %q and the actor %s %q",
						path, e.Action, str(e.Target.ID), str(e.IPAddress), str(e.TraceID), e.Actor.Type, str(e.Actor.ID))
				}
			case e.Action == "identity.created" && str(e.Target.ID) == identity:
				identityEvents++
				if !hasValues(e, 1) {
					t.Fatalf("%s: the event %s has the IP address %q and the trace ID %q, want %q and %q",
						path, e.Action, str(e.IPAddress), str(e.TraceID), ip, testTraceID(1))
				}
			}
		}
		if identityEvents != 1 {
			t.Fatalf("%s: %d events identity.created, want 1", path, identityEvents)
		}
	}
}
